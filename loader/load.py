#!/usr/bin/env python3
"""Pack the downloaded pwned-passwords ranges into Postgres.

    loader/load.py --source ~/hibp/pwnedpasswords --dsn "$PWNED_DSN"

Reads the one-file-per-prefix output of PwnedPasswordsDownloader, converts each
file into the packed binary payload described in db/FORMAT.md, and COPYs it in.

Resumable. It reads back the prefixes already present and skips them, so an
interrupted run — or a run against a partial download — can simply be repeated.
Nothing is ever updated in place; a prefix is either loaded or it is not.

Two things shape the design:

  * Parsing is the bottleneck, not the database or the network. There are ~2.07
    billion lines to turn into bytes and that is CPU work, so it happens in a
    process pool across all cores while a single connection does the writing.

  * The writer is one COPY stream in FORMAT BINARY. Text-format COPY would hex
    encode every payload and put ~92 GB on the wire instead of ~46 GB, and make
    the server parse it back.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import re
import sys
import time
from collections import deque
from pathlib import Path

import psycopg

# Bytes per packed record: 18 of hash + 4 of count. See db/FORMAT.md.
RECORD = 22
SUFFIX = 18

PREFIX_FILE = re.compile(r"^([0-9A-Fa-f]{5})\.txt$")

# 16^5. A complete download has exactly this many files, and checking is worth
# it: a short download loads without complaint and produces a checker that
# quietly answers "not pwned" for whole regions of the keyspace.
TOTAL_PREFIXES = 1024 * 1024


def source_files(directory: Path) -> list[Path]:
    """The downloader's output files, sorted by prefix.

    Shared with verify.py so that the two tools cannot disagree about what
    counts as a range file — a disagreement would show up as one of them
    reporting a different corpus size than the other, for no visible reason.
    """
    return sorted(p for p in directory.iterdir() if PREFIX_FILE.match(p.name))


def pack(path: Path) -> tuple[str, int, bytes] | tuple[str, int, str]:
    """Turn one prefix file into (prefix, count, payload).

    Runs in a worker process. Returns (prefix, -1, message) on a bad file so
    the parent can report it rather than the pool dying halfway through an
    hour-long run.
    """
    prefix = path.stem.upper()

    try:
        raw = path.read_bytes()
    except OSError as exc:
        return (prefix, -1, f"unreadable: {exc}")

    # The API serves CRLF and the downloader writes it through unchanged.
    # splitlines() handles that, and the trailing empty line, in C.
    lines = raw.splitlines()
    if not lines:
        return (prefix, -1, "empty file")

    # The last hex character of the prefix is part of byte 3 of the digest, so
    # it belongs to the stored tail. See "The repeated half-byte" in FORMAT.md.
    head = prefix[4]

    out = bytearray(len(lines) * RECORD)
    at = 0
    prev = b""
    sorted_so_far = True

    for line in lines:
        suffix, colon, count = line.partition(b":")
        if not colon or len(suffix) != 35:
            return (prefix, -1, f"malformed line: {line[:64]!r}")

        try:
            key = bytes.fromhex(head + suffix.decode("ascii"))
            n = int(count)
        except ValueError as exc:
            return (prefix, -1, f"malformed line: {line[:64]!r} ({exc})")

        # Counts are far below 2^32 today — the largest in the corpus is around
        # 52 million — but a field that silently wraps is not worth the four
        # bytes it saves.
        if not 0 <= n < 2**32:
            return (prefix, -1, f"count out of range: {n}")

        out[at : at + SUFFIX] = key
        out[at + SUFFIX : at + RECORD] = n.to_bytes(4, "big")
        at += RECORD

        if key <= prev:
            sorted_so_far = False
        prev = key

    if not sorted_so_far:
        # Never seen in practice — the API returns each range sorted — but an
        # unsorted payload does not fail loudly, it makes the binary search
        # report that a pwned password is clean. Cheap insurance.
        records = sorted(
            bytes(out[i : i + RECORD]) for i in range(0, len(out), RECORD)
        )
        out = bytearray(b"".join(records))

    return (prefix, len(lines), bytes(out))


# A file smaller than this fraction of the median is treated as truncated.
#
# SHA-1 distributes hashes evenly over prefixes whatever the passwords are, so
# file sizes are tightly normal — measured on 2026-08-16 across all 1,048,576
# of them at a mean of 77,464 bytes and a standard deviation of 1,803, which is
# 2.3%. A truncated file is nowhere near that.
#
# The threshold sits in the gap between two measured populations:
#
#   largest truncation actually seen   43,405 bytes   0.56 of the median
#   smallest GENUINELY short range     52,089 bytes   0.67 of the median
#
# That second number is why this is 0.62 and not something more comfortable.
# A handful of ranges really are short — nineteen files came in under 70,000
# bytes and every one of them matched the Content-Length the API served, so
# they are not damage and must not be rejected as such.
#
# Relative to the median rather than an absolute byte count, because the corpus
# grows: a range was around 30,000 bytes at v8 and is 77,464 now.
#
# This catches gross truncation, not all of it. A file cut off near its end
# lands inside the normal distribution and is indistinguishable by size — see
# the note on Content-Length verification in the README for the check that
# would be definitive, and why it is not run by default.
SHORT_FRACTION = 0.62


def truncated(files: list[Path]) -> list[Path]:
    """Files far enough below the median size to be incomplete.

    The failure this exists for: a run of the downloader that exits 0 having
    written 201 short files and one empty one. Nothing downstream notices —
    a short range parses cleanly, loads cleanly, and silently reports that the
    passwords missing from it have never been breached.
    """
    if len(files) < 100:
        return []                      # no meaningful median to compare against

    # One stat() per file, not two. Over 1,048,576 files on a directory that
    # may be on a network mount, the second pass was a wasted syscall each.
    sized = [(p, p.stat().st_size) for p in files]
    floor = sorted(size for _, size in sized)[len(sized) // 2] * SHORT_FRACTION
    return [p for p, size in sized if size < floor]


def already_loaded(conn: psycopg.Connection) -> set[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT prefix FROM pwned_range")
        return {row[0] for row in cur}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True, type=Path,
                    help="directory of <prefix>.txt files from the downloader")
    ap.add_argument("--dsn", default=os.environ.get("PWNED_DSN"),
                    help="postgres connection string (or set PWNED_DSN)")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) - 1),
                    help="parser processes; one core is left for the writer")
    ap.add_argument("--batch", type=int, default=2000,
                    help="prefixes per COPY and per commit")
    ap.add_argument("--allow-partial", action="store_true",
                    help="load an incomplete download instead of refusing")
    ap.add_argument("--allow-short", action="store_true",
                    help="load files the size check calls truncated")
    args = ap.parse_args()

    if not args.dsn:
        print("no --dsn and no PWNED_DSN in the environment", file=sys.stderr)
        return 2

    files = source_files(args.source)
    print(f"{len(files):,} prefix files in {args.source}")

    short = truncated(files)
    if short and not args.allow_short:
        print(
            f"\n{len(short)} file(s) look truncated:\n"
            + "\n".join(f"    {p.name}  {p.stat().st_size:,} bytes"
                        for p in short[:15])
            + (f"\n    ... and {len(short) - 15} more" if len(short) > 15 else "")
            + "\n\nThe downloader has been observed to report success while "
              "leaving files short.\nA truncated range loads without complaint "
              "and makes the checker answer\n'not pwned' for the passwords it "
              "is missing.\n\n    loader/repair.sh " + str(args.source)
            + "\n\nor pass --allow-short to load them anyway.",
            file=sys.stderr,
        )
        return 1

    if len(files) != TOTAL_PREFIXES and not args.allow_partial:
        print(
            f"expected {TOTAL_PREFIXES:,} files, found {len(files):,}.\n"
            "The download is incomplete. Finish it, or pass --allow-partial "
            "and re-run this later to fill in the rest.",
            file=sys.stderr,
        )
        return 1

    with psycopg.connect(args.dsn) as conn:
        # This session only. The corpus is re-downloadable, so trading the last
        # fraction of a second of commits for the write throughput is free
        # here — but it is not a trade to make server-wide on an instance other
        # applications share.
        with conn.cursor() as cur:
            cur.execute("SET synchronous_commit = off")
        conn.commit()

        done = already_loaded(conn)
        if done:
            print(f"{len(done):,} prefixes already loaded, skipping those")
            files = [p for p in files if p.stem.upper() not in done]

        if not files:
            print("nothing to do")
            return 0

        print(f"loading {len(files):,} prefixes with {args.jobs} parsers")
        started = time.monotonic()
        loaded = hashes = 0
        errors: list[tuple[str, str]] = []

        copy_sql = (
            "COPY pwned_range (prefix, hashes, payload) FROM STDIN (FORMAT BINARY)"
        )

        # ONE BATCH IN FLIGHT AND ONE BEING WRITTEN, NEVER MORE.
        #
        # The obvious loop here is pool.imap() feeding a COPY, and it fails in
        # a way worth recording: imap applies no backpressure. Seven parser
        # processes turn out packed payloads at around a thousand a second
        # while the single writer sustains under two hundred, and the surplus
        # queues inside the parent at 43 KB apiece. Measured: 12.4 GB resident
        # and an OOM kill 74,000 prefixes in.
        #
        # map_async over a fixed-size batch bounds it — two batches of 2,000 is
        # about 170 MB — and starting the next batch before writing the current
        # one keeps the parsers busy through the COPY instead of idling.
        batches = [files[i:i + args.batch] for i in range(0, len(files), args.batch)]

        with multiprocessing.Pool(args.jobs) as pool:
            pending = deque(batches)
            in_flight = pool.map_async(pack, pending.popleft())

            while in_flight is not None:
                items = in_flight.get()
                in_flight = (
                    pool.map_async(pack, pending.popleft()) if pending else None
                )

                rows = []
                for prefix, n, payload in items:
                    if n < 0:
                        errors.append((prefix, str(payload)))
                    else:
                        rows.append((prefix, n, payload))

                if not rows:
                    continue

                with conn.cursor() as cur, cur.copy(copy_sql) as copy:
                    copy.set_types(["text", "int4", "bytea"])
                    for row in rows:
                        copy.write_row(row)
                conn.commit()

                loaded += len(rows)
                hashes += sum(r[1] for r in rows)

                elapsed = time.monotonic() - started
                rate = loaded / elapsed if elapsed else 0
                left = (len(files) - loaded) / rate if rate else 0
                print(
                    f"  {loaded:>9,}/{len(files):,} prefixes  "
                    f"{hashes / 1e9:5.2f}B hashes  "
                    f"{hashes * RECORD / 2**30:6.1f} GiB  "
                    f"{rate:5.0f}/s  eta {left / 60:5.1f} min",
                    flush=True,
                )

    elapsed = time.monotonic() - started
    print(
        f"\nloaded {loaded:,} prefixes, {hashes:,} hashes, "
        f"{hashes * RECORD / 2**30:.1f} GiB of payload in {elapsed / 60:.1f} min"
    )

    if errors:
        print(f"\n{len(errors)} file(s) failed:", file=sys.stderr)
        for prefix, message in errors[:20]:
            print(f"  {prefix}: {message}", file=sys.stderr)
        print(
            "\nThose prefixes are missing from the database. Re-download them "
            "and re-run — this script skips what is already loaded.",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
