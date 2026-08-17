#!/usr/bin/env python3
"""Check that the database matches the downloaded corpus.

    loader/verify.py --source ~/hibp/pwnedpasswords --dsn "$PWNED_DSN"

Two passes:

  every prefix   the row's `hashes` against the file's line count
  a sample       the row's payload re-packed from the file, byte for byte

The first is cheap enough to run over all 1,048,576 files and is what catches
the failure that nothing else does. loader/repair.sh finds truncated files by
size and by a malformed final line, but a file cut off exactly on a line
boundary is well formed and can be within a normal size — it loads, and the
checker then answers "not pwned" for the hashes it is missing. Re-fetching such
a file does not fix the database either, because load.py skips prefixes that
are already loaded. Comparing counts finds both.

Anything this reports is repaired by deleting those rows and re-running the
loader; --fix does exactly that.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import random
import sys
from pathlib import Path

import psycopg

# The loader is the authority on the packed format, and this file exists to
# check the loader. Re-implementing pack() here would only prove that the
# database matches *this* file's idea of the format — and the copy that used to
# live here had already drifted: it skipped the sort that pack() applies to an
# unsorted range, so a byte-for-byte comparison could condemn a correct row and
# --fix would delete it.
#
# Same directory, so sys.path[0] already covers it when run as a script.
from load import PREFIX_FILE, RECORD, pack, source_files


def line_count(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    # The files use CRLF and have no trailing newline, so the number of lines
    # is one more than the number of separators. bytes.count is C, which
    # matters when this runs over 75 GB.
    return (path.stem.upper(), data.count(b"\n") + 1 if data else 0)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True, type=Path)
    ap.add_argument("--dsn", default=os.environ.get("PWNED_DSN"))
    ap.add_argument("--sample", type=int, default=300,
                    help="prefixes to compare byte for byte")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) - 1))
    ap.add_argument("--fix", action="store_true",
                    help="delete mismatched rows so load.py will redo them")
    args = ap.parse_args()

    if not args.dsn:
        print("no --dsn and no PWNED_DSN", file=sys.stderr)
        return 2

    files = source_files(args.source)
    print(f"{len(files):,} files, reading line counts")

    with psycopg.connect(args.dsn) as conn:
        with conn.cursor() as cur:
            # dict(cur) rather than dict(cur.fetchall()): psycopg yields row by
            # row, where fetchall() first materialises a list of 1,048,576
            # tuples — ~67 MB of transient garbage on top of the dict itself.
            cur.execute("SELECT prefix, hashes FROM pwned_range")
            rows = dict(cur)
        print(f"{len(rows):,} rows in pwned_range")

        missing, mismatched, seen = [], [], set()
        with multiprocessing.Pool(args.jobs) as pool:
            for prefix, count in pool.imap_unordered(
                line_count, files, chunksize=256
            ):
                seen.add(prefix)
                stored = rows.get(prefix)
                if stored is None:
                    missing.append(prefix)
                elif stored != count:
                    mismatched.append((prefix, stored, count))

        # `seen` was accumulated above for free. Rebuilding it as
        # {p.stem.upper() for p in files} would allocate a million fresh
        # strings to recompute what the workers already returned.
        extra = sorted(rows.keys() - seen)

        print(f"\n  missing from the database: {len(missing):,}")
        print(f"  count mismatches:          {len(mismatched):,}")
        print(f"  rows with no file:         {len(extra):,}")

        for prefix, stored, count in mismatched[:10]:
            print(f"    {prefix}: database {stored:,}, file {count:,}")

        # Byte-for-byte on a sample. The count check would pass a file whose
        # hashes were right in number but wrong in content; this would not.
        print(f"\nre-packing {args.sample} random prefixes to compare payloads")
        bad_payload = []
        sample = random.sample(files, min(args.sample, len(files)))
        with conn.cursor() as cur:
            # One round trip for the whole sample rather than one per prefix.
            cur.execute(
                "SELECT prefix, payload FROM pwned_range WHERE prefix = ANY(%s)",
                ([p.stem.upper() for p in sample],),
            )
            stored = dict(cur)

        for path in sample:
            prefix, count, payload = pack(path)
            if count < 0:
                bad_payload.append(f"{prefix} (unreadable: {payload})")
            elif stored.get(prefix) != payload:
                bad_payload.append(prefix)

        print(f"  payload mismatches: {len(bad_payload)}")
        for prefix in bad_payload[:10]:
            print(f"    {prefix}")

        broken = sorted(
            {p for p, _, _ in mismatched} | set(bad_payload)
        )
        if args.fix and broken:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM pwned_range WHERE prefix = ANY(%s)", (broken,)
                )
            conn.commit()
            print(f"\ndeleted {len(broken)} row(s); re-run load.py to restore them")

    total_bad = len(missing) + len(mismatched) + len(extra) + len(bad_payload)
    if total_bad == 0:
        print("\nthe database matches the corpus")
    return 1 if total_bad else 0


if __name__ == "__main__":
    sys.exit(main())
