#!/usr/bin/env python3
"""Check every local range file against the size the API says it should be.

    loader/verify-remote.py --source ~/hibp/pwnedpasswords

The last gap that nothing else closes. repair.sh finds truncation by file size
and by a malformed final line, and verify.py finds any disagreement between the
database and the files — but a file cut off exactly on a line boundary, and
never re-fetched, is well formed, can be a normal size, and matches a database
that was loaded from it. Every local check agrees, and all of them are wrong.

The API serves an accurate Content-Length, so a HEAD per prefix settles it.
That is 1,048,576 requests, which sounds worse than it is: they are ~100 ms
each, connections are reused, and at 48 threads the whole corpus takes well
under an hour.

Prints the prefixes whose local size disagrees. Feed them to repair.sh, then
re-run load.py and verify.py --fix.
"""

from __future__ import annotations

import argparse
import http.client
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST = "api.pwnedpasswords.com"
PREFIX_FILE = re.compile(r"^([0-9A-Fa-f]{5})\.txt$")

local = threading.local()
printed = threading.Lock()


def connection(addr: str) -> http.client.HTTPSConnection:
    """One reused TLS connection per thread.

    Connecting by address with server_hostname set keeps SNI and certificate
    validation correct while resolving the name exactly once for the whole run
    — which matters on a host whose primary resolver is dead and costs ten
    seconds a lookup.
    """
    conn = getattr(local, "conn", None)
    if conn is None:
        # Built with the hostname, so the Host header, the SNI and the
        # certificate check are all against the real name — then the socket
        # factory is replaced to dial the address that was resolved once at
        # startup.
        #
        # The obvious shortcut, HTTPSConnection(addr) with conn.host reassigned
        # afterwards, does NOT work: http.client connects to self.host, so
        # reassigning it sends every connection back through the resolver. That
        # cost 15 of the first 200 probes, as timeouts rather than as errors.
        conn = http.client.HTTPSConnection(
            HOST, 443, timeout=60,
            context=ssl.create_default_context(),
            blocksize=65536,
        )
        conn._create_connection = (
            lambda address, timeout=None, source_address=None:
            socket.create_connection((addr, 443), 30)
        )
        local.conn = conn
    return conn


def drop() -> None:
    """Discard this thread's connection so the next call builds a fresh one."""
    conn = getattr(local, "conn", None)
    local.conn = None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


HEADERS = {
    "Host": HOST,
    "Accept-Encoding": "identity",   # or content-length describes the gzip
    "User-Agent": "pwned-verify",
}


def remote_length(prefix: str, addr: str, tries: int = 4) -> int | None:
    """The Content-Length the API reports for a range.

    HEAD first, because the body is ~77 KB and the connection can be reused
    when nothing is transferred. But **Cloudflare answers 405 to HEAD whenever
    the object is a cache MISS** — measured at 15 of the first 200 prefixes,
    every one of them cf-cache-status: MISS — so the origin, which does not
    allow the method, is what replies.

    The fallback is a GET whose body is never read: the headers carry the
    length, and abandoning the response costs a new connection but not 77 KB.
    A Range request would be neater and does not work — the server ignores it
    and answers 200 with the whole object.
    """
    for attempt in range(tries):
        try:
            conn = connection(addr)
            conn.request("HEAD", f"/range/{prefix}", headers=HEADERS)
            response = conn.getresponse()
            response.read()

            if response.status == 405:
                # Cache miss. Ask again with a method the origin accepts, take
                # the length from the headers, and drop the connection rather
                # than draining a body we do not want.
                conn.request("GET", f"/range/{prefix}", headers=HEADERS)
                response = conn.getresponse()
                length = response.getheader("content-length")
                drop()
                if response.status != 200 or length is None:
                    raise OSError(f"HTTP {response.status} on GET")
                return int(length)

            if response.status != 200:
                raise OSError(f"HTTP {response.status}")
            return int(response.getheader("content-length"))
        except Exception:
            # A reused connection the server has closed raises on the next
            # request; drop it and let the retry build a fresh one.
            drop()
            if attempt == tries - 1:
                return None
            time.sleep(0.5 * (attempt + 1))
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source", required=True, type=Path)
    ap.add_argument("--jobs", type=int, default=48)
    ap.add_argument("--out", type=Path, help="write mismatched prefixes here")
    args = ap.parse_args()

    files = {
        p.stem.upper(): p.stat().st_size
        for p in args.source.iterdir()
        if PREFIX_FILE.match(p.name)
    }
    print(f"{len(files):,} local files")

    addr = socket.getaddrinfo(HOST, 443, socket.AF_INET)[0][4][0]
    print(f"{HOST} -> {addr}, {args.jobs} threads")

    prefixes = sorted(files)
    mismatched: list[tuple[str, int, int]] = []
    unreachable: list[str] = []
    done = 0

    def check(prefix: str) -> None:
        nonlocal done
        remote = remote_length(prefix, addr)
        with printed:
            done += 1
            if remote is None:
                unreachable.append(prefix)
            elif remote != files[prefix]:
                mismatched.append((prefix, files[prefix], remote))
                print(f"  MISMATCH {prefix}: local {files[prefix]:,}, "
                      f"server {remote:,}")
            if done % 20000 == 0:
                print(f"  {done:,}/{len(prefixes):,}  "
                      f"{len(mismatched)} mismatched, "
                      f"{len(unreachable)} unreachable", flush=True)

    # Mapped in slices rather than in one go. Executor.map submits every task
    # up front — all 1,048,576 Futures materialised before the first request,
    # measured at ~1.9 GB of Future and _WorkItem objects for a script whose
    # real working set is ~110 MB. That is the same unbounded-queue shape that
    # OOM-killed the loader; it just happens to run on a machine with room.
    # 10,000 queued is far more than 48 threads can be starved by.
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for i in range(0, len(prefixes), 10_000):
            for _ in pool.map(check, prefixes[i:i + 10_000]):
                pass

    print(f"\nchecked {done:,}")
    print(f"  size mismatches: {len(mismatched)}")
    print(f"  unreachable:     {len(unreachable)}")

    bad = sorted([p for p, _, _ in mismatched] + unreachable)
    if args.out and bad:
        args.out.write_text("\n".join(bad) + "\n")
        print(f"\nwrote {len(bad)} prefix(es) to {args.out}")
        print("re-fetch them, then re-run load.py and verify.py --fix")

    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
