#!/usr/bin/env python3
"""Check a password against the self-hosted pwned-passwords corpus.

    ./pwned.py                      prompt, without echoing
    ./pwned.py --stdin < list.txt   one password per line
    ./pwned.py --hash 5BAA61E4...   a SHA-1 digest you already have

Standard library only, so it runs anywhere Python does with nothing installed.

This used to connect straight to Postgres and run

    select count from cracked_passwords where hash = '<the whole hash>'

which is gone for two reasons. The schema changed — see db/FORMAT.md — and,
more to the point, that query sent the full hash of the password across the
network and into the database's statement log. This asks for the first five
characters of the hash instead, gets back the ~2,000 hashes that share them,
and finds the answer locally. The server learns a prefix that fits about two
thousand passwords, and never learns which.

That is the same k-anonymity scheme haveibeenpwned.com uses, and PWNED_URL can
be pointed at either:

    PWNED_URL=https://api.pwnedpasswords.com ./pwned.py
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import re
import sys
import urllib.error
import urllib.request

DEFAULT_URL = os.environ.get("PWNED_URL", "http://192.168.1.232:8080")


def fetch_range(base: str, prefix: str, timeout: float) -> str:
    request = urllib.request.Request(
        f"{base.rstrip('/')}/range/{prefix}",
        headers={"User-Agent": "pwned.py"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")


def check_digest(digest: str, base: str, timeout: float) -> tuple[int, int]:
    """(occurrences, hashes compared) for a 40-character SHA-1 digest."""
    lines = [line for line in fetch_range(base, digest[:5], timeout).splitlines()
             if line]
    suffix = digest[5:]
    for line in lines:
        candidate, _, count = line.partition(":")
        if candidate == suffix:
            return int(count), len(lines)
    return 0, len(lines)


def check(password: str, base: str, timeout: float) -> tuple[int, int]:
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return check_digest(digest, base, timeout)


def report(label: str, count: int, compared: int) -> None:
    if count:
        print(f"{label}: PWNED — seen {count:,} times")
    else:
        print(f"{label}: not found (compared against {compared:,} hashes)")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Check a password against the self-hosted pwned corpus.",
        epilog=f"reads {DEFAULT_URL}, override with PWNED_URL",
    )
    ap.add_argument("--stdin", action="store_true",
                    help="read passwords from stdin, one per line")
    ap.add_argument("--hash", metavar="SHA1",
                    help="check a 40-character SHA-1 digest instead of a password")
    ap.add_argument("--timeout", type=float, default=15.0)
    args = ap.parse_args()

    try:
        if args.hash:
            digest = args.hash.strip().upper()
            if not re.fullmatch(r"[0-9A-F]{40}", digest):
                print("--hash wants 40 hex characters", file=sys.stderr)
                return 2
            count, compared = check_digest(digest, DEFAULT_URL, args.timeout)
            report(digest, count, compared)
            return 1 if count else 0

        if args.stdin:
            # Deliberately not printing the passwords back: this mode exists for
            # auditing a list, and echoing it turns a private file into terminal
            # scrollback and CI logs.
            worst = 0
            for n, line in enumerate(sys.stdin, 1):
                password = line.rstrip("\n")
                if not password:
                    continue
                count, compared = check(password, DEFAULT_URL, args.timeout)
                report(f"line {n}", count, compared)
                worst = max(worst, count)
            return 1 if worst else 0

        # getpass rather than input(): no echo, and nothing left in the shell
        # history the way a command-line argument would be.
        password = getpass.getpass("password: ")
        if not password:
            print("nothing entered", file=sys.stderr)
            return 2

        count, compared = check(password, DEFAULT_URL, args.timeout)
        report("password", count, compared)
        return 1 if count else 0

    except urllib.error.URLError as exc:
        print(f"cannot reach {DEFAULT_URL}: {exc.reason}", file=sys.stderr)
        print("is the service up?  kubectl -n pwned get pods", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
