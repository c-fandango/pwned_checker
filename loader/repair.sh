#!/usr/bin/env bash
#
# Re-download prefix files that the downloader left truncated.
#
#   loader/repair.sh <download-dir> [size-threshold]
#
# PwnedPasswordsDownloader reported success on a run that nonetheless left 201
# files short and one empty, spread across the whole keyspace. A short file is
# not a loud failure: it parses, it loads, and it makes the checker answer "not
# pwned" for every password in the part of the range that is missing.
#
# The check is statistical, and it is sound because SHA-1 spreads hashes evenly
# over prefixes no matter what the passwords are. Across 1,048,576 files the
# sizes are tightly normal — mean 77,464 bytes, standard deviation 1,803 — so a
# file below 72,000 bytes is more than three standard deviations out, and one
# below 63,000 is beyond anything the distribution produces. Measured on
# 2026-08-16: 201 files below 63,000 and none at all between 63,000 and 70,000,
# which is the gap between the two populations.
#
# It cannot catch a truncation that happens to land inside the normal range —
# roughly one in ten of them. loader/load.py re-runs this check at load time
# and refuses to load an outlier; for certainty rather than confidence, see the
# Content-Length verification described in the README.
#
# Safe to re-run: it only replaces a file when curl reports a complete
# transfer, so an interrupted repair leaves the original in place rather than a
# worse version of it.
set -euo pipefail

DIR=${1:?usage: repair.sh <download-dir>}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# Both checks in one pass, because both need to visit every file anyway.
#
# The size test is relative to the median, matching loader/load.py's
# SHORT_FRACTION exactly — this used to be an absolute 72,000 bytes here and
# 0.62 x median (~48,000) there, so the two disagreed about thousands of files
# and this script re-fetched the ~19 genuinely-short ranges on every run. The
# absolute form is also the bug load.py's comment warns about: a range was
# ~30,000 bytes at v8 and is ~77,500 now, so a fixed floor condemns the whole
# corpus the next time it grows.
#
# The last-line test is the one that is not a heuristic. Every line is rigidly
# "<35 hex chars>:<digits>", so a partial final line is proof of truncation
# rather than evidence of it. It matters because the size test misses exactly
# the truncations that are nearly complete: 61 files were caught this way on
# 2026-08-17 at ~72,600 bytes, comfortably inside the normal distribution, each
# ending mid-hash. A random cut lands inside a line about 39 times in 40.
#
# Neither can see a cut that lands exactly on a line boundary — that needs
# loader/verify-remote.py, which asks the API for the true size.
#
# Only the tail of each file is read. Reading them whole to look at the last
# 40 bytes meant 79 GB of I/O to inspect ~42 MB, and the download directory is
# usually the slowest disk in the house.
python3 - "$DIR" <<'PY' > "$WORK/suspects"
import os, re, statistics, sys

SHORT_FRACTION = 0.62          # keep in step with loader/load.py
ok = re.compile(rb'^[0-9A-F]{35}:[0-9]+$')

entries = [e for e in os.scandir(sys.argv[1]) if e.name.endswith('.txt')]
sizes = sorted(e.stat().st_size for e in entries)
floor = statistics.median(sizes) * SHORT_FRACTION if len(entries) >= 100 else 0
print(f'{len(entries):,} files, median {statistics.median(sizes):,.0f} bytes, '
      f'floor {floor:,.0f}', file=sys.stderr)

short = malformed = 0
for e in sorted(entries, key=lambda e: e.name):
    size = e.stat().st_size
    with open(e.path, 'rb') as f:
        f.seek(max(0, size - 64))
        last = f.read().rsplit(b'\n', 1)[-1].rstrip(b'\r')
    bad_size, bad_line = size < floor, not ok.match(last)
    short += bad_size
    malformed += bad_line
    if bad_size or bad_line:
        print(e.name[:-4])
print(f'{short} below the floor, {malformed} with a malformed final line',
      file=sys.stderr)
PY

count=$(wc -l < "$WORK/suspects")
echo "$count to re-fetch"
[[ "$count" -eq 0 ]] && { echo "nothing to repair"; exit 0; }

# Have I Been Pwned rate-limits an address that has just pulled the whole
# corpus — measured at a flat 20s per request afterwards, against 139 requests
# a second during the download itself. Parallelism is the only lever that does
# anything against a fixed delay.
fetch() {
  local prefix=$1 dir=$2
  # --fail on an HTTP error, and curl exits 18 on a body shorter than the
  # Content-Length it was promised. Either way the file is not moved into
  # place, which is the entire safety property here.
  if curl -sf --retry 5 --retry-all-errors --retry-delay 5 -m 300 \
          -o "$dir/$prefix.txt.new" \
          "https://api.pwnedpasswords.com/range/$prefix"; then
    mv "$dir/$prefix.txt.new" "$dir/$prefix.txt"
    echo "ok $prefix $(stat -c%s "$dir/$prefix.txt")"
  else
    rm -f "$dir/$prefix.txt.new"
    echo "FAIL $prefix"
  fi
}
export -f fetch

xargs -P 48 -I{} bash -c 'fetch "$@"' _ {} "$DIR" < "$WORK/suspects" | tee "$WORK/results"

echo
echo "repaired: $(grep -c '^ok' "$WORK/results" || true)"
echo "failed:   $(grep -c '^FAIL' "$WORK/results" || true)"
echo
# Re-run the detection rather than re-deriving the threshold here, so there is
# exactly one definition of "suspect" in this script. A clean corpus prints
# nothing but the summary line on stderr.
echo "still suspect after repair:"
python3 - "$DIR" <<'PY'
import os, re, statistics, sys
SHORT_FRACTION = 0.62
ok = re.compile(rb'^[0-9A-F]{35}:[0-9]+$')
entries = [e for e in os.scandir(sys.argv[1]) if e.name.endswith('.txt')]
floor = statistics.median(e.stat().st_size for e in entries) * SHORT_FRACTION
left = 0
for e in sorted(entries, key=lambda e: e.name):
    size = e.stat().st_size
    with open(e.path, 'rb') as f:
        f.seek(max(0, size - 64))
        last = f.read().rsplit(b'\n', 1)[-1].rstrip(b'\r')
    if size < floor or not ok.match(last):
        left += 1
        if left <= 20:
            print(f'  {e.name} {size}')
print(f'  ({left} remaining)' if left else '  none')
PY
