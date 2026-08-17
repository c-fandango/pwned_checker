# pwned_checker

A self-hosted Have I Been Pwned passwords checker: the whole breached-password
corpus in Postgres on the home cluster, behind a page that hashes in the
browser and never sends the password anywhere.

```
db/       schema.sql — the table, and pwned_count() to search it in SQL
          FORMAT.md  — the packed binary layout, and why it exists
loader/   download.sh       fetch the corpus
          repair.sh         find and re-fetch truncated files
          load.py           pack it into Postgres, resumably
          verify.py         database against the files, offline
          verify-remote.py  the files against the API, definitive
app/      main.py, index.html — the API and the one page
pwned.py  the command-line checker
```

What runs it is in the [homelab](../homelab) repo, not here:
`cluster/charts/postgres` for the shared database, `cluster/charts/pwned` for
this, `scripts/deploy-pwned.sh` to ship a change.

As built on 2026-08-17:

| | |
|---|---|
| Hashes | **2,068,408,781** |
| Prefixes | 1,048,576 (all of them) |
| Download | 75.7 GB, about 2 hours |
| In Postgres | **45 GB**, 82 minutes to load |
| A lookup | 25 ms warm, 118 ms cold, over the LAN to a Pi |

## The password never leaves the browser

The page computes SHA-1 locally and sends the digest to `/check/{hash}`, which
answers `{"count": 52372427, "pwned": true}`. **The plaintext is never
transmitted** — not to the server, not to the database, not into any log.

The full hash *is* sent, which is a deliberate choice for something on a
private network, behind TLS, on hardware you own. The alternative is the
k-anonymity scheme HIBP uses, and it is still implemented:

| | sends | receives | hides the hash from the server |
|---|---|---|---|
| `/check/{40 hex}` | the whole hash | ~30 bytes | no |
| `/range/{5 hex}` | 5 characters | ~78 KB | yes |

`/range/` earns its place regardless of which you prefer: it returns
**byte-identical** responses to `api.pwnedpasswords.com/range/{prefix}` —
verified by diffing them — so anything that already speaks HIBP's API can be
pointed here instead. `pwned.py` deliberately uses `/range/`, which is why the
same CLI works against the real service:

```sh
PWNED_URL=https://pwned.cfandango.uk     ./pwned.py    # yours
PWNED_URL=https://api.pwnedpasswords.com ./pwned.py    # theirs
```

**`crypto.subtle` is not available**, because the page is served over plain
HTTP and the Web Crypto API only exists in a secure context. `app/index.html`
therefore carries a SHA-1 implementation of its own, used whenever
`crypto.subtle` is missing. It is checked against every standard vector plus
3,000 random-length inputs. Deleting it in favour of the browser's would break
the promise in the page footer on every machine that is not localhost.

## Rebuilding the corpus from nothing

```sh
loader/download.sh ~/hibp                 # ~2 hours, 75.7 GB
loader/repair.sh   ~/hibp/pwnedpasswords  # check it, fix what is short
psql "$PWNED_DSN" -f db/schema.sql
loader/load.py   --source ~/hibp/pwnedpasswords --dsn "$PWNED_DSN"   # ~90 min
loader/verify.py --source ~/hibp/pwnedpasswords --dsn "$PWNED_DSN" --fix
loader/load.py   --source ~/hibp/pwnedpasswords --dsn "$PWNED_DSN"   # anything --fix removed

loader/verify-remote.py --source ~/hibp/pwnedpasswords    # ~80 min, the definitive one
```

**Do not skip verify.py.** On the build of 2026-08-17 it was the only thing that
found two prefixes the database had wrong, and the section below is the story
of why.

`$PWNED_DSN` comes out of the cluster:

```sh
kubectl -n postgres get secret postgres-credentials \
  -o jsonpath='{.data.pwned-password}' | base64 -d
# postgresql://pwned:<that>@192.168.1.232:5432/pwned
```

`load.py` is resumable: it reads back which prefixes are already in and skips
them, so an interrupted run is repeated rather than restarted.

### The download lies about succeeding

**This is the one thing that will bite you.** On 2026-08-16 the downloader
exited 0, reported all 1,048,576 ranges fetched — and had written **201
truncated files and one empty one**, scattered across the keyspace.

Nothing downstream notices. A short range parses, loads, and makes the checker
answer *"not pwned"* for every password missing from it. A password checker
failing silently in that direction is the worst way for this to be wrong.

It is catchable because SHA-1 spreads hashes evenly over prefixes whatever the
passwords are, so the file sizes are tightly normal — mean 77,464 bytes,
standard deviation 1,803. The truncated files sat at 14–43 KB, seven to thirty
standard deviations out, with an empty gap between the two populations.

`loader/repair.sh` finds them and re-fetches them. It keys on curl's exit
status rather than on the result looking plausible: curl fails with 18 on a
body shorter than the `Content-Length` it was promised, so a file is only
replaced when the transfer is known to be complete. `load.py` runs the same
size check and refuses to load an outlier.

**Some ranges are genuinely short.** Nineteen files came in under 70 KB and
every one matched the `Content-Length` the API served — `046DD` really is
53,721 bytes. That is why the threshold in `load.py` is 0.62 of the median and
not something more comfortable: the largest truncation seen was 0.56 of the
median and the smallest genuine range is 0.67, so the cut has to go in that gap.

### Three checks, because each one misses something

Size alone was not enough, and finding that out took three passes:

| Check | Where | Found | Misses |
|---|---|---|---|
| File size vs the median | `repair.sh`, `load.py` | 201 truncated + 1 empty | anything cut near the end |
| Malformed final line | `repair.sh` | 61 more, at ~72,600 bytes | a cut landing on a line boundary |
| Row count vs file lines | `verify.py` | 2 more | a bad file that was never re-fetched |
| Size vs the API's `Content-Length` | `verify-remote.py` | 0 — the corpus was already clean | nothing |

The second check is not a heuristic: every line is rigidly
`<35 hex chars>:<digits>`, so a partial last line is *proof* of truncation. A
random cut lands inside a line about 39 times out of 40, which is why it caught
61 files the size check had passed — they were only ~6% short and sat well
inside the normal distribution. (59 of those were still missing from the
database and had to be loaded; the other two had already been re-fetched.)

The last 1-in-40 is the interesting one. **A file cut exactly on a line
boundary is well formed and can be a perfectly normal size**, so nothing about
the file itself gives it away. `B963C` loaded 1,849 hashes when it should have
had 1,970, and `C5961` 1,851 instead of 1,959. Re-downloading them does not fix
the database either, because `load.py` skips prefixes that are already loaded.

`verify.py` catches those by comparing what is in the database against the
files, which needs no network and takes a few minutes. `--fix` deletes the bad
rows so a re-run of the loader restores them.

It has one blind spot of its own, and it is the last one: a file that was
truncated on a line boundary *and never re-fetched* matches a database loaded
from it. Both agree, and both are wrong. Only the server can settle that, which
is what `verify-remote.py` does — a request per prefix, comparing the local
size against the `Content-Length` the API reports. On 2026-08-17 it checked all
1,048,576 and found **0 mismatches and 0 unreachable**, which is what makes
this corpus known-good rather than believed-good.

Two things make that practical, and both were initially got wrong here:

- **It is not slow.** An earlier note in this file claimed Have I Been Pwned
  rate-limits you to 20 seconds a request after a full download. That was
  false — it was a dead DNS server on the machine doing the measuring, adding a
  flat 10 s to every uncached lookup. Resolved properly, the API answers in
  ~100 ms and the full pass runs at 215 requests a second, about 80 minutes.
- **HEAD is not enough.** Cloudflare answers **405 to HEAD whenever the object
  is a cache MISS** — 15 of the first 200 tried, every one of them
  `cf-cache-status: MISS`, because the origin does not allow the method. The
  fallback is a GET whose body is never read. A `Range` request would be
  tidier and is ignored: the server answers 200 with the whole object.

Between them, `verify.py` needs no network and runs in minutes, and
`verify-remote.py` is the one to run before trusting this for anything that
matters.

## Why the table is not one row per hash

The obvious `(hash bytea, count int)` table stores 24 bytes of data per row and
spends another 36 on the tuple header, alignment and the page's line pointer.
At 2.07 billion rows that is **124 GB** — against 138 GB free on the disk — and
2.07 billion inserts, which is an overnight job on a Raspberry Pi.

Grouping by prefix pays the per-row overhead 1,048,576 times instead of 2.07
billion, and drops the repeated prefix entirely:

```sql
CREATE TABLE pwned_range (
    prefix  text    PRIMARY KEY,   -- '5BAA6'
    hashes  integer NOT NULL,      -- 1978
    payload bytea   NOT NULL       -- 1978 x 22 bytes, sorted
);
```

**~47 GB, 90 minutes, and the primary key index is small enough to stay in RAM
permanently.** A lookup is one cached index probe and one TOAST read.

The cost is that `WHERE hash = ...` is not a thing you can write. `pwned_count()`
in `db/schema.sql` does the binary search in PL/pgSQL so the database is still
usable from psql on its own:

```
=> SELECT pwned_count(digest('password', 'sha1'));
 pwned_count
-------------
    52372427
```

`db/FORMAT.md` documents the byte layout, and a condensed copy is in the
`pwned_meta` table, so the payload is not an undocumented blob to whoever finds
it next.

## Where it is reached

**https://pwned.cfandango.uk** — a real Let's Encrypt certificate, on a name
that resolves publicly to the *private* address 192.168.1.232, so it works
anywhere on the LAN and nowhere else. Same arrangement as filmbook and the app
store.

**http://192.168.1.232:8080** — every node's address answers, via klipper-lb.
Kept alongside the Ingress on purpose: it is the route that still works when
DNS is wrong, when the certificate has expired, or when Traefik is itself the
problem. On the one service here whose job is to be trusted with passwords,
that is worth a second line of YAML.

The full reasoning, including why an Ingress on an invented `.lan` name cannot
work here (Traefik **permanently** redirects HTTP to HTTPS, so the browser is
301'd to a name it has no certificate for, and caches it), lives once in
`homelab/cluster/charts/pwned/values.yaml`.
