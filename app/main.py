"""A self-hosted Have I Been Pwned passwords checker.

Serves:

  GET /               the page, which hashes the password in the browser
  GET /check/{40 hex} how many times one hash appears — what the page uses
  GET /range/{5 hex}  the k-anonymity range, byte-compatible with
                      api.pwnedpasswords.com/range/{prefix}
  GET /stats          corpus size, for the footer
  GET /healthz        readiness

**The plaintext password never reaches this process.** The browser hashes it
with SHA-1 and sends the digest. That part is not negotiable — it is what the
page promises its user.

The full hash does arrive, and that is a choice rather than an oversight. This
runs on a private network, over TLS, on hardware its users own, so the
k-anonymity dance /range/ implements — send five characters, receive ~2,000
hashes, match locally — buys privacy from a server you already control, at a
cost of 78 KB a query. /check/ sends the whole hash and gets a dozen bytes back.

/range/ stays for two reasons: it is what HIBP-compatible clients speak, so
password managers and scripts can be pointed here instead, and it is there for
anyone who would rather the server could not know which hash they asked about.
"""

from __future__ import annotations

import os
import re
import struct
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from psycopg_pool import AsyncConnectionPool

# Bytes per packed record: 18 of hash tail + 4 of big-endian count.
# db/FORMAT.md is the authority on this; changing it here alone is a way to
# read 47 GB of correct data incorrectly.
RECORD = 22
SUFFIX = 18

# One record: 18 bytes skipped, then the count as big-endian uint32.
COUNT = struct.Struct(">18xI")

PREFIX = re.compile(r"^[0-9A-Fa-f]{5}$")
FULL_HASH = re.compile(r"^[0-9A-Fa-f]{40}$")

# 16^5 — a complete corpus has exactly this many prefixes.
TOTAL_PREFIXES = 1024 * 1024

# Read once at import and kept as bytes: returning a str makes Starlette encode
# 8 KB of UTF-8 on every hit, including the liveness probe every 30 seconds.
INDEX = (Path(__file__).parent / "index.html").read_bytes()

# /stats is a sequential scan, so it is cached for this many seconds.
STATS_TTL = 60
_stats_cache: dict | None = None
_stats_at = 0.0

pool: AsyncConnectionPool


@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool
    dsn = os.environ.get("PWNED_DSN")
    if not dsn:
        raise RuntimeError("PWNED_DSN is not set")

    # Small pool: one Postgres on a Pi, serving a handful of people on a LAN.
    # Every connection is a backend process on a 3.7 GiB board with
    # work_mem set per sort, so more is not better here.
    pool = AsyncConnectionPool(dsn, min_size=1, max_size=4, open=False)
    await pool.open(wait=True, timeout=30)
    yield
    await pool.close()


# docs_url/redoc_url/openapi_url set to None because FastAPI otherwise serves
# /docs, /redoc and /openapi.json without being asked. They leak nothing secret
# — the API shape is HIBP's and there is no auth or write path to discover —
# but an interactive request builder is more surface than a password checker
# needs, and three endpoints nobody decided to publish is the wrong default.
app = FastAPI(
    title="pwned",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def unpack(payload: bytes) -> str:
    """Packed payload -> the text body HIBP's range endpoint returns.

    Each record's stored 18 bytes are hex characters 5..40 of the digest, so
    the first hex character repeats the last character of the prefix. HIBP
    publishes characters 6..40, hence the offset of 1 into each record's hex.

    Hex-encodes the whole payload once rather than slicing and encoding per
    record: 44 hex characters per 22-byte record, so record i's tail is the
    35 characters at i*44+1. The obvious per-record form allocates six objects
    a record, ~11,000 per request, and measured 1.7x slower.
    """
    text = payload.hex().upper()
    tails = (text[i : i + 35] for i in range(1, len(text), 2 * RECORD))
    counts = (str(c) for (c,) in COUNT.iter_unpack(payload))
    # CRLF, like the upstream API, so that a client diffing the two responses
    # byte for byte finds no difference.
    return "\r\n".join(map(":".join, zip(tails, counts)))


@app.get("/", response_class=HTMLResponse)
async def index() -> Response:
    return HTMLResponse(INDEX)


@app.get("/range/{prefix}", response_class=PlainTextResponse)
async def range_(prefix: str) -> Response:
    if not PREFIX.match(prefix):
        raise HTTPException(400, "prefix must be exactly five hex characters")

    async with pool.connection() as conn, conn.cursor() as cur:
        # `hashes` is not selected: it is length(payload)/22 by table CHECK, so
        # asking for it only invites the two to disagree.
        await cur.execute(
            "SELECT payload FROM pwned_range WHERE prefix = %s",
            (prefix.upper(),),
        )
        row = await cur.fetchone()

    # An unknown prefix means an empty range, not an error — that is what
    # upstream does, and a client checking a password whose prefix happens to
    # be absent should conclude "not found", not "the service is broken".
    body = unpack(row[0]) if row else ""

    return PlainTextResponse(
        body,
        headers={
            # The corpus changes only when it is reloaded, and the response is
            # ~78 KB. Worth caching, but not for so long that a reload takes a
            # day to become visible.
            "Cache-Control": "public, max-age=3600",
            "Access-Control-Allow-Origin": "*",
        },
    )


@app.get("/check/{digest}")
async def check(digest: str) -> dict:
    """How many times this SHA-1 digest appears in the corpus.

    The page sends the whole hash here rather than the five-character prefix
    /range/ takes. That is a deliberate choice for a service on a private
    network, over TLS, on hardware its users own: it turns a 78 KB response
    into a dozen bytes and moves the binary search onto the machine that
    already has the data.

    The trade is that the server could, in principle, record which hash was
    asked about. /range/ still exists for anyone who would rather it could not
    — and for HIBP-compatible clients, which speak that and not this.

    The plaintext password is still never sent. It is hashed in the browser,
    and the hash is all that arrives.
    """
    if not FULL_HASH.match(digest):
        raise HTTPException(400, "expected 40 hex characters of SHA-1")

    # Timed around the database work only — waiting for a pool connection
    # included, since a query that had to queue really did take that long.
    # What this deliberately excludes is the network, so the number the page
    # shows is this server's doing and not the LAN's or the browser's.
    started = time.perf_counter()

    async with pool.connection() as conn, conn.cursor() as cur:
        await cur.execute("SELECT pwned_count(decode(%s, 'hex'))", (digest,))
        (count,) = await cur.fetchone()

    elapsed_ms = (time.perf_counter() - started) * 1000

    return {"count": count, "pwned": count > 0, "ms": round(elapsed_ms, 1)}


@app.get("/stats")
async def stats() -> Response:
    """Corpus size, for the line in the page footer.

    Cached, because this is the one endpoint that cannot use an index:
    sum(hashes) is a sequential scan of all 1,048,576 rows — ~63 MB of heap
    and a million tuple deforms — and the page fires it on every load. The
    numbers only change when the loader runs, so a minute of staleness costs
    nothing and turns every page view after the first into no database work
    at all.

    sum(hashes) does at least stay out of the payload: 45 GB of it is out of
    line in TOAST and never touched. See the note on the column in
    db/schema.sql.
    """
    global _stats_cache, _stats_at

    now = time.monotonic()
    if _stats_cache is None or now - _stats_at > STATS_TTL:
        async with pool.connection() as conn, conn.cursor() as cur:
            await cur.execute(
                "SELECT count(*), coalesce(sum(hashes), 0) FROM pwned_range"
            )
            prefixes, hashes = await cur.fetchone()

        _stats_cache = {
            "prefixes": prefixes,
            "prefixes_expected": TOTAL_PREFIXES,
            "complete": prefixes == TOTAL_PREFIXES,
            "hashes": int(hashes),
        }
        _stats_at = now

    return JSONResponse(
        _stats_cache, headers={"Cache-Control": f"public, max-age={STATS_TTL}"}
    )


@app.get("/healthz", response_class=PlainTextResponse)
async def healthz() -> str:
    # Touches the table, not just the connection. `SELECT 1` would prove only
    # that Postgres is reachable, and the pod would report ready against a
    # database where db/schema.sql had never been applied — every /check/ then
    # 500s on pwned_count() not existing. Reading from pwned_range makes
    # readiness mean "this pod can answer", which is what the probe is for.
    async with pool.connection() as conn, conn.cursor() as cur:
        await cur.execute("SELECT 1 FROM pwned_range LIMIT 1")
        await cur.fetchone()
    return "ok"
