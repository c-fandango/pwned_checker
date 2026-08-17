-- The pwned-passwords corpus, one row per five-hex-character prefix.
--
-- Run against the `pwned` database as the `pwned` role. Idempotent: it can be
-- re-run over a loaded database without destroying anything.
--
--   psql "$PWNED_DSN" -f db/schema.sql
--
-- WHY THIS SHAPE AND NOT ONE ROW PER HASH
--
-- There are ~2.07 billion hashes. A (hash bytea, count int) table stores 24
-- bytes of data per row and spends another 36 on the tuple header, alignment
-- padding and the page's line pointer — 60 bytes a row, ~124 GB, against 138 GB
-- free on the disk this lives on. It is also 2.07 billion inserts, which on a
-- Raspberry Pi is an overnight job.
--
-- Grouping by prefix pays the per-row overhead 1,048,576 times instead of 2.07
-- billion times and drops the repeated prefix entirely. ~47 GB, about an hour
-- to load, and a lookup is one primary key hit against an index small enough to
-- stay in RAM permanently.
--
-- The cost is that you cannot write `WHERE hash = ...`. pwned_count() below is
-- the replacement, and db/FORMAT.md describes the byte layout so that the
-- payload is not an undocumented blob.

-- digest(..., 'sha1'). Postgres has built-in sha256 and friends but
-- deliberately no sha1, it being long dead for signatures — which is not a
-- problem here, where it is an index key for a corpus that is published in
-- SHA-1 and nothing else. pgcrypto is a trusted extension, so the database
-- owner can create it without being superuser.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS pwned_range (
    -- Upper-case hex, e.g. '5BAA6'.
    --
    -- text rather than char(5): bpchar compares by blank-padding its operands,
    -- so 'ABC' and 'ABC  ' are equal in it, and the CHECK below is a more
    -- honest way to say "exactly five hex characters" than a width that does
    -- not actually enforce one.
    --
    -- The C collation because this is an identifier being compared for
    -- equality, not text being sorted for a human: it makes the comparison a
    -- memcmp and takes locale changes out of the picture entirely.
    prefix  text COLLATE "C" PRIMARY KEY CHECK (prefix ~ '^[0-9A-F]{5}$'),

    -- Number of records packed into payload — i.e. length(payload) / 22.
    -- Redundant on purpose. It is the loop bound for the binary search, and
    -- keeping it in the heap means `SELECT sum(hashes) FROM pwned_range` can
    -- answer "how big is the corpus" without detoasting 47 GB to count.
    hashes  integer NOT NULL CHECK (hashes > 0),

    -- Fixed-width records, sorted ascending. See db/FORMAT.md.
    payload bytea   NOT NULL,

    CONSTRAINT payload_is_whole_records CHECK (length(payload) = hashes * 22)
);

-- EXTERNAL means "store out of line, do not try to compress".
--
-- The default (EXTENDED) would run every 43 KB payload through LZ4 or pglz on
-- the way in and back out on the way out. The payload is 18 bytes of SHA-1
-- output per record — uniformly random, incompressible by construction — so
-- that is CPU spent on both the load and every read to achieve nothing. On a
-- Pi that is not a rounding error.
--
-- It also makes substring() on the payload cheap: an uncompressed out-of-line
-- value can be sliced by fetching only the TOAST chunks that cover the bytes
-- asked for, where a compressed one has to be fetched and inflated in full.
ALTER TABLE pwned_range ALTER COLUMN payload SET STORAGE EXTERNAL;

-- What was loaded, and the constants the payload format depends on. This
-- exists so the table is self-describing to someone who finds it in three
-- years with no repository to hand.
CREATE TABLE IF NOT EXISTS pwned_meta (
    key   text PRIMARY KEY,
    value text NOT NULL
);

INSERT INTO pwned_meta (key, value) VALUES
    ('format',        'pwned_range.payload = hashes x 22-byte records, sorted ascending: '
                      '18 bytes = SHA-1 bytes 3..20 (hex chars 5..40, so the last hex '
                      'character of the prefix is repeated); 4 bytes = occurrence count, '
                      'big-endian unsigned. See db/FORMAT.md.'),
    ('record_bytes',  '22'),
    ('suffix_bytes',  '18'),
    ('count_bytes',   '4'),
    ('source',        'https://api.pwnedpasswords.com/range, via HaveIBeenPwned/PwnedPasswordsDownloader'),
    ('hash_algorithm','SHA-1')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;


-- A four-byte big-endian unsigned integer out of a bytea, at a byte offset.
--
-- The occurrence count is stored this way (db/FORMAT.md), and the arithmetic
-- was previously written out at both call sites — six magic constants each,
-- with count_bytes declared in pwned_meta as if it were configurable. A
-- LANGUAGE sql function is inlined by the planner, so pwned_prefix() pays
-- nothing per row for the tidiness.
CREATE OR REPLACE FUNCTION pwned_be32(blob bytea, at integer) RETURNS integer
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT get_byte(blob, at)     * 16777216
         + get_byte(blob, at + 1) * 65536
         + get_byte(blob, at + 2) * 256
         + get_byte(blob, at + 3);
$$;


-- How many times a password with this SHA-1 digest appears in the corpus.
-- Returns 0 for a hash that is not in it.
--
--   SELECT pwned_count(digest('password', 'sha1'));   -- 52372427
--
-- The binary search here is the same one the web application does; it is
-- duplicated in SQL so that the database remains usable with nothing but psql.
CREATE OR REPLACE FUNCTION pwned_count(hash bytea) RETURNS integer
LANGUAGE plpgsql STABLE PARALLEL SAFE AS $$
DECLARE
    target  bytea;
    blob    bytea;
    n       integer;
    lo      integer := 0;
    hi      integer;
    mid     integer;
BEGIN
    IF length(hash) <> 20 THEN
        RAISE EXCEPTION 'expected a 20-byte SHA-1 digest, got % bytes', length(hash)
            USING HINT = 'digest(''password'', ''sha1''), not the hex text of it';
    END IF;

    -- substring() on bytea is 1-indexed: bytes 3..20 are the 18 the payload
    -- stores. Bytes 1 and 2 are dropped because they are already known from
    -- the prefix; the top half of byte 3 is known too, but half a byte is not
    -- a thing a fixed-width record can save.
    target := substring(hash from 3 for 18);

    SELECT r.hashes, r.payload INTO n, blob
      FROM pwned_range r
     WHERE r.prefix = upper(substring(encode(hash, 'hex') from 1 for 5));

    IF n IS NULL THEN
        RETURN 0;              -- no such prefix: nothing in the corpus at all
    END IF;

    -- Lower-bound binary search: after the loop, lo is the first record whose
    -- 18 bytes are >= target, which is the only place target can be.
    hi := n;
    WHILE lo < hi LOOP
        mid := (lo + hi) / 2;
        IF substring(blob from mid * 22 + 1 for 18) < target THEN
            lo := mid + 1;
        ELSE
            hi := mid;
        END IF;
    END LOOP;

    IF lo >= n OR substring(blob from lo * 22 + 1 for 18) <> target THEN
        RETURN 0;
    END IF;

    -- get_byte is 0-indexed, so the count of the record at lo starts at byte
    -- offset lo*22 + 18. `blob` is a local variable and already detoasted, so
    -- the reads inside pwned_be32 are free here — unlike in pwned_prefix(),
    -- where the same call against a stored column is anything but.
    RETURN pwned_be32(blob, lo * 22 + 18);
END $$;


-- Every hash under one prefix, unpacked. This is the k-anonymity range in the
-- same form Have I Been Pwned publishes it, and it is what the web application
-- serves — though the application reads the payload and unpacks it itself
-- rather than calling this, to keep the work off the Pi's database.
--
--   SELECT * FROM pwned_prefix('5BAA6') ORDER BY count DESC LIMIT 5;
CREATE OR REPLACE FUNCTION pwned_prefix(want text)
RETURNS TABLE (suffix text, count integer)
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT
        -- The stored 18 bytes are hex characters 5..40 of the full hash, so
        -- the first of them duplicates the last character of the prefix. HIBP
        -- publishes the 35-character suffix, hex characters 6..40, so drop it.
        substring(encode(s.rec, 'hex') from 2 for 35),
        pwned_be32(s.rec, 18)
      FROM pwned_range r,
           generate_series(0, r.hashes - 1) AS i,
           -- Slice each 22-byte record ONCE into `rec`, then read it five
           -- times. Written the obvious way — get_byte(r.payload, ...) per
           -- field — this is quadratic: substring() on a bytea does a partial
           -- detoast, but get_byte() takes PG_GETARG_BYTEA_PP and detoasts the
           -- WHOLE 40 KB payload, four times per output row. That is ~7,400
           -- full detoasts to build one 78 KB response.
           --
           -- OFFSET 0 is load-bearing, not decoration: without it the planner
           -- inlines the subquery and re-slices for every reference, which
           -- gives back most of the win. Measured on a 1,844-record payload:
           -- 46.5 ms as it was, 16.4 ms inlined, 4.5 ms with this fence.
           LATERAL (SELECT substring(r.payload from i * 22 + 1 for 22) AS rec
                     OFFSET 0) s
     WHERE r.prefix = upper(want);
$$;


-- Convenience for a human at a psql prompt.
--
--   SELECT pwned_password('hunter2');
--
-- NOTE THAT THIS SENDS THE PLAINTEXT PASSWORD TO THE SERVER, which is exactly
-- what the rest of this system is built to avoid — the web UI hashes in the
-- browser and sends five characters. The plaintext travels the LAN in clear
-- (there is no TLS on 5432) and lands in the server log if the statement is
-- slow enough to be logged. Fine for checking a password you are about to
-- throw away; not fine for one you are still using.
CREATE OR REPLACE FUNCTION pwned_password(password text) RETURNS integer
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT pwned_count(digest(password, 'sha1'));
$$;
