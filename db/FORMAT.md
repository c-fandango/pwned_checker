# The payload format

`pwned_range.payload` is a packed binary array. This file is the only thing
that makes it readable, so it lives next to the schema rather than in a
comment somewhere. A condensed copy is also in the `pwned_meta` table, so the
database explains itself even with no repository to hand.

## One row per prefix

A SHA-1 digest is 40 hex characters. Have I Been Pwned splits every hash into
the first 5 and the remaining 35, and publishes one HTTP range per 5-character
prefix:

```
password
   │ SHA-1
   ▼
5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
└───┘└─────────────────────────────────┘
5BAA6   1E4C9B93F3F0682250B6CF8331B7EE68FD8
prefix              suffix
```

There are 16⁵ = 1,048,576 prefixes and ~2,000 hashes under each. One table row
holds one prefix and all of its hashes.

## One record per hash

`payload` is `hashes` records laid end to end with no separators, headers or
padding. Every record is exactly **22 bytes**:

```
 offset  0                                     18        22
         ├──────────────────────────────────────┼─────────┤
         │  18 bytes: SHA-1 bytes 3..20         │ 4 bytes │
         │  (hex characters 5..40)              │  count  │
         └──────────────────────────────────────┴─────────┘
```

- **Bytes 0–17** — the tail of the digest. The first two bytes of the digest
  are dropped, because the prefix already determines them.
- **Bytes 18–21** — how many times the password has been seen, as a **big-endian
  unsigned 32-bit** integer. Big-endian so a hexdump of a record reads in the
  same direction as the hash above it.

Records are sorted ascending by their first 18 bytes, which is what makes a
binary search possible. The API returns each range already sorted, but the
loader sorts anyway: an unsorted payload does not fail, it silently reports
that a pwned password is safe.

### The repeated half-byte

5 hex characters is 2½ bytes, so the prefix does not end on a byte boundary.
Rather than pack records at half-byte offsets, the record keeps whole bytes
3..20 — which means its **first hex character repeats the last character of the
prefix**.

For prefix `5BAA6`, the record for `password` holds `61E4C9…8FD8` (36 hex
characters), where that leading `6` is the same `6` that ends `5BAA6`. It costs
half a byte per record, about 1 GB across the corpus, and buys fixed-width
records that can be indexed with a multiply.

This is the one thing to get right when reading the payload:

| | hex characters | bytes |
|---|---|---|
| full digest | 1–40 | 20 |
| prefix (the row key) | 1–5 | — |
| **stored in the record** | **5–40** | **18** |
| suffix as HIBP publishes it | 6–40 | — |

So `pwned_prefix()` drops one hex character to produce the 35-character suffix
that HIBP's API returns, and the web app's `/range/{prefix}` endpoint does the
same — the response is byte-compatible with `api.pwnedpasswords.com`.

## Worked example

`SHA1("password")` = `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`, seen
52,372,427 times.

```
row:     prefix = '5BAA6'
         hashes = 1978
         payload = 1978 x 22 = 43,516 bytes

its record, somewhere in the sorted array:
         61 E4 C9 B9 3F 3F 06 82 25 0B 6C F8 33 1B 7E E6 8F D8 │ 03 1F 5F 8B
         └──────────── bytes 3..20 of the digest ────────────┘   └─ 52372427 ─┘
```

To find it: fetch the row for `5BAA6`, then binary search the 18-byte key over
`hashes` records, comparing `payload[i*22 : i*22+18]`. About 11 comparisons.
`db/schema.sql` does this in PL/pgSQL as `pwned_count()`; `app/main.py` does the
identical thing in Python.

## Sizing

| | |
|---|---|
| Hashes | ~2.07 billion |
| Rows | 1,048,576 |
| Bytes per hash | 22 |
| `payload` total | ~46 GB |
| Heap + primary key index | ~85 MB |

The primary key index is small enough to stay in the page cache permanently,
which is the point: a lookup is one cached index probe plus one TOAST read.
