# Strata: the database format

Strata is the name for swivy's local vulnerability database format — an
immutable, memory-mapped, ecosystem-major search index over the OSV.dev
corpus. It is not a general-purpose database engine: there's no
write-ahead log, no transactions, and — deliberately — no lock anywhere a
reader can reach.

## The shape of a database

```text
$XDG_CACHE_HOME/swivy/db/
  CURRENT                       64-byte pointer, only file ever replaced
  gen-0000000000000042/          one immutable generation
    MANIFEST.swivym                  written last; presence == complete
    Debian/s000.swivys ... s0NN.swivys   shard files
    Alpine/  PyPI/  Red_Hat/  ...
  gen-0000000000000041/          previous generation, always retained
  cache/                         cached upstream zip downloads
  tmp/                           writer-private, in-progress files
```

Every file inside a generation directory is written once, under a
temporary name, and renamed exactly once — after which it's never
truncated or rewritten. A mapping into it can only ever be *unlinked*
later, which POSIX makes invisible to whoever already holds it open.

## Publishing a generation, safely, with no reader lock

1. Shards are built (one task each), fsynced, and renamed into place.
2. The manifest is written, fsynced, and renamed into place.
3. `CURRENT` — the single 64-byte pointer record — is replaced, atomically,
   by rename.
4. Old, superseded generations are reclaimed only after a grace period,
   measured from *when the successor was published*, not from when the
   old one was created (a subtlety the design's own review process caught
   and fixed — see [The wave workflow](../contributing/waves.md)).

A reader pins a generation purely by having it open: `Db.open` reads
`CURRENT`, opens that generation's files, and maps them. From that instant,
nothing that happens to the *next* generation can affect it — not a lock,
just the fact that an open file descriptor keeps its inode alive. The only
lock in the entire system is a writer-only advisory lock on `UPDATE.lock`,
which no reader ever touches.

## Reading a shard costs a hash probe and a `memcmp`

Each shard is a set of fixed-size `extern struct` tables, laid out so the
whole file can be viewed directly from its `mmap`, with no deserialization
step:

- an open-addressed name table (hash probe to find a package),
- per-package "runs" (one per exact ecosystem string a package appears
  under),
- per-run version ranges, each already carrying a precomputed
  order-preserving byte key,
- a page-level CRC table, checked lazily on first touch, so a corrupted
  page is caught before its bytes are trusted, without hashing the whole
  file up front.

A match, at scan time, is: hash the package name, probe the table, walk to
the right run, `memcmp` the installed version's own precomputed key
against each range's stored key. No JSON parsing, no version-string
parsing, ever, on the read path.

## Sharding that never remaps a key

Advisories are routed by a fixed 64-bit hash of the (normalized) package
name into one of 1024 sub-buckets; a shard owns a contiguous range of
sub-buckets. This is the property that lets shard *count* vary freely
between builds — more shards for a big ecosystem, one shard for a tiny
one — without a routing table that needs updating: which sub-bucket a name
falls into never depends on how many shards happen to exist right now.

## Signed, mirrorable distribution

`swivy db pack` turns a generation into a content-addressed, Ed25519-signed
snapshot (`index.json` plus per-shard files named by hash); `swivy db update
--mirror` verifies the signature and every shard's hash before installing
anything, and persists a per-mirror high-water mark so a validly-signed
but *older* generation is refused as a rollback attempt, not silently
installed.
