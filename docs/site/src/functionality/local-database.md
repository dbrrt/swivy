# The local vulnerability database

Every scan without a local database pays one HTTP round trip to OSV.dev
per 100 packages. swivy's local database — internally called **Strata** —
removes the network from the hot path entirely: it's an immutable,
memory-mapped, ecosystem-major index built from OSV.dev's own data, read
with zero locks, zero atomics, and zero allocation on the match path,
whether that's hundreds of concurrent tasks inside one swivy process or any
number of swivy processes on one host — including while another process is
publishing a new update.

## Building it

```sh
swivy db update
```

downloads OSV.dev's ecosystem dumps, parses them in parallel (one task per
slice of each ecosystem's data), and publishes a new **generation** —
a directory that never changes after it's complete, swapped into place with
a single atomic rename. A crash at any point during a build leaves the
previous generation fully intact; the next `db update` either resumes or
cleanly discards the interrupted attempt.

```sh
swivy db status    # generation, age, per-ecosystem freshness
swivy db verify    # recompute every checksum
swivy db gc        # reclaim old generations
```

Once built, every scan (`swivy scan ...`, no `--offline` needed) uses it
automatically when it's fresh (`--db-max-age`, default 7 days); a stale or
missing database falls back to querying OSV.dev online with a hint to run
`db update`. `--db-only` refuses to fall back at all.

## A second data source: trivy-db

```sh
swivy db update --source osv          # default, unchanged
swivy db update --source trivy-db     # Trivy's own published database instead
swivy db update --source both         # both, into the same generation
```

OSV.dev has thin or no coverage for several ecosystems Trivy covers well
(SUSE, Photon OS, Azure Linux, CBL-Mariner, Oracle Linux, wolfi and
others). `--source trivy-db` fetches Trivy's own published
`ghcr.io/aquasecurity/trivy-db:2` OCI artifact (a gzipped BoltDB file),
reads it with a purpose-built read-only BoltDB reader, and maps every
bucket it contains into exactly the same `AdvisoryRow` shape and shard
format OSV.dev ingestion already produces — the scanner's zero-lock match
path doesn't know or care which source built a shard. `--source both` runs
both ingests into one generation; where both sources cover the same
ecosystem, both sources' records are present (no cross-source dedup).
`--ecosystems` filtering applies only to the `osv` source.

**Known limitation**: the real `"Red Hat"` bucket uses a different record
shape (an internal CPE-index/status model, not a plain fixed-version
string per package) than every other bucket this ingests, found during a
real end-to-end parity re-run against actual Trivy. It's explicitly
skipped (logged, not silently ingested as meaningless rows) rather than
supported — real Red Hat support is tracked as follow-up work, not yet
implemented. Every other ecosystem trivy-db provides — SUSE, Photon OS,
Azure Linux, CBL-Mariner, Oracle Linux, rocky, wolfi, and more — ingests
and matches correctly.

`db status` shows per-source advisory totals and, when the generation
includes trivy-db data, that artifact's own freshness fields
(`version`/`updated_at`/`next_update`, from its `metadata.json`) alongside
swivy's own generation timestamp — so a finding's provenance and the
upstream feed's own age are both visible.

## Why it's shaped this way

- **Sharded by design, not by convenience.** Each base ecosystem's
  advisories are routed by a fixed 64-bit hash of the package name into
  1024 sub-buckets; a shard owns a contiguous range of them. The shard
  *count* can change between builds without ever remapping a key — routing
  a name to its bucket never depends on how many shards happen to exist.
- **Matching is inventory ranges, not shards.** A scan's package list is
  routed, counting-sorted, and cut into roughly core-count contiguous
  ranges — one task per range. A many-core machine saturates every core
  even against a single-shard database.
- **Version comparison is precomputed.** Every stored bound is converted at
  build time into a byte string whose ordering matches the ecosystem's
  native comparator exactly (dpkg, rpm, apk, semver, PEP 440, Maven,
  RubyGems, Go modules each have their own rules — see, for one example,
  dpkg's `~` sorting below end-of-string). A match is then a `memcmp`, with
  no version parsing at scan time at all.
- **Incremental updates.** `db update` re-parses only the advisories that
  actually changed since the last build, rebuilding only the shards they
  touch and hard-linking the rest.

## Installing a prebuilt database

```sh
swivy db pack --out ./mirror --sign secret.key
swivy db update --mirror ./mirror                    # or an https:// URL
```

`db pack` writes a content-addressed, signed snapshot of the current
generation; `db update --mirror` verifies the signature and every shard's
hash before installing anything, and refuses a rollback to an
older-but-validly-signed generation unless you explicitly allow it. This is
the fast path for CI: install a prebuilt database in seconds instead of
parsing OSV.dev from scratch on every runner.
