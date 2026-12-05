# Feature Specification: Fully Parallel Local Threat Database

**Feature Branch**: `004-local-vuln-db`

**Created**: 2026-09-24

**Status**: Draft — amended 2026-09-24 per [design.md](./design.md) §14 (chief-architect
synthesis of three independently critiqued architecture proposals)

**Input**: User description: "Local vulnerability database for offline and network-independent matching. It must allow full parallelization of the threat database."

## Context

Every scan currently pays one HTTP round-trip per 100 packages to OSV.dev. That
puts the network on the hot path and makes results depend on API availability.
This wave introduces a local threat database built from OSV's ecosystem dumps.
The constitution requires the database to be fully parallel: download, build,
update and matching are all sharded so that no shared lock exists and every
core can work on its own shard.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Match against a local database (Priority: P1)

A user runs `swivy db update` once, then scans images with no network access and
gets the same findings OSV.dev would return.

**Why this priority**: Removes the network from the hot path, which after wave
003 is the dominant cost.

**Independent Test**: With a committed miniature database fixture, scanning the
alpine fixture offline yields the expected finding set.

**Acceptance Scenarios**:

1. **Given** an up-to-date local database, **When** an image is scanned,
   **Then** no network requests are made and findings equal the OSV.dev
   `querybatch` results for the same packages.
2. **Given** no local database, **When** an image is scanned, **Then** swivy
   falls back to OSV.dev online and prints a hint to run `swivy db update`.
3. **Given** `--db-only`, **When** no database exists, **Then** the scan fails
   with a clear error.

---

### User Story 2 - Parallel database build and update (Priority: P1)

`swivy db update` uses every core: each ecosystem (and each name-hash shard
within an ecosystem) is downloaded, parsed and indexed independently.

**Why this priority**: The user's explicit requirement; a serial build of the
full OSV corpus takes minutes, a sharded one seconds.

**Independent Test**: `swivy db update --timings` on an 8-core machine shows 8
shards building concurrently and near-linear speed-up versus `--parallel 1`.

**Acceptance Scenarios**:

1. **Given** the set of supported ecosystems, **When** `db update` runs,
   **Then** each ecosystem dump is downloaded in its own task and each shard is
   parsed and written in its own task with its own arena.
2. **Given** a shard fails to download, **When** the update completes,
   **Then** the other shards are installed, the failing one keeps its previous
   version, and the exit code is non-zero.
3. **Given** a partially written update is interrupted, **When** the next
   scan runs, **Then** it uses the last complete generation; no half-written
   shard is ever visible.
4. **Given** an existing database, **When** `db update` runs, **Then** only
   shards whose upstream ETag/modified date changed are rebuilt.

---

### User Story 3 - Parallel matching (Priority: P1)

Matching thousands of packages against the database scales with cores.

**Independent Test**: Matching a synthetic 50 000-package inventory with
`--parallel 1` versus `--parallel 8` shows at least 5x speed-up.

**Acceptance Scenarios**:

1. **Given** a package inventory, **When** matched, **Then** packages are
   routed by a fixed name-hash into shards, counting-sorted, and cut into
   contiguous ranges — one task per range, not per shard — each task reading
   only read-only mappings and writing only its own result slot.
2. **Given** a shard file, **When** opened by concurrent tasks, **Then** it is
   memory-mapped read-only and shared without copying.
3. **Given** version ranges in an advisory, **When** compared, **Then** the
   ecosystem's native version ordering is used (apk, dpkg, rpm, semver,
   PEP 440, Maven, RubyGems, Go).

---

### User Story 4 - Database status and integrity (Priority: P2)

A user can see the database generation, age and per-shard checksums.

**Acceptance Scenarios**:

1. **Given** a database, **When** `swivy db status` runs, **Then** it prints
   generation id, build time, per-shard advisory counts and checksums.
2. **Given** a corrupted shard, **When** a scan opens it, **Then** the checksum
   mismatch is reported and the scan falls back to online mode unless
   `--db-only`.

### Edge Cases

- An advisory affecting multiple ecosystems lands in each relevant shard.
- Withdrawn advisories must be excluded from matches.
- Advisories with `last_affected` instead of `fixed`.
- Package names that differ in case between ecosystem and OSV.
- Concurrent `db update` invocations (second one must wait or abort cleanly).
- Machines with more cores than shards: withdrawn as an edge case — match
  tasks are contiguous ranges over the routed, sorted inventory, not one
  task per shard, so a 64-core reader against a 1-shard database still runs
  64 ways (see FR-005 and design.md §4.5).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The database MUST be built from OSV.dev ecosystem dumps (`all.zip`
  per ecosystem) for every ecosystem swivy supports.
- **FR-002**: The database MUST be sharded using a fixed 64-bit hash of the
  normalised package name whose top 10 bits select one of 1024 sub-buckets; a
  shard is one immutable file owning a contiguous sub-bucket range recorded in
  the manifest and in the shard header, so the shard count of one generation
  never affects how a key routes.
- **FR-003**: Download, parse, index and write of each shard MUST run in its
  own concurrent task with exclusive ownership of its output. The only lock in
  the build path is the writer-only advisory lock on `UPDATE.lock`, plus a
  per-generation `.building` lock used solely as a liveness signal; no task
  holds either.
- **FR-004**: A database generation MUST be published atomically. `CURRENT` is
  a fixed 64-byte record bound to the manifest by its BLAKE3 and length; the
  manifest binds every shard by length, body BLAKE3, built generation and
  encoding identity; a reader resolves `CURRENT` once and opens every file
  relative to that generation's directory, so a reader never observes a mix of
  generations.
- **FR-005**: Matching MUST route the inventory, counting-sort it by (shard,
  bucket slot), and cut it into approximately core-count contiguous ranges,
  one task per range, each reading only read-only mappings and writing only
  its own slot. (The "one task per non-empty shard" edge case is withdrawn —
  see Edge Cases.)
- **FR-006**: Each shard file MUST contain an open-addressed fingerprint hash
  table over normalised names (O(1) probes), per-package runs keyed by exact
  ecosystem string, and per-run affected-range rows with precomputed
  order-preserving version keys, so a lookup is a hash probe plus a linear
  `memcmp` scan with no JSON or version parsing at scan time.
- **FR-007**: Version comparison MUST implement the native ordering for apk,
  dpkg, rpm, semver, PEP 440, Maven, RubyGems and Go module versions, with
  unit tests taken from each ecosystem's reference test vectors. Each scheme
  ships a native comparator ported from the reference implementation plus an
  order-preserving key encoder; encoders are gated by the reference vectors,
  OSV's own comparator vectors, a `sign(memcmp) == sign(native)` property test
  and a build-time consistency check; a bound the encoder cannot represent is
  stored raw and compared natively; Maven is encoded on a canonical subset
  only (see design.md §6).
- **FR-008**: `swivy db update` MUST skip shards whose upstream has not changed
  and MUST be safe to interrupt at any point. Incrementality is per base
  ecosystem (`304` or identical zip hash) in the MVP and per advisory
  (central-directory diff) in a later phase; upstream zips are cached so
  rebuilds need no download; an interrupted update is resumed by the next run;
  carry-forward and resume refuse shards whose encoding identity differs from
  the builder's.
- **FR-009**: `swivy db status` and `swivy db verify` MUST report generation,
  age, counts and checksums. `swivy db verify` recomputes every body hash and
  page CRC; `swivy db status` reports per-ecosystem freshness, status and
  data-quality counters; `swivy db gc` and `swivy db rollback` are added.
- **FR-010**: The scanner MUST prefer the local database when present and
  fresh, fall back to OSV.dev online otherwise, and honour `--db-only` and
  `--online` to force either mode. "Fresh" is defined as "generation built
  within `--db-max-age`" (default 7 days). A scan reports which base
  ecosystems fell back online and counts packages whose ecosystem string or
  installed version could not be resolved, never silently dropping them.
- **FR-011**: Shard count per base ecosystem MUST be derived from measured
  record bytes (16 MiB per shard by default) with a minimum of the CPU count
  for ecosystems above 4 MiB and a floor of 1; `--shards` and `--shard-bytes`
  override.
- **FR-012** (new): The scanner MUST query OS ecosystems with OSV's source
  package name: dpkg `Source:` (with its version when present) and apk `o:`
  origin; `types.Package` carries `source_name` and `source_version`; the rpm
  policy is fixed by the parity fixtures (see design.md §13, Q2).
- **FR-013** (new): Ecosystem strings MUST be matched with OSV's semantics: a
  release-qualified query matches only its exact string, a bare base matches
  all releases; strings absent from the corpus are counted and reported; the
  expansion of swivy-produced strings (e.g. `"Red Hat:9"`, `"Ubuntu:22.04"` from
  wave 1's `osrelease.zig`) to OSV spellings is a fixture-driven table (see
  design.md §13, Q1).
- **FR-014** (new): Every scan MUST verify the CRC of every database page it
  reads before using its bytes; a mismatch reports the shard as corrupt and
  falls back online unless `--db-only`.
- **FR-015** (new): Old generations MUST be reclaimed only by `db update` and
  `db gc`, keeping the current and previous generation and any generation
  superseded less than `--gc-grace` (default 10 min) ago; readers hold no
  locks, pin files or reference counts; the database directory must be on a
  local POSIX filesystem.
- **FR-016** (new): `swivy db update` MUST exit 0 when every ecosystem is fresh
  or unchanged, 1 when any was carried forward after a failure, 75 when
  another update holds the lock (`--wait` blocks instead).

### Key Entities

- **DbManifest**: generation id, build time, base-ecosystem rows (upstream
  ETag, zip hash, status, built generation), exact-ecosystem rows, shard list
  with path, checksum, advisory count.
- **Shard**: ecosystem, shard index, sub-bucket range, encoding identity, page
  CRC table, open-addressed name table, advisory table, affected-range table.
- **AffectedRange**: advisory id, introduced, fixed, last_affected, kind
  (fixed/last_affected/limit/open/exact-list), scheme, precomputed
  order-preserving key, raw fallback.
- **MatchTask**: a contiguous range of the sorted, routed inventory, plus its
  result slot.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: The CPU phases of a full `db update` (parse, index, write)
  complete in under 30 seconds on 8 cores; an update with no upstream change
  completes in under 10 seconds; a from-scratch update completes in under 60
  seconds plus the time to download the dumps at the available bandwidth.
- **SC-002**: `db update` speed-up from 1 to 8 cores is at least 5x on the
  parse-and-index phase.
- **SC-003**: Matching a 10 000-package inventory completes in under 50 ms
  with 8 cores, a warm page cache, and no network; a cold-cache scan on NVMe
  completes in under 500 ms.
- **SC-004**: Findings on the reference set are identical between local and
  online modes at the same database generation.
- **SC-005**: Peak RSS of `db update` stays under 512 MB regardless of corpus
  size, with `--parallel 8`; on wider machines the memory budget
  (`--mem-budget`, default 384 MB) caps concurrency before the core count
  does.

## Assumptions

- OSV.dev ecosystem dumps remain available on the public GCS bucket; the URL
  is configurable for mirrors.
- Shard files use a swivy-specific binary format with a version header; there is
  no compatibility promise across swivy minor versions, only automatic rebuild.
- The default database location is `$XDG_CACHE_HOME/swivy/db`.
- The database directory is a local filesystem on Linux or macOS; NFS/SMB/FUSE
  and Windows are unsupported.
- Upstream zips are cached locally by default so rebuilds and incremental
  diffs need no re-download.

## Open Questions

See [design.md](./design.md) §13 for the full list (ecosystem string
expansion policy, rpm source-package naming, rpm missing-release semantics,
`db update`'s default ecosystem scope, disk/cache defaults, freshness
threshold, `versions[]` semantics, macOS durability, exit-code contract for
partial updates, severity source precedence). These are product decisions
the design supports either way without a format change; they should be
resolved before or during `/speckit-clarify` on this wave.
