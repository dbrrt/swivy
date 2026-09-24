# Feature Specification: Fully Parallel Local Threat Database

**Feature Branch**: `004-local-vuln-db`

**Created**: 2026-09-24

**Status**: Draft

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

A user runs `z2 db update` once, then scans images with no network access and
gets the same findings OSV.dev would return.

**Why this priority**: Removes the network from the hot path, which after wave
003 is the dominant cost.

**Independent Test**: With a committed miniature database fixture, scanning the
alpine fixture offline yields the expected finding set.

**Acceptance Scenarios**:

1. **Given** an up-to-date local database, **When** an image is scanned,
   **Then** no network requests are made and findings equal the OSV.dev
   `querybatch` results for the same packages.
2. **Given** no local database, **When** an image is scanned, **Then** z2
   falls back to OSV.dev online and prints a hint to run `z2 db update`.
3. **Given** `--db-only`, **When** no database exists, **Then** the scan fails
   with a clear error.

---

### User Story 2 - Parallel database build and update (Priority: P1)

`z2 db update` uses every core: each ecosystem (and each name-hash shard
within an ecosystem) is downloaded, parsed and indexed independently.

**Why this priority**: The user's explicit requirement; a serial build of the
full OSV corpus takes minutes, a sharded one seconds.

**Independent Test**: `z2 db update --timings` on an 8-core machine shows 8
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
   partitioned by (ecosystem, name-hash) shard and each shard is matched in its
   own task that reads only its own immutable shard file.
2. **Given** a shard file, **When** opened by concurrent tasks, **Then** it is
   memory-mapped read-only and shared without copying.
3. **Given** version ranges in an advisory, **When** compared, **Then** the
   ecosystem's native version ordering is used (apk, dpkg, rpm, semver,
   PEP 440, Maven, RubyGems, Go).

---

### User Story 4 - Database status and integrity (Priority: P2)

A user can see the database generation, age and per-shard checksums.

**Acceptance Scenarios**:

1. **Given** a database, **When** `z2 db status` runs, **Then** it prints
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
- Machines with more cores than shards (shard count scales with cores at build
  time, minimum 1 per ecosystem).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The database MUST be built from OSV.dev ecosystem dumps (`all.zip`
  per ecosystem) for every ecosystem z2 supports.
- **FR-002**: The database MUST be sharded by ecosystem and, within an
  ecosystem, by a stable hash of the package name into a configurable number of
  shards; each shard is one immutable file.
- **FR-003**: Download, parse, index and write of each shard MUST run in its
  own concurrent task with exclusive ownership of its output; there MUST be no
  shared lock in the build path.
- **FR-004**: A database generation MUST be published atomically by writing a
  new manifest and renaming it into place; readers open the manifest and then
  the shards it names, so a reader never observes a mix of generations.
- **FR-005**: Matching MUST partition the inventory by shard and run one task
  per non-empty shard, reading shard files via read-only memory mapping.
- **FR-006**: Each shard file MUST contain a sorted name index and
  per-package affected-range lists so that lookup is a binary search plus a
  linear range scan, with no parsing of JSON at scan time.
- **FR-007**: Version comparison MUST implement the native ordering for apk,
  dpkg, rpm, semver, PEP 440, Maven, RubyGems and Go module versions, with
  unit tests taken from each ecosystem's reference test vectors.
- **FR-008**: `z2 db update` MUST skip shards whose upstream has not changed
  and MUST be safe to interrupt at any point.
- **FR-009**: `z2 db status` and `z2 db verify` MUST report generation,
  age, counts and checksums.
- **FR-010**: The scanner MUST prefer the local database when present and
  fresh, fall back to OSV.dev online otherwise, and honour `--db-only` and
  `--online` to force either mode.
- **FR-011**: Shard count MUST default to the CPU count at build time, with a
  floor of 1 per ecosystem and a configurable override.

### Key Entities

- **DbManifest**: generation id, build time, ecosystem list, shard list with
  path, checksum, advisory count, upstream ETag.
- **Shard**: ecosystem, shard index, sorted package name table, advisory
  table, affected-range table.
- **AffectedRange**: advisory id, introduced, fixed, last_affected, version
  scheme.
- **MatchTask**: shard reference, the slice of packages routed to it, result
  slot.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Full `db update` from scratch for all supported ecosystems
  completes in under 60 seconds on an 8-core machine with a 100 Mbit link.
- **SC-002**: `db update` speed-up from 1 to 8 cores is at least 5x on the
  parse-and-index phase.
- **SC-003**: Matching a 10 000-package inventory completes in under 50 ms
  with 8 cores and no network.
- **SC-004**: Findings on the reference set are identical between local and
  online modes at the same database generation.
- **SC-005**: Peak RSS of `db update` stays under 512 MB regardless of corpus
  size because shards stream to disk as they are built.

## Assumptions

- OSV.dev ecosystem dumps remain available on the public GCS bucket; the URL
  is configurable for mirrors.
- Shard files use a z2-specific binary format with a version header; there is
  no compatibility promise across z2 minor versions, only automatic rebuild.
- The default database location is `$XDG_CACHE_HOME/z2/db`.
