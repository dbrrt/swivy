# Feature Specification: Database Distribution and Incremental Updates

**Feature Branch**: `main` | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Prebuilt Strata generations from a mirror, signed manifests, per-advisory incremental updates"

## Context

`swivy db update` builds the Strata database from OSV.dev's ecosystem dumps,
which means every CI runner downloads and parses hundreds of megabytes of
JSON. Trivy solves this by shipping a prebuilt database as an OCI artifact.
This wave makes prebuilt generations downloadable from a mirror, verifiable,
and updatable in seconds, and implements design.md's phase B (per-advisory
incremental updates) so the mirror itself can be refreshed cheaply.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Install a prebuilt database (Priority: P1)

A CI job runs `swivy db update --mirror https://…` and has a verified,
ready-to-use database in seconds without touching OSV.dev.

**Acceptance Scenarios**:
1. **Given** a mirror serving `index.json` and generation packs, **When**
   `db update --mirror` runs, **Then** only shards whose BLAKE3 differs from
   the local generation are downloaded, the manifest is verified, and the
   generation is published with the same atomic sequence as a local build.
2. **Given** a pack whose signature does not verify, **When** it is
   downloaded, **Then** nothing is published and the exit code is non-zero.
3. **Given** `--mirror` and no network, **When** a fresh local database
   exists, **Then** the scan proceeds with it and reports the mirror as
   unreachable.

### User Story 2 - Publish a generation pack (Priority: P1)

A maintainer runs `swivy db pack` to turn the current generation into
mirror-ready files, signed with a private key.

**Acceptance Scenarios**:
1. **Given** a local generation, **When** `db pack --out dir --sign key`
   runs, **Then** `dir/` contains one file per shard (content-addressed by
   BLAKE3), the manifest, a detached Ed25519 signature and an `index.json`
   listing generations.
2. **Given** an existing mirror directory, **When** `db pack` runs for a
   new generation, **Then** unchanged shards are not rewritten and the
   index gains one entry.

### User Story 3 - Per-advisory incremental updates (Priority: P2)

`swivy db update` against OSV.dev re-parses only advisories whose zip entry
changed since the previous generation.

**Acceptance Scenarios**:
1. **Given** a previous generation with a recorded central-directory table,
   **When** the upstream zip changed in 50 of 100 000 entries, **Then** only
   those 50 are inflated and parsed and the affected shards are rebuilt.
2. **Given** an ecosystem whose central directory cannot be diffed, **When**
   updating, **Then** it falls back to a full parse with a warning.

### User Story 4 - Keyed trust (Priority: P2)

Users pin the mirror's public key; an unsigned or wrongly signed pack is
rejected.

### Edge Cases
- Mirror index lists a generation whose format major is newer than the
  binary: skip with a message to upgrade.
- Partial downloads resume by shard.
- Clock skew between mirror and client: freshness uses the manifest's
  built time, not download time.

## Requirements *(mandatory)*
- **FR-000a** (wave 4 follow-up, measured by T032): the S2 parse stage MUST
  split each base ecosystem's central directory into `K = clamp(entries /
  2000, 1, parallel)` slices with one task per slice (design.md §8.3), so
  build speed-up from 1 to 8 cores reaches the wave 4 SC-002 bar of 5x
  (measured 3.2x with one task per ecosystem).
- **FR-000b** (wave 4 follow-up, measured by T032): S2 MUST stream records
  into bounded 16 MiB pack buffers written to `tmp/<gen>/<eco>/pKK-NNNN.pack`
  as they fill (design.md §8.3/§8.9) instead of holding an ecosystem's
  records in memory, so peak RSS stays under the wave 4 SC-005 bound of
  512 MB independent of corpus size (measured 987 MB at 400k advisories).
- **FR-001**: `swivy db pack` MUST write a mirror layout: `index.json`,
  `gen-<seq>/MANIFEST.swivym`, `gen-<seq>/MANIFEST.sig`, `shards/<blake3>.swivys`.
- **FR-002**: `swivy db update --mirror <url|dir>` MUST fetch the index, pick the
  newest compatible generation, download missing shards by hash with resume,
  verify every shard's BLAKE3 and the manifest signature, then publish via
  the existing atomic publish path.
- **FR-003**: Signatures MUST be Ed25519 (std.crypto); public keys come from
  `--mirror-key`, `SWIVY_MIRROR_KEY`, or a built-in default that the maintainer
  can rotate.
- **FR-004**: The manifest MUST gain a per-base-ecosystem reference to a
  central-directory table (`.zent`, design.md §8) so the next update can
  diff entries.
- **FR-005**: Incremental update MUST rebuild only shards owning sub-buckets
  touched by changed advisories and hard-link the rest.
- **FR-006**: `swivy db status` MUST show the source of the current generation
  (local build or mirror URL and generation).

### Key Entities
- **MirrorIndex**: generations (seq, built time, format, manifest hash,
  size), key id.
- **Pack**: manifest, signature, shard files by hash.
- **CentralDirectoryTable**: per entry (id hash, crc32, size) for diffing.

## Success Criteria *(mandatory)*
- **SC-001**: Installing a prebuilt database from a local mirror directory
  completes in under 5 seconds for the full fixture set and under 60
  seconds for a real full corpus on a 100 Mbit link.
- **SC-002**: Incremental update with 0.1% changed advisories does under 5%
  of a full build's CPU work.
- **SC-003**: A tampered shard or manifest is always rejected (fuzz test
  flipping random bytes).

## Assumptions
- Mirror hosting is plain HTTPS static files (S3, GitHub Pages); OCI
  artifact publishing is a later option.
- The private key lives outside the repo; tests use an ephemeral key.
