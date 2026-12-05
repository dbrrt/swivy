# Implementation Plan: trivy-db Ingestion

**Branch**: `main` | **Date**: 2026-09-26 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/013-trivy-db-ingestion/spec.md`

## Summary

Add `swivy db update --source osv|trivy-db|both` (default `osv`, unchanged
behavior). The `trivy-db` path fetches `ghcr.io/aquasecurity/trivy-db:2` via
the existing low-level OCI registry client, extracts `db.tar.gz`, reads the
embedded BoltDB (`trivy.db`) with a new read-only reader, and maps its
buckets into the same `AdvisoryRow` records and shard format
`partition.zig`/`shard_writer.zig` already produce from OSV.dev, so the
scanner's zero-lock match path is untouched. Both sources can be combined
into one generation (`--source both`).

## Technical Context

**Language/Version**: Zig 0.16, `std.Io` structured concurrency.

**Primary Dependencies**: none new for the network/extraction path (reuses
`src/registry.zig`'s OCI client and stdlib `std.compress.gzip` +
`std.tar`, both already used for image layers). One new *internal* module,
not an external package: a BoltDB reader (justified below).

**Storage**: Strata's existing on-disk shard/manifest format
(`src/db/format.zig`); no new on-disk format for the scanner to read.

**Testing**: Fixture-driven per Constitution IV — a small, hand-built
BoltDB fixture file (committed, <100 buckets/records) exercising every
bucket shape (`vulnerability`, `data-source`, an OS-distro nested bucket,
a language-ecosystem nested bucket, the `FixedVersion:"0"` sentinel, a
severity-only record) is the unit-test target for the reader and the
mapper; the real 1.4 GB artifact is exercised only by a separate, opt-in,
network-gated step (`zig build trivydb-live`, mirroring
`verify-online`/`bench-live`'s existing pattern), never by `zig build test`.

**Target Platform**: Linux x86_64/aarch64 first-class (unchanged).

**Project Type**: CLI tool, single Zig project (unchanged).

**Performance Goals**: Ingesting the real ~1.4 GB `trivy.db` completes in a
time comparable to today's full 10-ecosystem OSV.dev `db update` (wave 8's
existing baseline), bounded by one `Io.Group` task per top-level bucket (or
small-bucket batch), each independently arena-scoped (Constitution II).

**Constraints**: Peak RSS during trivy-db ingestion stays within wave 8's
existing shard-build budget (no whole-file buffering: `trivy.db` is
memory-mapped and paged, not read into a `[]u8`). Reader is read-only —
no BoltDB write-path support, since swivy never mutates `trivy.db`.

**Scale/Scope**: One new package (`BoltDbReader`), one new ingestion module
(`TrivyDbSource`), a `--source` CLI flag, `db status` metadata surface,
and reuse (not duplication) of `partition.zig`'s severity/CVSS precedence
(`pickCvss`) and per-ecosystem version scheme table (`nativeSchemeForBase`).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **I. Performance is the product** — PASS. Ingestion is a new build-time
  (`db update`) stage, not a scan-time stage; it follows the same
  streaming/parallel shape as OSV.dev ingestion (memory-mapped BoltDB
  pages, bounded per-task buffers) rather than loading `trivy.db` whole.
- **II. Structured concurrency, exclusive ownership** — PASS. One
  `Io.Group` task per top-level bucket (or bounded batch), each with its
  own arena and its own output pack files, exactly as `update.zig`
  already spawns one task per OSV.dev ecosystem. No shared mutable state.
- **III. Trivy parity as the correctness bar** — PASS, and this is this
  wave's whole point: it closes a *known, documented* parity gap (wave 7's
  UBI9 unfixed-Red-Hat-CVE case) by ingesting Trivy's own data.
- **IV. Fixture-driven, network-free tests (non-negotiable)** — PASS. A
  small hand-built BoltDB fixture (committed) covers every bucket shape
  for `zig build test`; the real artifact is exercised only by a separate
  opt-in, network-gated step, matching the existing `verify-online`/
  `bench-live` pattern.
- **V. Single static binary, stdlib first** — see Complexity Tracking: one
  new internal module (a BoltDB reader) is added, not a C library or Zig
  package dependency; justified below.
- **VI. Simplicity and explicit resource ownership** — PASS. The reader
  exposes one narrow read-only traversal API; the ingestion module is a
  second producer of the exact same `partition.zig` record types, not a
  parallel pipeline with its own shard format.
- **Technical Constraints / "Vulnerability source of truth: OSV.dev
  schema. Other feeds map onto it."** — PASS: trivy-db records are mapped
  into `AdvisoryRow` (the OSV-derived schema) at ingest time; nothing
  downstream of the shard format knows a record came from trivy-db.

## Project Structure

### Documentation (this feature)

```text
specs/013-trivy-db-ingestion/
├── plan.md              # This file
├── research.md          # Phase 0 output
├── data-model.md         # Phase 1 output
├── quickstart.md         # Phase 1 output
├── contracts/            # Phase 1 output (BoltDB reader API, CLI flag contract)
└── tasks.md              # Phase 2 output (/speckit-tasks)
```

### Source Code (repository root)

```text
src/db/
├── trivydb/
│   ├── bolt.zig          # NEW: read-only BoltDB reader (meta pages, B+tree walk)
│   ├── bolt_fixture_test.zig   # NEW: unit tests against a small committed fixture
│   ├── ingest.zig         # NEW: buckets -> AdvisoryRow, reusing partition.zig's
│   │                      #      pickCvss / nativeSchemeForBase / range-flatten
│   └── fetch.zig          # NEW: OCI pull of ghcr.io/aquasecurity/trivy-db:2,
│                           #      db.tar.gz extraction (gzip+tar, stdlib)
├── partition.zig          # unchanged public surface; a few helpers exported
│                           #  (pickCvss, nativeSchemeForBase) for reuse by ingest.zig
├── update.zig              # extended: --source flag routes to osv/trivydb/both
├── cli.zig                 # extended: db update --source, db status trivy-db metadata
└── format.zig              # unchanged

tests/fixtures/trivydb/
└── mini.trivy.db           # NEW: small hand-built BoltDB fixture, all bucket shapes
```

**Structure Decision**: New code lives under `src/db/trivydb/`, isolated
from the existing OSV.dev path (`src/db/partition.zig`, `src/osv.zig`); the
only shared surface is a small set of exported helpers from
`partition.zig` (severity/CVSS precedence, version-scheme lookup) so both
sources converge on identical semantics without a second implementation of
either.

## Complexity Tracking

| Violation | Why Needed | Simpler Alternative Rejected Because |
|-----------|------------|---------------------------------------|
| New internal module: read-only BoltDB reader (`src/db/trivydb/bolt.zig`) | trivy-db is distributed only as a BoltDB file; there is no BoltDB reader in Zig's stdlib or any existing swivy dependency, and the project's established pattern (`src/pkgdb.zig`'s apk/dpkg/rpm-sqlite/rpm-bdb/rpm-ndb readers) is to hand-roll a minimal reader for exactly the on-disk format needed rather than link a C library (`cgo`'s bbolt has no Zig/C binding anyway) or shell out to a Go/Python helper binary, which would break the single-static-binary constraint (Principle V) | A C library binding was rejected: bbolt is a pure-Go implementation with no C API to bind to. Shelling out to `docker`/a Go helper was rejected: breaks the single-static-binary requirement and this project's no-external-process precedent for format reading (`docs/site/src/internals/why-zig.md`). The reader is scoped narrowly (read-only, the specific page/bucket shapes trivy-db uses) rather than a general BoltDB implementation, keeping it proportionate to the one real caller. |
