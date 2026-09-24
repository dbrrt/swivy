# Implementation Plan: OS Detection and Layer Semantics

**Branch**: `001-os-detection-layer-semantics` | **Date**: 2026-09-24 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/001-os-detection-layer-semantics/spec.md`

## Summary

Close the four accuracy gaps left in the scaffold: derive a release-precise OSV
ecosystem string from `/etc/os-release`, honour whiteouts and opaque whiteouts
when merging layers, parse rpm package databases in all three on-disk formats
(SQLite, BerkeleyDB hash, ndb), and follow OSV.dev pagination with bounded
retries. All of it fits inside the existing two-stage `Io.Group` pipeline in
`scanner.zig`: os-release and rpm-db parsing are new `pkgdb`/`osrelease`
modules invoked from the same per-layer task; whiteout handling changes only
the merge step that already runs after `await`; pagination and retries change
only `osv.zig`'s query function, still one task per chunk.

## Technical Context

**Language/Version**: Zig 0.16 (`std.Io`), matching the existing scaffold.

**Primary Dependencies**: Zig standard library only (`std.tar`, `std.compress`,
`std.http.Client`, `std.json`, `std.Io.Group`). No new external dependency:
SQLite's file format is parsed directly (no `libsqlite3`); BerkeleyDB hash and
ndb likewise get hand-rolled readers, per the wave's clarification.

**Storage**: N/A — reads existing image tarballs; no persistent state (the
local vulnerability database is wave 004).

**Testing**: `zig build test`, offline, using committed fixture tarballs under
`testdata/` (trimmed `docker save` exports, one per supported OS family) plus
small binary fixtures for each rpm database format and a recorded OSV
pagination response.

**Target Platform**: Linux x86_64/aarch64 (existing scaffold's target set).

**Project Type**: Single Zig library + CLI (existing `src/` layout; no new
top-level project).

**Performance Goals**: No regression vs. the scaffold on the wave 002 baseline
once it exists; new parsing work happens inside the existing per-layer
concurrent tasks, adding no serial stage. rpm/BDB/ndb reading must not buffer
more than the single db file being parsed.

**Constraints**: `zig build test` must stay offline and finish in well under a
minute including new fixtures (spec SC-004: <30s). OSV retries: 3 attempts,
200ms base, exponential x2, jittered (spec FR-008).

**Scale/Scope**: One image at a time, as today; rpm databases from real
distros (a few thousand packages) must parse in low tens of milliseconds.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

- **I. Performance Is the Product**: PASS. os-release and rpm-db parsing run
  inside the existing per-layer task, not as a new serial stage. Whiteout
  handling is O(entries) work already done in the existing merge step.
  Pagination and retries stay inside the existing per-chunk OSV task; extra
  round-trips are unavoidable (the data does not exist locally until wave 004)
  and are explicitly bounded (3 attempts) so a flaky endpoint cannot stall the
  whole scan. No new benchmark exists yet (wave 002 is next); this plan adds
  fixtures wave 002 can baseline against.
- **II. Structured Concurrency, Exclusive Ownership**: PASS. New parsing code
  is pure and allocates only from the calling task's arena (`LayerSlot.arena`
  for pkgdb/os-release, `OsvSlot.arena` for pagination). No new shared state
  or locks. Merge-with-whiteouts happens in the parent after `group.await`,
  exactly like today's highest-layer-wins merge.
- **III. Trivy Parity as the Correctness Bar**: PASS — this is the feature's
  purpose. Success criteria SC-001/SC-002 make parity the explicit bar.
- **IV. Fixture-Driven, Network-Free Tests**: PASS. FR-010 requires committed
  fixtures per family; the OSV pagination/retry tests use a recorded response
  fixture, not a live endpoint. `zig build test` stays offline.
- **V. Single Static Binary, Stdlib First**: PASS. Explicitly no new
  dependency; the BerkeleyDB/ndb readers are the one piece of extra
  complexity, justified below because the alternative (linking libdb or
  librpm) would break the single-static-binary goal.
- **VI. Simplicity and Explicit Resource Ownership**: PASS. Each new parser is
  a free function `(allocator, bytes) -> []Package` or `-> OsRelease`, same
  shape as the existing `pkgdb.parse`. Ownership follows the existing
  arena-per-task pattern; no new abstraction layer.

No violations — Complexity Tracking table is empty.

## Project Structure

### Documentation (this feature)

```text
specs/001-os-detection-layer-semantics/
├── plan.md              # This file
├── research.md           # Phase 0 output
├── data-model.md          # Phase 1 output
├── quickstart.md          # Phase 1 output
├── contracts/              # Phase 1 output (module-level function contracts)
└── tasks.md                # Phase 2 output (/speckit-tasks)
```

### Source Code (repository root)

```text
src/
├── main.zig            # unchanged (CLI already routes through scanner/report)
├── root.zig             # add osrelease.zig export
├── types.zig             # extend Ecosystem/Package as needed (epoch/arch)
├── osrelease.zig         # NEW: parse /etc/os-release, map to OSV ecosystem
├── pkgdb.zig              # extend: rpm sqlite/bdb/ndb parsers, whiteout classify
├── image.zig               # extend: whiteout/opaque helpers, manifest layer order
├── osv.zig                  # extend: pagination loop, retry/backoff
├── scanner.zig                # extend: merge honours whiteouts, wires os-release
└── report.zig                   # extend: emit `os` object in json report

testdata/
├── alpine/                       # trimmed docker-save fixtures per family
├── debian/
├── ubuntu/
├── ubi9/
├── distroless/
├── whiteout/                      # synthetic 3-layer whiteout fixture
├── rpm/                            # sqlite.db, bdb-hash.db, ndb.db fixtures
└── osv/                              # recorded paginated querybatch response

src/*.zig  (test blocks)              # unit tests colocated, per existing convention
```

**Structure Decision**: Single Zig project, existing `src/` flat-module layout
kept as-is. New logic is added as new modules (`osrelease.zig`) or new
functions in existing modules (`pkgdb.zig`, `image.zig`, `osv.zig`), following
the file-per-concern convention already established by the scaffold. No
`tests/` directory is introduced; tests stay colocated in `test` blocks per
existing convention (see `pkgdb.zig`), plus fixture tarballs/files under a new
top-level `testdata/`.

## Complexity Tracking

*No Constitution Check violations — table intentionally empty.*
