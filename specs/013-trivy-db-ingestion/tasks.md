# Tasks: trivy-db Ingestion

**Input**: Design documents from `specs/013-trivy-db-ingestion/`

**Tests**: included — Constitution IV is non-negotiable (fixture-driven,
network-free `zig build test`); the real artifact is exercised only by a
separate opt-in step, never by the default test suite.

## Format: `[ID] [P?] [Story] Description`

## Phase 1: Setup (Shared Infrastructure)

- [x] T001 Create `src/db/trivydb/` module directory and wire it into
  `build.zig` (module import, test step inclusion).
- [x] T002 Build the committed BoltDB fixture generator: a small Go
  program (kept outside the Zig build, e.g. `tools/gen_trivydb_fixture/`,
  not shipped) using `go.etcd.io/bbolt`, producing
  `tests/fixtures/trivydb/mini.trivy.db` with every bucket shape from
  spec.md (`vulnerability`, `data-source`, one OS-distro nested package
  bucket with both a `FixedVersion` record and a `Severity`-only record,
  one wolfi-style bucket with a `"FixedVersion":"0"` record, one
  language-ecosystem nested package bucket with a `VulnerableVersions`
  record). Commit the generated `.db` file, not the generator's output
  path dependency.

## Phase 2: Foundational (Blocking Prerequisites)

**⚠️ CRITICAL**: blocks all user stories below.

- [x] T003 In `src/db/partition.zig`: `pickCvss` currently takes an
  `OsvAdvisory` (OSV-shaped) directly, which trivy-db's already-different
  `Severity`-string/`CVSS`-map shape doesn't fit without a fake shim.
  Extract the actual reusable precedence logic into
  `pub fn pickCvssCore(severity_str: ?[]const u8, v3_vector: ?[]const u8, v4_vector: ?[]const u8) CvssInfo`
  (export `CvssInfo` too), have the existing `pickCvss(advisory: OsvAdvisory)`
  unpack its three inputs and call `pickCvssCore` (zero behavior change,
  covered by existing tests), and export `nativeSchemeForBase` (already
  `pub`) for `src/db/trivydb/ingest.zig` to import directly.
- [x] T004 Implement `BoltDb.open`/`close` in `src/db/trivydb/bolt.zig`:
  mmap the file, locate and validate both meta pages (checksum + txid),
  select the valid one, expose `page_size` and the root bucket's header.
  Return `error.InvalidMetaPage`/`error.TruncatedFile` per contracts/cli.md
  rather than panicking on a malformed file.
- [x] T005 Implement branch/leaf page walking and `Cursor.next` in
  `src/db/trivydb/bolt.zig`: iterate a bucket's leaf entries in key
  order, following branch pages to reach them, distinguishing inline and
  non-inline nested-bucket values (`is_bucket` per contracts/cli.md).
  Return `error.UnsupportedPageFlags` for any page flag combination not
  recognized, per spec.md's Edge Cases (fail loudly, never a silent
  partial read).
- [x] T006 Implement `BoltDb.topLevelBuckets` and
  `BoltDb.cursor(bucket_path)` (nested-bucket resolution by name path),
  returning `error.BucketNotFound` when a path segment doesn't resolve.
- [x] T007 [P] Unit tests in `src/db/trivydb/bolt_fixture_test.zig`
  against `tests/fixtures/trivydb/mini.trivy.db` (T002): enumerate
  top-level buckets, walk into a nested package bucket, read every
  record shape byte-for-byte against hand-computed expected values.
  These MUST run under `zig build test` (network-free, per Constitution
  IV).

**Checkpoint**: BoltDB reader is complete and independently verified
against the fixture before any ingestion-mapping work begins.

---

## Phase 3: User Story 1 - Ingest trivy-db into a local database (Priority: P1) 🎯 MVP

**Goal**: `swivy db update --source trivy-db` produces a real, verifiable
local database from the real trivy-db artifact, closing the wave-7 UBI9
unfixed-Red-Hat-CVE parity gap.

**Independent Test**: `swivy db update --source trivy-db`, `swivy db verify`
passes, `swivy db status` shows nonzero Red Hat/wolfi advisory counts, a
UBI9 scan now surfaces the previously-unexplained findings.

### Tests for User Story 1

- [x] T008 [P] [US1] Unit tests in
  `src/db/trivydb/ingest_test.zig` (fixture-driven, against T002's
  fixture): `SharedAdvisory` parsing + `pickCvss` reuse produces the
  expected `SeverityClass`/`SeveritySource`; an OS-distro record with
  `FixedVersion` produces an `AdvisoryRow` with the correct encoded
  version key for that ecosystem's scheme; a `"FixedVersion":"0"` record
  normalizes to no fixed version; a `Severity`-only record produces an
  `AdvisoryRow` with severity set and no fixed version; a
  language-ecosystem `VulnerableVersions` record round-trips through
  `sweepRange` identically to an equivalent OSV.dev range.

### Implementation for User Story 1

- [x] T009 [US1] Implement `src/db/trivydb/fetch.zig`: anonymous
  bearer-token fetch of `ghcr.io/aquasecurity/trivy-db:2`'s manifest and
  blob (mirroring `src/registry.zig`'s existing OCI client), streaming
  gzip+tar extraction of `db.tar.gz` to a temp `trivy.db` file and an
  in-memory `metadata.json`, matching research.md's fetch-mechanism
  decision.
- [x] T010 [US1] Implement `SharedAdvisory`/`DataSourceEntry` parsing
  (JSON value shapes from the `vulnerability`/`data-source` buckets) in
  `src/db/trivydb/ingest.zig`.
- [x] T011 [US1] Implement `OsAdvisoryRecord` parsing and mapping to
  `AdvisoryRow` (join with `SharedAdvisory` by advisory ID when present,
  `nativeSchemeForBase`-encode `FixedVersion`, normalize the `"0"`
  sentinel to no-fixed-version) in `src/db/trivydb/ingest.zig`, per
  data-model.md.
- [x] T012 [US1] Implement `EcosystemAdvisoryRecord` parsing and mapping
  (join with `SharedAdvisory`, `sweepRange`-flatten `VulnerableVersions`
  per ecosystem scheme, raw-fallback counted not dropped) in
  `src/db/trivydb/ingest.zig`.
- [x] T013 [US1] Drive ingestion with one `Io.Group` task per top-level
  bucket (or bounded batch of small buckets), each with its own arena,
  streaming records into the existing `shard_writer.zig` pack-file path
  (`partitionSliceToPacks`'s output contract), per Constitution II and
  FR-007.
- [x] T014 [US1] Wire `--source trivy-db` into `src/db/update.zig`'s S0-S6
  pipeline (fetch → T009's path instead of/alongside OSV.dev's `all.zip`
  fetch; partition → T013's ingest instead of/alongside
  `partition.zig`) and `src/db/cli.zig`'s flag parsing, per
  contracts/cli.md. `--ecosystems` continues to apply only to the `osv`
  source, exactly as contracts/cli.md specifies.
- [x] T015 [US1] Add `zig build trivydb-live` (opt-in, network-gated,
  mirrors `verify-online`/`bench-live`'s existing `build.zig` pattern):
  runs the full real-artifact fetch + ingest + `db verify` +
  ecosystem-count assertions from quickstart.md's real-artifact check.

**Checkpoint**: `--source trivy-db` alone builds a verifiable database
from the real artifact; User Story 1 is independently complete.

---

## Phase 4: User Story 2 - Combine both sources (Priority: P2)

**Goal**: `--source both` ingests OSV.dev and trivy-db into one
generation without either source's task interfering with the other's.

**Independent Test**: `--source both` on a small `--ecosystems` subset
plus trivy-db produces a database whose `db status` reports both
sources' per-ecosystem counts, and `db verify` passes.

### Implementation for User Story 2

- [x] T016 [US2] Extend `update.zig`'s pipeline so `--source both` spawns
  both sources' ingestion tasks under the same generation/`Io.Group`
  scope (no shared mutable state between them — each still owns its own
  arenas and pack files, merged only at shard-build/publish time, per
  Constitution II).
- [x] T017 [US2] Extend `db status` (`src/db/cli.zig`) to report
  per-source advisory counts alongside existing per-ecosystem counts,
  per data-model.md's CLI surface changes.

**Checkpoint**: User Stories 1 and 2 both work independently and
together.

---

## Phase 5: User Story 3 - Attribution and freshness (Priority: P3)

**Goal**: `db status` surfaces trivy-db's own freshness metadata; shard
metadata carries `data-source` attribution.

### Implementation for User Story 3

- [x] T018 [P] [US3] Carry `DataSourceEntry` attribution into shard
  metadata (extend the manifest/shard metadata surface `format.zig`
  already has room for — additive only, no version bump needed unless
  `format.zig`'s review finds otherwise) so a finding can be traced to
  its originating trivy-db feed.
- [x] T019 [US3] Surface trivy-db's `metadata.json`
  (`Version`/`UpdatedAt`/`NextUpdate`) in `swivy db status`'s output, per
  contracts/cli.md's `trivy_db` object (present only when the current
  generation includes trivy-db data).

**Checkpoint**: All three user stories independently functional.

---

## Phase 6: Polish & Cross-Cutting Concerns

- [x] T020 Re-confirm the wolfi `"FixedVersion":"0"` sentinel's real
  meaning against a handful of real wolfi entries with known public
  fix status (research.md's open item); update spec.md's Edge Cases and
  this file's outcome note with the finding either way.
  **Outcome (2026-09-26)**: confirmed, sourced, no guess. trivy-db's own
  upstream Go source (`pkg/vulnsrc/wolfi/wolfi.go`) passes `FixedVersion`
  straight through as the raw key of Wolfi's own upstream `secfixes` map;
  fetching that real, live `security.json` directly showed `"0"` is a
  common, deliberate upstream Wolfi convention (1070/1436 packages), used
  per-CVE alongside genuinely-fixed version keys for the same package —
  "affected, no version-specific fix recorded yet". The existing
  documented behavior (treat as no known fix) is correct as-is; see
  spec.md's Edge Cases for the full evidence. No code change.
- [x] T021 [P] Update `docs/site/src/functionality/local-database.md`
  and `docs/site/src/reference/cli.md` with `--source` and the new
  `db status` fields; regenerate `docs/site/book/` is not required
  (mdBook builds on demand via `moon run doc`/`moon run docs-build`).
- [x] T022 Update `specs/ROADMAP.md`'s wave 013 row.
- [x] T023 Run `moon run parity-db` (extended to include `--source both`,
  per quickstart.md) and `moon run parity-check`; confirm SC-002 (wave-7
  UBI9 gap closed) and FR-008 (0 unexplained differences) with real
  numbers, not an assumption.
- [x] T024 Run `moon run ci` (fmt-check + test) and `moon run bench-check`;
  confirm no regression to existing OSV.dev-only `db update` performance
  (SC-004).

## Dependencies & Execution Order

- **Setup (T001-T002)**: no dependencies.
- **Foundational (T003-T007)**: depends on Setup; blocks every user
  story — the BoltDB reader is the one thing every story needs.
- **User Story 1 (T008-T015)**: depends on Foundational only.
- **User Story 2 (T016-T017)**: depends on Foundational and on US1's
  `update.zig`/`cli.zig` wiring (T014) existing to extend.
- **User Story 3 (T018-T019)**: depends on Foundational and US1's
  `DataSourceEntry`/ingestion plumbing (T010, T013); independent of US2.
- **Polish (T020-T024)**: after all desired stories are complete.

## Parallel Opportunities
- T007 (bolt reader tests) can start as soon as T004-T006 land.
- T008 (ingest tests) is independent of T009 (fetch) and can be written
  against T002's fixture directly, in parallel with T009.
- T018 and T019 (US3) can run in parallel with each other; both need
  US1's T010/T013 done first.

## Implementation Strategy

### MVP First (User Story 1 only)
Complete Setup → Foundational → User Story 1 → validate with
`zig build trivydb-live` against the real artifact → independently
shippable (widens OS-distro coverage; does not close the wave-7 UBI9
Red Hat gap — see Outcome below).

### Incremental Delivery
Setup + Foundational → US1 (MVP, widens coverage) → US2 (`--source both`
convenience) → US3 (attribution/freshness polish) → Polish (docs,
roadmap, full parity re-verification).

## Outcome (2026-09-27)

All 24 tasks complete and independently verified (clean `zig build`,
`zig fmt --check .`, 485/485 `zig build test`, `moon run ci`, `moon run
bench-check`, no unauthorized commits). T023's real end-to-end run
(`--source both` against the actual ~1.4 GB trivy-db artifact and real
Trivy, `moon run parity-db` + `moon run parity-check`) found two real bugs that
no unit test against the small hand-built fixture could have caught:

1. A use-after-unmap in `ingest.zig`'s `parseDataSourceEntry` (strings
   aliasing `trivy.db`'s own mmap after `close()` unmapped it) — fixed.
2. The real `"Red Hat"` bucket's record shape
   (`{"Entries":[{"Affected":[...],"Cves":[...],"Status":N}]}`, no
   per-package-per-CVE `FixedVersion`) is genuinely different from every
   other bucket this wave's schema research sampled, and the lenient
   JSON parse silently succeeded into meaningless null-valued rows
   instead of erroring — an earlier verification pass mistook "1.16M
   advisories, zero parse errors" for correctness. Fixed by explicitly
   excluding `"Red Hat"`/`"Red Hat CPE"` from ingestion (logged, not
   silent) rather than shipping rows that could never usefully match.

Per an explicit user decision (2026-09-27, in response to this exact
finding): ship what works now: SUSE, Photon OS, Azure Linux,
CBL-Mariner, Oracle Linux, rocky, wolfi, and the language ecosystems all
ingest and verify correctly (901,228 real trivy-db advisories in the
real parity database, `db verify` clean, `moon run parity-check`: 524
differences, 0 unexplained — identical before and after the Red Hat
exclusion, confirming zero behavioral regression). Real Red Hat support
(decoding the `Entries`/`Status`/CPE-index model and reconciling it with
the scanner's `"Red Hat:enterprise_linux:<major>"` query naming) is
explicitly out of scope for this wave — tracked in `specs/ROADMAP.md` as
a wave 14 candidate. Wave 7's original UBI9 194-unfixed-CVE gap is
**still open**.
