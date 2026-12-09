---

description: "Task list for OS Detection and Layer Semantics"
---

# Tasks: OS Detection and Layer Semantics

**Input**: Design documents from `/specs/001-os-detection-layer-semantics/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/module-functions.md, quickstart.md

**Tests**: Constitution Principle IV (fixture-driven, network-free tests) is
non-negotiable for this project, so test tasks are included for every story.

**Organization**: Tasks are grouped by user story (P1 first) so each story is
independently implementable and testable per `quickstart.md`.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an
  incomplete task)
- **[Story]**: US1 (release-precise OS matching), US2 (whiteouts), US3 (rpm
  databases), US4 (OSV pagination/retry)

## Path Conventions

Single Zig project per `plan.md`: modules under `src/`, fixtures under
`testdata/`, tests colocated in `test`/`test <name>` blocks per existing
convention (see `src/pkgdb.zig`).

---

## Phase 1: Setup

- [x] T001 Create `testdata/` directory layout: `testdata/alpine/`,
      `testdata/debian/`, `testdata/ubuntu/`, `testdata/ubi9/`,
      `testdata/distroless/`, `testdata/whiteout/`, `testdata/rpm/`,
      `testdata/osv/`, each with a `.gitkeep` placeholder plus a short
      `README.md` in `testdata/README.md` documenting how each fixture was
      produced/trimmed (per FR-010 and Constitution Principle IV).
- [x] T002 [P] Build committed fixture tarballs `testdata/alpine/image.tar`,
      `testdata/debian/image.tar`, `testdata/ubuntu/image.tar` — single-layer
      `docker save`-shaped tarballs (manifest.json + one layer.tar) containing
      only `etc/os-release` and the relevant package database
      (`lib/apk/db/installed` / `var/lib/dpkg/status`), trimmed to a handful
      of real package records each, per `research.md` §1 and existing
      `testdata` conventions described in T001's README.

## Phase 2: Foundational (blocking prerequisites)

**Purpose**: Shared type and data-flow changes every user story's tests
depend on.

- [x] T003 Extend `types.Package` in `src/types.zig` with `epoch: ?u32 = null`
      and `arch: []const u8 = ""` fields (data-model.md "RpmPackage" —
      folded into `Package`, not a new type per Principle VI); update the
      `test parseApkInstalled` / `test parseDpkgStatus` struct literals in
      `src/pkgdb.zig` only if the added fields break exhaustive literal
      init (they won't, since both new fields have defaults).
- [x] T004 Add `layer_index: usize` to the internal `FoundDb` struct in
      `src/scanner.zig` (data-model.md "LayerEntry"), and populate it in
      `scanLayer`/`scanLayerTask` from the layer's position in the
      `layers` slice passed to `scanImageTar`.
- [x] T005 Add `WhiteoutMarker` type to `src/scanner.zig`:
      `struct { layer_index: usize, kind: enum { file, opaque }, path: []const u8 }`
      (data-model.md "WhiteoutMarker"), and add a
      `whiteouts: std.ArrayList(WhiteoutMarker) = .empty` field to
      `LayerSlot`.

**Checkpoint**: `zig build test` still passes (existing tests unaffected by
additive fields); foundational types exist for US2/US3 to build on.

---

## Phase 3: User Story 1 - Release-precise OS matching (P1)

**Goal**: Detect OS family/version from merged `etc/os-release` and use a
release-precise OSV ecosystem string.

**Independent Test**: Scan `testdata/alpine/image.tar` offline; JSON report's
`os` object is `{"family":"alpine","version":"3.20.3"}` and a unit test on
`osrelease.parse` + `osvEcosystem()` confirms `Alpine:v3.20` (quickstart.md
Scenario 1).

- [x] T006 [P] [US1] Create `src/osrelease.zig` with `OsRelease` struct
      (`family`, `version_id`, `pretty_name` — all `[]const u8`, per
      data-model.md) and `parse(gpa, data: []const u8) !OsRelease` that reads
      `KEY=VALUE` lines (double-quoted values and `\`-escapes per the
      systemd os-release spec), extracting `ID`, `VERSION_ID`, `PRETTY_NAME`,
      and `ID_LIKE`; return `error.InvalidOsRelease` when `ID` is absent.
- [x] T007 [US1] Implement `OsRelease.osvEcosystem(self: OsRelease) []const u8`
      in `src/osrelease.zig` per the mapping table in `research.md` §1
      (alpine→`Alpine:v{major.minor}`, debian→`Debian:{version_id}`,
      ubuntu→`Ubuntu:{version_id}`, rhel/centos→`Red Hat:{major}`,
      rocky→`Rocky Linux:{major}`, almalinux→`AlmaLinux:{major}`,
      amzn→`Amazon Linux:{version_id}`, fedora→`Fedora:{version_id}`,
      opensuse-leap→`openSUSE:{version_id}`, sles→`SUSE Linux Enterprise Server:{version_id}`),
      falling back to `ID_LIKE`'s mapping, then to a generic `"<ID capitalized>"`
      string when nothing matches.
- [x] T008 [P] [US1] Add unit tests `test parse` and `test osvEcosystem` in
      `src/osrelease.zig` using inline os-release excerpts for alpine,
      debian, ubuntu, rhel/ubi9, rocky, amzn2023, opensuse-leap (contracts/module-functions.md
      "osrelease.zig" test list) — no fixture tarballs needed for this test,
      just raw `os-release` string literals.
- [x] T009 [US1] In `src/pkgdb.zig`, extend `classify()` to recognise
      `var/lib/dpkg/status.d/<name>` (distroless layout) returning a new
      `DbKind.dpkg_status_d`, and add `parseDpkgStatusD(gpa, data) !?types.Package`
      that parses a single RFC-822 stanza without a `Status:` line as
      implicitly installed (research.md §8); wire it into `parse()`'s switch.
- [x] T010 [P] [US1] Add fixture `testdata/distroless/image.tar` (one layer,
      several `var/lib/dpkg/status.d/<pkg>` files, no `etc/os-release`) and a
      `test classify` / `test parseDpkgStatusD` case in `src/pkgdb.zig`.
- [x] T011 [US1] In `src/scanner.zig`'s `scanImageTar`, after building
      `merged`, look up `etc/os-release` (falling back to `usr/lib/os-release`)
      in `merged`, call `osrelease.parse` when present, and store the
      resulting `?osrelease.OsRelease` in `ScanResult` as a new field
      `os_release: ?osrelease.OsRelease`.
- [x] T012 [US1] In `src/osv.zig`, add an `os_release: ?osrelease.OsRelease`
      parameter to `queryBatch` (contracts/module-functions.md "osv.zig");
      when non-null, use `os_release.?.osvEcosystem()` for every query's
      ecosystem string instead of `pkg.ecosystem.osvName()`; update the call
      site in `src/scanner.zig`'s `osvChunkTask`/`scanImageTar` to pass
      `result.os_release` (renaming as needed since `ScanResult` isn't built
      yet at call time — thread it through `OsvSlot` or a shared parameter).
- [x] T013 [US1] In `src/report.zig`, add `os: ?struct { family: []const u8, version: []const u8 }`
      to the `Doc` struct in `writeJson` and populate it from
      `result.os_release` (FR-009); leave `writeTable` unchanged in this
      task (table OS display is covered by wave 006).
- [x] T014 [US1] Add an integration test in `src/scanner.zig` (or a new
      `test "scanImageTar detects os-release"` block) that scans
      `testdata/alpine/image.tar` with `.offline = true` and asserts
      `result.os_release.?.family` is `"alpine"` and
      `result.os_release.?.osvEcosystem()` is `"Alpine:v3.20"`.

**Checkpoint**: `zig build test` passes; `zig build run -- scan --tar
testdata/alpine/image.tar --format json --offline` shows the `os` object per
quickstart.md Scenario 1.

---

## Phase 4: User Story 2 - Correct layer merging with whiteouts (P1)

**Goal**: Layer merge honours `.wh.<name>` and `.wh..wh..opq` markers in
manifest order so removed/replaced packages don't leak into the inventory.

**Independent Test**: `testdata/whiteout/image.tar`'s 3-layer fixture (install
db → whiteout → reinstall smaller db) yields only the final layer's packages
(quickstart.md Scenario 2).

- [x] T015 [P] [US2] Add `classifyWhiteout(path: []const u8) ?struct { kind: WhiteoutKind, path: []const u8 }`
      to `src/image.zig` (contracts/module-functions.md "image.zig"),
      recognising `.wh.<name>` (kind `.file`, returns the dir/name with the
      whiteout prefix stripped) and `.wh..wh..opq` (kind `.opaque`, returns
      the containing directory), and *not* matching non-whiteout paths that
      merely start with `.wh` (e.g. `.wheel-config`).
- [x] T016 [P] [US2] Add `test classifyWhiteout` in `src/image.zig` covering:
      a file whiteout, an opaque whiteout, a non-whiteout `.wh`-prefixed file,
      and a whiteout inside a nested directory.
- [x] T017 [US2] In `src/scanner.zig`'s `scanLayer`, call
      `image.classifyWhiteout` on every tar entry's path (alongside the
      existing `pkgdb.classify` call) and append matches to
      `slot.whiteouts` (using the `layer_index` from T004) instead of, or in
      addition to, the existing `pkgdb.classify` handling for that entry.
- [x] T018 [US2] Rewrite the merge step in `scanImageTar` (the `merged:
      StringArrayHashMapUnmanaged(FoundDb)` construction) to process layers
      in ascending `layer_index` (manifest) order: for each layer, first
      apply any `.opaque` whiteouts from `slot.whiteouts` by removing every
      key in `merged` with that directory prefix contributed by a strictly
      lower `layer_index`, then apply `.file` whiteouts by removing the
      exact path if contributed by a strictly lower `layer_index`, then
      insert/overwrite `merged` with this layer's `slot.dbs` entries — per
      `research.md` §2 and `data-model.md`'s `WhiteoutMarker` state
      transition (single ordered pass, still fully serial after
      `group.await`, so Principle I/II are unaffected).
- [x] T019 [P] [US2] Add fixture `testdata/whiteout/image.tar`: layer 0 installs
      a `var/lib/dpkg/status` with 2 packages, layer 1 contains
      `var/lib/dpkg/.wh.status`, layer 2 installs a fresh `var/lib/dpkg/status`
      with 1 different package (per quickstart.md Scenario 2).
- [x] T020 [US2] Add an integration test in `src/scanner.zig` that scans
      `testdata/whiteout/image.tar` with `.offline = true` and asserts
      `result.packages.len == 1` and the single package matches layer 2's
      package, not layer 0's.

**Checkpoint**: `zig build test` passes; whiteout fixture produces zero stale
packages (spec SC-003).

---

## Phase 5: User Story 3 - rpm-based images (P2)

**Goal**: Parse rpm package databases in SQLite, BerkeleyDB hash and ndb
formats, sharing one rpm header-blob parser (research.md §3–§6).

**Independent Test**: `testdata/rpm/{sqlite,bdb,ndb}.db` each yield the same
known name/version/epoch/arch set through the shared parser
(quickstart.md Scenario 3).

- [x] T021 [US3] Implement `parseHeaderBlob(gpa, blob: []const u8) !?types.Package`
      in `src/pkgdb.zig` per research.md §3: read the 8-byte header, `il`/`dl`
      (u32 BE each), the `il` index entries (`tag: i32 BE, type: u32 BE,
      offset: u32 BE, count: u32 BE`), and extract `RPMTAG_NAME` (1000),
      `RPMTAG_VERSION` (1001), `RPMTAG_RELEASE` (1002), `RPMTAG_EPOCH` (1003,
      optional int32), `RPMTAG_ARCH` (1022); return `null` (not an error) when
      `NAME` or `VERSION` is missing, matching the "skip malformed record"
      tolerance in contracts/module-functions.md; format `version` as
      `[epoch:]version-release` (FR-005).
- [x] T022 [P] [US3] Add `test parseHeaderBlob` in `src/pkgdb.zig` with a
      hand-built minimal header blob asserting name/version/release/epoch/arch
      extraction, and a case with a missing epoch tag asserting the version
      string has no `epoch:` prefix.
- [x] T023 [US3] Implement `parseRpmSqlite(gpa, data: []const u8) ![]types.Package`
      in `src/pkgdb.zig` per research.md §4: parse the SQLite file header
      (page size at offset 16), walk the schema table on page 1 to find the
      `Packages` table's root page, then walk that table b-tree (leaf pages,
      cell pointer arrays, varint record headers) yielding each row's `blob`
      column, feeding each to `parseHeaderBlob`; return
      `error.CorruptDatabase` on an invalid header magic or an out-of-range
      page reference (contracts/module-functions.md error contract).
- [x] T024 [P] [US3] Add fixture `testdata/rpm/sqlite.db` (a real or
      minimally hand-built rpm sqlite db with 2-3 package rows) and
      `test parseRpmSqlite` plus a `testdata/rpm/sqlite-corrupt.db` fixture
      with a truncated/invalid header asserting `error.CorruptDatabase`.
- [x] T025 [US3] Implement `parseRpmBdb(gpa, data: []const u8) ![]types.Package`
      in `src/pkgdb.zig` per research.md §5: verify the BDB generic metadata
      page magic (`0x00061561`), read page size/count, walk hash pages
      (following `H_OFFPAGE` overflow items when a value spans multiple
      pages), and feed each value blob to `parseHeaderBlob`; return
      `error.CorruptDatabase` on bad magic or an out-of-range page reference.
- [x] T026 [P] [US3] Add fixture `testdata/rpm/bdb.db` and
      `test parseRpmBdb` plus a corrupt-magic fixture asserting
      `error.CorruptDatabase`.
- [x] T027 [US3] Implement `parseRpmNdb(gpa, data: []const u8) ![]types.Package`
      in `src/pkgdb.zig` per research.md §6: verify the 8-byte `RpmP` magic +
      version header, read the fixed slot table
      (`pkgIndex, blobOffset, blobLen, checksum` per slot), and feed each
      slot's blob to `parseHeaderBlob`; return `error.CorruptDatabase` on bad
      magic or an out-of-range slot.
- [x] T028 [P] [US3] Add fixture `testdata/rpm/ndb.db` and `test parseRpmNdb`
      plus a corrupt-magic fixture asserting `error.CorruptDatabase`.
- [x] T029 [US3] Extend `classify()` and the `DbKind` enum in `src/pkgdb.zig`
      to distinguish `rpm_sqlite` (`var/lib/rpm/rpmdb.sqlite`), `rpm_bdb`
      (`var/lib/rpm/Packages`), and `rpm_ndb`
      (`usr/lib/sysimage/rpm/Packages.db`, `usr/lib/sysimage/rpm/rpmdb.sqlite`
      variants as applicable), replacing the single `.rpm` variant, and wire
      each into `parse()`'s dispatch to T023/T025/T027; update
      `test classify` for the new variants.
- [x] T030 [US3] Add fixture `testdata/ubi9/image.tar` (one layer,
      `etc/os-release` with `ID=rhel VERSION_ID="9.4"`, plus
      `var/lib/rpm/rpmdb.sqlite` reusing T024's fixture content) and an
      integration test in `src/scanner.zig` asserting the scan's package
      list matches the sqlite fixture's known packages and
      `result.os_release.?.osvEcosystem()` is `"Red Hat:9"`.

**Checkpoint**: `zig build test` passes; all three rpm formats parse to the
same known package set (spec SC-001 groundwork); a corrupt db in any format
fails the scan with a named error (User Story 3 Acceptance Scenario 4).

---

## Phase 6: User Story 4 - Complete OSV results (P2)

**Goal**: Follow OSV.dev pagination to completion and retry transient
failures with bounded exponential backoff plus jitter (research.md §7).

**Independent Test**: Recorded paginated response fixtures produce findings
from both pages; simulated 429s retry then succeed or fail after 3 attempts
(quickstart.md Scenario 4).

- [x] T031 [US4] Add a `fetchWithRetry` helper in `src/osv.zig` that wraps
      the existing `client.fetch` call: on HTTP 429 or 5xx, retry up to 3
      attempts total, sleeping `200ms * 2^attempt` plus up to ±25% random
      jitter between attempts (FR-008, spec Clarifications 2026-09-24);
      non-retryable statuses (4xx other than 429) return immediately without
      retrying; exhausting retries returns `error.OsvRequestFailed`.
- [x] T032 [US4] Rewrite `queryBatch` in `src/osv.zig` to: (1) send the
      initial batch through `fetchWithRetry`; (2) collect every query whose
      `QueryResult.next_page_token` is non-null; (3) if any remain, issue
      concurrent follow-up `querybatch` requests (one per still-paginating
      subset) via `Io.Group`, each also going through `fetchWithRetry`,
      merging returned `vulns` into the corresponding package's finding
      across pages, and repeating until no `next_page_token` remains
      (FR-007; contracts/module-functions.md "osv.zig" postcondition).
- [x] T033 [P] [US4] Add fixture files `testdata/osv/page1.json` and
      `testdata/osv/page2.json` (recorded-shape `BatchResponse` JSON, page 1
      carrying a `next_page_token` for one query, page 2 its continuation).
- [x] T034 [US4] Add `test "queryBatch follows pagination"` in `src/osv.zig`
      using a test-only HTTP transport (or a loopback `std.http.Server`
      fixture serving `testdata/osv/page1.json` then `page2.json`) asserting
      the merged finding list contains vulnerabilities from both pages, with
      no request reaching the real OSV.dev host.
- [x] T035 [P] [US4] Add `test "queryBatch retries transient failures"` in
      `src/osv.zig` using the same test transport, serving two 429 responses
      followed by a 200, asserting the call succeeds; and a second case
      serving three consecutive 429s asserting `error.OsvRequestFailed`.

**Checkpoint**: `zig build test` passes; OSV pagination and retry are fully
covered offline (User Story 4 Acceptance Scenarios 1-2).

---

## Phase 7: Polish & Cross-Cutting Concerns

- [x] T036 [P] Update `specs/ROADMAP.md`'s status table: mark wave 1's
      Clarified/Plan/Tasks columns done.
- [x] T037 [P] Run `moon run fmt` and `moon run fmt-check` across all changed files.
- [x] T038 Run full `zig build test` and confirm it completes in well under
      30s per spec SC-004; record the observed time in a short note in
      `specs/001-os-detection-layer-semantics/quickstart.md`'s "Full
      validation" section.
- [ ] T039 Manually run the parity check in `quickstart.md`'s final section
      against live Alpine/Debian/UBI9 images with Trivy installed, and record
      any explained differences as fixture notes referenced by spec SC-002
      (not required to pass CI, but required before calling this wave done
      per spec Success Criteria).

---

## Dependencies & Execution Order

- **Phase 1 (Setup)** → **Phase 2 (Foundational)**: T001-T002 before T003-T005.
- **Phase 2 (Foundational)** blocks all user story phases: T003 (Package
  fields) is needed by US3 (T021+); T004-T005 (layer_index, WhiteoutMarker)
  are needed by US2 (T017+).
- **US1 (Phase 3)** and **US2 (Phase 4)** are independent of each other and
  of US3/US4 — both P1, can be implemented in either order or in parallel by
  different people once Phase 2 is done.
- **US3 (Phase 5)** depends only on Phase 2 (T003); independent of US1/US2,
  though T030's fixture reuses os-release parsing from US1 (T006-T007) for
  its assertion — implement US1 first if working sequentially, or stub the
  ecosystem assertion in T030 if working US3 fully in parallel.
- **US4 (Phase 6)** is fully independent of US1-US3 (touches only
  `src/osv.zig`); can be implemented in parallel by a different contributor
  at any point after Phase 1.
- **Phase 7 (Polish)** after all targeted user stories are complete.

## Parallel Execution Examples

Within Phase 2 (after Phase 1): T003, T004+T005 touch different concerns of
the same files' *different* structs — T004/T005 both edit `scanner.zig` and
should run sequentially; T003 (`types.zig`) can run in parallel with them.

Within Phase 3 (US1): T006 and T008 (module + its own tests) are sequential
(same file); T010 (fixture) can run in parallel with T006-T009.

Across phases: once Phase 2 is done, a team could split as
{T006-T014 (US1)}, {T015-T020 (US2)}, {T021-T030 (US3)}, {T031-T035 (US4)}
across four parallel workstreams, since the phases touch disjoint code paths
(`osrelease.zig`+`osv.zig` ecosystem param / `image.zig`+scanner merge /
`pkgdb.zig` rpm parsers / `osv.zig` pagination) with the sole shared-file
friction being `src/scanner.zig` (US1's T011-T012 and US2's T017-T018 both
edit it — coordinate or serialize those two tasks specifically) and
`src/osv.zig` (US1's T012 adds a parameter that US4's T031-T032 also touch —
implement T012 first, or merge the two changes together).

## Implementation Strategy

**MVP first**: User Story 1 (release-precise OS matching, T006-T014) alone
already fixes the largest source of false positives and is independently
shippable/testable. User Story 2 (whiteouts) is equally P1 and should follow
immediately — together they're the wave's minimum bar for "no longer
obviously wrong" per the spec's stated purpose. User Stories 3 (rpm) and 4
(OSV pagination) are P2 and can land in either order after that, or in
parallel per the workstream split above.
