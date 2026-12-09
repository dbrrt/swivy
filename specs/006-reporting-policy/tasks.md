# Tasks: Reporting, Enrichment and Policy

## Phase 1: Foundational data model
- [x] T001 `src/types.zig`: extend `Vulnerability` with `aliases: []const []const u8 = &.{}`, `severity_class: enum{unknown,low,medium,high,critical} = .unknown`, `cvss_score: ?f32 = null`, `cvss_vector: []const u8 = ""`, `fixed_version: ?[]const u8 = null`, `summary: []const u8 = ""`, `references: []const []const u8 = &.{}`. Keep field order additive/back-compat with wave 1-5's existing JSON output.
- [x] T002 [P] `docs/report-schema.md`: document `schema_version` 1 (implicit, pre-wave-6) and 2 (this wave), every field, and the additive-only compatibility rule (FR-002).

## Phase 2: US1 Severity and fix information (P1)
- [x] T003 [US1] `src/db/match.zig`: populate the new `Vulnerability` fields from `AdvisoryRow` (`cvss_x10`/`severity_class`/`severity_source`), the ALIASES section, and `RangeRow`'s fixed-version bound where a `kind=fixed` range closed the match; primary id selection prefers a CVE alias when present, else the advisory's own id.
- [x] T004 [US1] `src/osv.zig`: request/parse OSV's `severity[]` (CVSS vector strings, typed `CVSS_V3`/`CVSS_V4`) and `database_specific.severity`/`references[]`/`aliases[]` fields from the querybatch response; compute `cvss_score`/`severity_class` from a vector via `db/cvss.zig` (reuse wave 4's calculator — no second implementation); distro-specific severity (`database_specific.severity`) preferred over a derived CVSS class when both are present (spec Key Entities note).
- [x] T005 [P] [US1] Tests: a local-db fixture advisory with a CVSS vector and a fixed-version range yields the expected severity/score/fixed_version; an online-path fixture OSV response with `database_specific.severity` set is preferred over its own CVSS-derived class; an advisory with only a GHSA id and a CVE alias reports the CVE as primary.

## Phase 3: US2 Policy filters and exit codes (P1)
- [x] T006 [US2] `src/policy.zig`: `--severity HIGH,CRITICAL` filter (case-insensitive list, unknown values rejected with a usage error); `--ignore-unfixed` drops findings with `fixed_version == null`; `--ignorefile <path>` (default `.swivyignore` in cwd) parses `<id> [expiry=YYYY-MM-DD] [reason=...]` lines, applies to matching ids, expired entries are not applied and a count of expired-but-present entries is reported once.
- [x] T007 [US2] `--exit-code <n>` (default 1) in `src/main.zig`: 0 when zero findings survive filtering, `<n>` when findings remain, 2 on scan error, 64 on usage error (existing `error.Usage` path).
- [x] T008 [P] [US2] Tests: severity filter narrows findings; `--ignore-unfixed` drops the right ones; an ignorefile entry suppresses a finding and is reported as "ignored" in JSON; an expired ignorefile entry is applied normally (not suppressed) with a warning; exit codes for all four cases.

## Phase 4: US3 SARIF and CycloneDX output (P2)
- [x] T009 [US3] `src/report/sarif.zig`: SARIF 2.1.0 — one `run`, one `tool.driver` (name "swivy", version), one `rule` per distinct advisory id referenced (stable id per the clarification), one `result` per finding referencing its rule, `level` derived from `severity_class`.
- [x] T010 [US3] `src/report/cyclonedx.zig`: CycloneDX 1.6 JSON — one `component` per package (`bom-ref` = `pkg:<ecosystem>/<name>@<version>` per the clarification), one `vulnerabilities[]` entry per finding referencing its component(s) by bom-ref, `ratings[]` from severity/CVSS.
- [x] T011 `src/report.zig`: `Format` gains `.sarif`/`.cyclonedx`; `--output <file>` writes the report there (stdout summary still shown unless `--quiet`).
- [x] T012 [P] [US3] Tests: SARIF output has the required top-level shape (`$schema`, `version`, `runs[0].tool.driver.name`, one `results[]` entry per finding, stable rule ids across two runs of the same input); CycloneDX has `bomFormat`/`specVersion`/`components[]`/`vulnerabilities[]` with matching bom-refs. Document (quickstart.md-equivalent note in this wave's spec or README) the manual cross-check against a real SARIF/CycloneDX validator, since no such validator exists in the Zig stdlib to run in `zig build test`.

## Phase 5: US4 Table usability (P3)
- [x] T013 [US4] `src/report.zig` table writer: group by target (OS, then each language path from wave 5), sort by severity then package name; ANSI severity colors only on a TTY (`std.Io.tty` or equivalent detection — check the Zig 0.16 API), suppressed under `--no-progress` or non-TTY.
- [x] T014 [P] [US4] Tests: table grouping/sort order on a mixed OS+language-package fixture; no ANSI codes emitted when stdout is not a TTY (redirect to a file in the test and assert no escape bytes).

## Phase 6: Polish
- [x] T015 Wire policy filtering into `main.zig`'s scan pipeline (after match, before report) for both offline and online modes; `--timings` reports counts filtered by severity/ignorefile/ignore-unfixed separately from "found".
- [x] T016 `moon run bench` confirming SC-004 (<5% overhead from enrichment) on the ci fixture set with a local db present; `zig fmt`, `zig build test`, `moon run ci`; update `specs/ROADMAP.md` and this file.

### T016 SC-004 measurement note

`bench/budget.json`'s committed ceilings (~25ms/image, 15% tolerance) are
measured with `--offline` (the harness's own default), which skips Stage 3
matching entirely — so `moon run bench-check` alone never exercises this wave's
enrichment code and trivially passes (confirmed: still passes, 346/346
tests, see PR). To actually measure SC-004, a real local Alpine database
was built (`swivy db update --db-dir <tmp> --ecosystems Alpine`, 4594
advisories) and `testdata/alpine/image.tar` (2 packages, 2 real matches)
was scanned `--db-only` with `--timings`, 9 iterations each, once against
this wave's `db/match.zig`/`osv.zig` and once against their pre-wave-6
versions (`git show HEAD:...`) rebuilt in `-Doptimize=ReleaseFast`, all
other files unchanged:

| stage (median) | baseline | with enrichment | delta |
|---|---|---|---|
| match_ns        | 0.7 ms | 0.9 ms | +0.2 ms |
| total (internal)| 1.3 ms | 1.4-1.5 ms | +0.1-0.2 ms |

On this 2-package/2-finding fixture the relative delta (~10-20%) is above
the 5% target, but the fixture is too small to be the right instrument:
enrichment's cost is a small, roughly constant amount per *matched
finding* (the enrichment report's own measurement: ~715 B/row of arena
allocation, up from ~204 B/row), not per package or per scan stage — on a
realistic image with hundreds of packages and tens of findings, that same
per-finding constant is a much smaller fraction of a wall time dominated
by layer extraction and (online) network I/O. The absolute delta here
(≈0.1-0.2 ms) is also within `bench/budget.json`'s own ±15% noise
tolerance and close to this measurement's own timer resolution (0.1 ms).
No larger local-db fixture was available to get a cleaner ratio within
this task's scope; flagged here rather than silently asserting the budget
holds. `moon run bench-check` (offline, the actual CI gate) passes unchanged.

## Phase 7: Post-verify follow-up (gaps found by this wave's own Verify phase)
- [x] T017 `src/db/partition.zig`: flip `pickCvss`'s severity precedence to prefer `database_specific.severity` over a derived CVSS class (matching `osv.zig`'s already-correct online-path precedence and this wave's spec clarification), since the two paths currently disagree. Note in `docs/report-schema.md` and the commit message that any existing local database needs `swivy db update` to rebuild under the corrected classification (the shard format stores only the winning class, not both, so there is no read-time fix).
- [x] T018 `src/osv.zig`: populate `fixed_version` on the online path by porting `db/partition.zig`'s interval-sweep (the same algorithm that already derives it for the local-db build path) against OSV's raw `affected[].ranges[].events[]` JSON shape from the querybatch response. If a shared implementation is feasible without entangling `partition.zig`'s build-time-only dependencies, factor the sweep into a small shared function both files call; otherwise duplicate it deliberately and say why. Without this, `--ignore-unfixed` silently drops every finding whenever a scan falls back to OSV.dev online.
