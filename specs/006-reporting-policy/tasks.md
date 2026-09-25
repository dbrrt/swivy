# Tasks: Reporting, Enrichment and Policy

## Phase 1: Foundational data model
- [ ] T001 `src/types.zig`: extend `Vulnerability` with `aliases: []const []const u8 = &.{}`, `severity_class: enum{unknown,low,medium,high,critical} = .unknown`, `cvss_score: ?f32 = null`, `cvss_vector: []const u8 = ""`, `fixed_version: ?[]const u8 = null`, `summary: []const u8 = ""`, `references: []const []const u8 = &.{}`. Keep field order additive/back-compat with wave 1-5's existing JSON output.
- [ ] T002 [P] `docs/report-schema.md`: document `schema_version` 1 (implicit, pre-wave-6) and 2 (this wave), every field, and the additive-only compatibility rule (FR-002).

## Phase 2: US1 Severity and fix information (P1)
- [ ] T003 [US1] `src/db/match.zig`: populate the new `Vulnerability` fields from `AdvisoryRow` (`cvss_x10`/`severity_class`/`severity_source`), the ALIASES section, and `RangeRow`'s fixed-version bound where a `kind=fixed` range closed the match; primary id selection prefers a CVE alias when present, else the advisory's own id.
- [ ] T004 [US1] `src/osv.zig`: request/parse OSV's `severity[]` (CVSS vector strings, typed `CVSS_V3`/`CVSS_V4`) and `database_specific.severity`/`references[]`/`aliases[]` fields from the querybatch response; compute `cvss_score`/`severity_class` from a vector via `db/cvss.zig` (reuse wave 4's calculator — no second implementation); distro-specific severity (`database_specific.severity`) preferred over a derived CVSS class when both are present (spec Key Entities note).
- [ ] T005 [P] [US1] Tests: a local-db fixture advisory with a CVSS vector and a fixed-version range yields the expected severity/score/fixed_version; an online-path fixture OSV response with `database_specific.severity` set is preferred over its own CVSS-derived class; an advisory with only a GHSA id and a CVE alias reports the CVE as primary.

## Phase 3: US2 Policy filters and exit codes (P1)
- [ ] T006 [US2] `src/policy.zig`: `--severity HIGH,CRITICAL` filter (case-insensitive list, unknown values rejected with a usage error); `--ignore-unfixed` drops findings with `fixed_version == null`; `--ignorefile <path>` (default `.z2ignore` in cwd) parses `<id> [expiry=YYYY-MM-DD] [reason=...]` lines, applies to matching ids, expired entries are not applied and a count of expired-but-present entries is reported once.
- [ ] T007 [US2] `--exit-code <n>` (default 1) in `src/main.zig`: 0 when zero findings survive filtering, `<n>` when findings remain, 2 on scan error, 64 on usage error (existing `error.Usage` path).
- [ ] T008 [P] [US2] Tests: severity filter narrows findings; `--ignore-unfixed` drops the right ones; an ignorefile entry suppresses a finding and is reported as "ignored" in JSON; an expired ignorefile entry is applied normally (not suppressed) with a warning; exit codes for all four cases.

## Phase 4: US3 SARIF and CycloneDX output (P2)
- [ ] T009 [US3] `src/report/sarif.zig`: SARIF 2.1.0 — one `run`, one `tool.driver` (name "z2", version), one `rule` per distinct advisory id referenced (stable id per the clarification), one `result` per finding referencing its rule, `level` derived from `severity_class`.
- [ ] T010 [US3] `src/report/cyclonedx.zig`: CycloneDX 1.6 JSON — one `component` per package (`bom-ref` = `pkg:<ecosystem>/<name>@<version>` per the clarification), one `vulnerabilities[]` entry per finding referencing its component(s) by bom-ref, `ratings[]` from severity/CVSS.
- [ ] T011 `src/report.zig`: `Format` gains `.sarif`/`.cyclonedx`; `--output <file>` writes the report there (stdout summary still shown unless `--quiet`).
- [ ] T012 [P] [US3] Tests: SARIF output has the required top-level shape (`$schema`, `version`, `runs[0].tool.driver.name`, one `results[]` entry per finding, stable rule ids across two runs of the same input); CycloneDX has `bomFormat`/`specVersion`/`components[]`/`vulnerabilities[]` with matching bom-refs. Document (quickstart.md-equivalent note in this wave's spec or README) the manual cross-check against a real SARIF/CycloneDX validator, since no such validator exists in the Zig stdlib to run in `zig build test`.

## Phase 5: US4 Table usability (P3)
- [ ] T013 [US4] `src/report.zig` table writer: group by target (OS, then each language path from wave 5), sort by severity then package name; ANSI severity colors only on a TTY (`std.Io.tty` or equivalent detection — check the Zig 0.16 API), suppressed under `--no-progress` or non-TTY.
- [ ] T014 [P] [US4] Tests: table grouping/sort order on a mixed OS+language-package fixture; no ANSI codes emitted when stdout is not a TTY (redirect to a file in the test and assert no escape bytes).

## Phase 6: Polish
- [ ] T015 Wire policy filtering into `main.zig`'s scan pipeline (after match, before report) for both offline and online modes; `--timings` reports counts filtered by severity/ignorefile/ignore-unfixed separately from "found".
- [ ] T016 `just bench` confirming SC-004 (<5% overhead from enrichment) on the ci fixture set with a local db present; `zig fmt`, `zig build test`, `just ci`; update `specs/ROADMAP.md` and this file.
