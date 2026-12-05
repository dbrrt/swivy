# Implementation Plan: Reporting, Enrichment and Policy

**Branch**: `main` | **Date**: 2026-09-25 | **Spec**: [spec.md](./spec.md)

## Summary

Extend `types.Finding`/`Vulnerability` with severity/CVSS/fixed-version/
aliases/references/summary fields, populated from whichever match path ran
(wave 4's local `db/match.zig`, already storing all of this in `AdvisoryRow`
plus the ALIASES/STRINGS sections; or wave 1/3's `osv.zig` online path,
extended to request/parse the same OSV.dev response fields). Add policy
filters (`--severity`, `--ignore-unfixed`, `--ignorefile`, `--exit-code`) as
a pure post-processing pass over `[]types.Finding` shared by both paths. Add
`sarif` and `cyclonedx` to `report.Format`. Bump the JSON report's
`schema_version` to 2.

## Technical Context

Zig 0.16 stdlib only (`std.json` for SARIF/CycloneDX, both plain JSON
documents — no schema-validation library; tests assert structural shape and
required fields against the public schemas by hand). Storage: N/A. Tests:
offline, using wave 1/4's existing fixtures plus new ignore-file fixtures.
Target Linux x86_64/aarch64. Performance: enrichment happens inside the
existing match tasks (local db) or the existing OSV response parse (online),
adding no new stage — SC-004 (<5% overhead) is gated by wave 2's harness.

## Constitution Check

- I Performance: PASS — enrichment is inline in existing tasks/parse steps,
  no new serial pass; wave 2's bench gate enforces SC-004.
- II Concurrency: PASS — no new concurrent stage; policy filtering is a
  single-threaded pass over the already-merged `[]Finding` slice (same
  place table/json rendering already runs serially today).
- III Parity: PASS — severity/fixed-version parity with Trivy is SC-001.
- IV Tests: PASS — offline fixtures; SARIF/CycloneDX shape asserted by hand
  (field presence/types), not by an external validator library (none in
  stdlib) — flagged as the one place this wave can't fully automate
  schema conformance; `--cross-check` against a real validator is a manual
  step, documented in quickstart, not part of `zig build test`.
- V Stdlib: PASS — no new dependency.
- VI Simplicity: filters and format writers are pure functions over
  `[]Finding`, same shape as the existing `report.write` dispatch.

No violations.

## Project Structure

```text
src/types.zig       Finding/Vulnerability gain severity_class, cvss_score,
                     cvss_vector, aliases, fixed_version, summary, references
src/osv.zig         parse OSV's severity[]/database_specific.severity/
                     references[]/aliases[] from the querybatch response
src/db/match.zig     populate the same fields from AdvisoryRow + sections
src/policy.zig       --severity, --ignore-unfixed, --ignorefile parsing and
                     application; exit-code decision
src/report/
├── sarif.zig        SARIF 2.1.0 writer
└── cyclonedx.zig     CycloneDX 1.6 JSON writer
src/report.zig       Format gains .sarif/.cyclonedx; schema_version = 2;
                     table output grouped/sorted by severity
src/main.zig         --severity/--ignore-unfixed/--ignorefile/--exit-code/
                     --output/--quiet/--no-progress flags
testdata/ignorefiles/  fixture .swivyignore files
docs/report-schema.md   versioned JSON schema documentation (FR-002)
```
