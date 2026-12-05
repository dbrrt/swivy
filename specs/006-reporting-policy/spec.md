# Feature Specification: Reporting, Enrichment and Policy

**Feature Branch**: `006-reporting-policy`

**Created**: 2026-09-24

**Status**: Draft

**Input**: User description: "Severity enrichment, policy filters, SARIF and CycloneDX output"

## Context

Findings today are bare OSV identifiers. Users of Trivy expect severity, fixed
versions, links, filters that turn findings into a pass/fail decision, and
machine formats that plug into GitHub code scanning and SBOM tooling. This
wave finishes the user-facing contract.

## Clarifications

### Session 2026-09-25

- Q: How is enrichment sourced for the local-db path vs the online path? → A: local db already stores CVSS score/vector/severity_source/aliases/references per advisory (wave 4's AdvisoryRow/ALIASES/STRINGS sections) — read directly, no extra parsing; the online path's OSV.dev `querybatch` response is extended to request/parse the same fields (`severity[]`, `database_specific.severity`, `references[]`, `aliases[]`) that OSV already returns, so both paths populate one shared `types.Finding` shape.
- Q: What is the JSON report's schema_version and compatibility policy? → A: integer `schema_version` starting at 2 (the existing unversioned shape from waves 1-5 is implicitly version 1); a field is only ever added, never removed or repurposed, within a major `schema_version`; a breaking change bumps it and is called out in CLAUDE.md.
- Q: SARIF rule stability — what is the rule id? → A: the advisory's primary id (CVE when present in aliases, else the advisory's own id) — stable across runs and across the local-db/online paths for the same advisory.
- Q: CycloneDX bom-ref scheme? → A: `pkg:<ecosystem>/<name>@<version>` (PURL-shaped, not a strict PURL for ecosystems without a registered PURL type) so component and vulnerability cross-references are stable across runs.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Severity and fix information (Priority: P1)

A user sees each finding's severity, CVSS score, fixed version and a link, and
can sort the table by severity.

**Independent Test**: Scan the alpine fixture with the miniature database and
check the table shows severity and fixed version columns.

**Acceptance Scenarios**:

1. **Given** an advisory with CVSS v3 or v4 vectors, **When** reported,
   **Then** severity (CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN) and numeric score are
   shown; distro-specific severity from the ecosystem is preferred when present.
2. **Given** an affected range with a `fixed` event, **When** reported,
   **Then** the fixed version is shown; otherwise "not fixed".
3. **Given** an advisory with aliases (CVE, GHSA), **When** reported, **Then**
   the primary id is the CVE when available and aliases are listed.

---

### User Story 2 - Policy filters and exit codes (Priority: P1)

A CI job fails only on what the team cares about.

**Acceptance Scenarios**:

1. **Given** `--severity HIGH,CRITICAL`, **When** scanned, **Then** only those
   findings are reported and counted for the exit code.
2. **Given** `--ignore-unfixed`, **When** scanned, **Then** findings with no
   fixed version are omitted.
3. **Given** a `.swivyignore` file (or `--ignorefile`) listing ids with optional
   expiry dates and reasons, **When** scanned, **Then** listed ids are omitted
   and reported as "ignored" in JSON.
4. **Given** `--exit-code 3`, **When** filtered findings remain, **Then** the
   process exits with 3; with no findings it exits 0; on scan error it exits 2.

---

### User Story 3 - SARIF and CycloneDX output (Priority: P2)

**Acceptance Scenarios**:

1. **Given** `--format sarif`, **When** scanned, **Then** the output validates
   against the SARIF 2.1.0 schema and uploads to GitHub code scanning with one
   result per finding and rules per advisory.
2. **Given** `--format cyclonedx`, **When** scanned, **Then** the output is a
   CycloneDX 1.6 JSON BOM with components for every package and
   vulnerabilities referencing them by bom-ref.
3. **Given** `--output <file>`, **When** scanned, **Then** the report is
   written there and the table summary still goes to stdout unless `--quiet`.

---

### User Story 4 - Table usability (Priority: P3)

**Acceptance Scenarios**:

1. **Given** a TTY, **When** the table is printed, **Then** severities are
   coloured and the output is grouped by target (OS, then each language path).
2. **Given** `--no-progress` or a non-TTY, **When** scanning, **Then** no
   spinner or colour codes are emitted.

### Edge Cases

- Advisories with no severity anywhere (report UNKNOWN, treat as LOW for
  filters unless `--severity UNKNOWN` is included).
- Multiple affected ranges for one package with different fixes (show the
  smallest fix above the installed version).
- Ignore entries that have expired (apply and warn).
- SARIF requires stable rule ids across runs.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The local database and online client MUST expose severity,
  CVSS vectors, aliases, summary, references and fixed versions per finding.
- **FR-002**: The JSON report format MUST be versioned (`schema_version`) and
  documented in `docs/report-schema.md`; changes are backward compatible within
  a major version.
- **FR-003**: `--severity`, `--ignore-unfixed`, `--ignorefile` and
  `--exit-code` MUST be supported with Trivy-compatible semantics.
- **FR-004**: SARIF 2.1.0 and CycloneDX 1.6 outputs MUST be produced and
  validated against their schemas in tests.
- **FR-005**: Exit codes MUST be: 0 no findings after filters, `--exit-code`
  value (default 1) when findings remain, 2 on scan error, 64 on usage error.
- **FR-006**: Table output MUST group by target and sort by severity then
  package name; colour only on TTY.
- **FR-007**: Enrichment MUST happen inside the match tasks so no serial
  post-processing pass is added.

### Key Entities

- **Finding** (extended): package, advisory id, aliases, severity, score,
  vector, fixed version, summary, references, target path.
- **IgnoreRule**: id, optional expiry, optional reason, optional path glob.
- **Report**: schema version, image metadata, os, targets, findings, ignored.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For the reference set, severity and fixed version match Trivy's
  for at least 98% of shared findings; the rest are explained in fixture notes.
- **SC-002**: SARIF output uploads to GitHub code scanning without warnings.
- **SC-003**: CycloneDX output passes the official CycloneDX CLI validator.
- **SC-004**: Reporting adds under 5% to total scan wall time on the reference
  set.

## Assumptions

- Distro-specific severity comes from the OSV `ecosystem_specific` and
  `database_specific` fields; no extra feeds (NVD, Red Hat OVAL) in this wave.
- Colour uses ANSI 16-colour codes only.
