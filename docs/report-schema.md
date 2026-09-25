# JSON report schema

z2's `--format json` output is a versioned contract (Constitution V,
spec 006 FR-002). This document describes every `schema_version` and the
compatibility rule that governs how the shape may change over time.

## Compatibility rule (ADDITIVE-ONLY)

Within one major `schema_version`, a field is only ever **added**, never
removed or repurposed:

- an existing key never changes meaning or type;
- an existing key is never deleted;
- new information appears as a new key, with a default/absence behaviour
  that existing consumers can safely ignore (either omitted entirely when
  not applicable, e.g. `timings` today, or a new key nested under an
  existing object).

A change that would remove or repurpose a field is a **breaking** change:
it MUST bump `schema_version` to a new major integer and MUST be called
out in `CLAUDE.md`. Consumers should treat unknown keys as forward-compat
noise to ignore (z2's own tests parse reports with
`.ignore_unknown_fields = true` for exactly this reason) and MUST NOT
assume a field absent from the JSON is `null`/zero unless this document
says so — some are omitted entirely (e.g. `timings`) rather than emitted
as `null`.

## schema_version 1 (implicit, waves 1-5)

No `schema_version` key is present in this version — its shape is
whatever `report.zig`'s `writeJson` produced before wave 6, and is
retroactively named "1" by spec 006's clarification so wave 6 has
something to version *against*. A reader that sees no `schema_version`
key at all MUST treat the report as version 1.

Top-level object:

| Key             | Type                        | Notes                                                                 |
|-----------------|-----------------------------|------------------------------------------------------------------------|
| `layers_scanned`| integer                     | Number of image layers scanned.                                       |
| `package_count` | integer                     | Total packages inventoried across the image.                          |
| `findings`      | array of `Finding`          | One entry per vulnerable package. Empty array when nothing is found.  |
| `os`            | `OsInfo` object or `null`   | `null` when no `/etc/os-release` (or `/usr/lib/os-release`) was found. |
| `timings`       | `Timings` object            | **Omitted entirely** (key absent, not `null`) unless the scan ran with `--timings`. |

`Finding` (version 1):

| Key       | Type                    | Notes                                             |
|-----------|-------------------------|----------------------------------------------------|
| `package` | `Package` object        | `name`, `version`, `ecosystem`, plus wave 4/5 additions (`epoch`, `arch`, `path`, `source_name`, `source_version`). |
| `vulns`   | array of `Vulnerability`| One entry per known vulnerability affecting `package`. |

`Vulnerability` (version 1):

| Key        | Type   | Notes                                   |
|------------|--------|------------------------------------------|
| `id`       | string | The advisory identifier as returned by OSV.dev or the local database (e.g. `CVE-2024-0001`, `GHSA-aaaa-bbbb-cccc`). |
| `modified` | string | RFC 3339 last-modified timestamp, or `""` when unknown. |

`OsInfo`:

| Key       | Type   |
|-----------|--------|
| `family`  | string |
| `version` | string |

`Timings` (only present with `--timings`; fields are added-to across
waves the same way, e.g. `db_used`/`db_unresolved_ecosystems`/
`db_unresolved_versions`/`db_online_fallback_ecosystems` from wave 4 —
listed here for completeness, not repeated field-by-field since
`Timings` is not this wave's concern):
`manifest_ns`, `layers_ns`, `inventory_ns`, `match_ns`, `layer_tasks`,
`osv_tasks`, `db_used`, `db_unresolved_ecosystems`,
`db_unresolved_versions`, `db_online_fallback_ecosystems`,
`bytes_extracted`, `alloc_bytes`.

## schema_version 2 (spec 006, this wave)

A later task in this wave (`src/report.zig`, not `types.zig`/this doc)
adds a top-level `"schema_version": 2` integer key so a reader can tell
versions 1 and 2 apart programmatically. Everything from version 1 above
is unchanged; version 2 only *adds* keys.

### `Vulnerability` gains (this task, `src/types.zig`)

Populated by whichever match path ran — the local database
(`src/db/match.zig`, reading `AdvisoryRow`'s `cvss_x10`/`severity_class`/
`severity_source`, the `ALIASES` section, and the fixed-version bound of
a `kind=fixed` `RangeRow`) or OSV.dev online (`src/osv.zig`'s
`querybatch` response, extended to request/parse `severity[]`,
`database_specific.severity`, `references[]` and `aliases[]`) — into one
shared shape, per spec 006's Clarifications. Every new field is additive
with a zero-value default, so a version-1 `Vulnerability{ .id = ...,
.modified = ... }` literal still compiles and still serializes to valid
version-2 JSON (the new keys just carry their defaults):

| Key              | Type                  | Default        | Notes |
|------------------|-----------------------|----------------|-------|
| `aliases`        | array of string       | `[]`           | Other identifiers for the same advisory (CVE/GHSA/DSA/PYSEC/...), not including `id` itself. |
| `severity_class` | string enum           | `"unknown"`    | One of `unknown`, `low`, `medium`, `high`, `critical`. `unknown` means no severity information exists anywhere (spec 006 Edge Cases); policy filters treat `unknown` as `low` unless `--severity UNKNOWN` is explicitly requested. |
| `cvss_score`     | number or `null`      | `null`         | CVSS base score, 0.0-10.0. `null` when severity came from a distro-specific field with no numeric score, or when no severity data exists. |
| `cvss_vector`    | string                | `""`           | The CVSS vector string backing `cvss_score` (e.g. `"CVSS:3.1/AV:N/AC:L/..."`), computed with `src/db/cvss.zig`'s existing 3.x/4.0 calculator (wave 4) — not reimplemented in this wave. Empty when absent. |
| `fixed_version`  | string or `null`      | `null`         | The smallest fixed version above the installed version, across every affected range for this advisory/package pair. `null` means "not fixed". |
| `summary`        | string                | `""`           | One-line human-readable advisory summary. |
| `references`     | array of string       | `[]`           | Reference URLs (advisory page, patch, commit, etc.). |

Primary-id selection (spec 006 Clarifications, "SARIF rule stability"):
`id` is the advisory's CVE id when one appears among its aliases, else
the advisory's own native id (GHSA/DSA/PYSEC/...); this is what makes
`id` stable across runs and across the local-db/online paths for the
same underlying advisory. `aliases` lists every *other* identifier, so
`id` is never duplicated inside `aliases`.

### Fields expected from later tasks in this wave (not yet present)

These are named here so this document stays the single source of truth
for schema_version 2 as the wave completes them; each lands in its own
task, not this one, and this document is expected to be updated (not
re-versioned — still schema_version 2, purely additive) as they do:

- **Policy/ignore accounting** (`src/policy.zig`, T006-T008): findings
  suppressed by `--severity`, `--ignore-unfixed` or a `.z2ignore` file are
  removed from the top-level `findings` array and instead reported under
  a new top-level `ignored` array (per spec's `Report` key entity:
  "schema version, image metadata, os, targets, findings, ignored"),
  entries shaped like `{ id, package, reason }` where `reason` is one of
  `severity`, `unfixed`, or `ignorefile` (plus the `.z2ignore` entry's own
  `reason` text when one was given). An **expired** `.z2ignore` entry is
  *not* suppressed (spec Edge Cases) and therefore never appears in
  `ignored` — it stays in `findings` and a one-line warning is emitted
  instead, counted but not itemised in the JSON.
- **Target grouping** (`src/report.zig`, T013, US4): the table writer
  groups by target (OS, then each language-ecosystem path); the JSON
  writer is not required to nest `findings` by target to satisfy this
  (flat `findings` plus each `Finding.package.path` already identifies
  the target), so this is expected to remain a table-only change unless
  a later task in this wave decides otherwise — if it does, that change
  is additive (a new optional grouping key), not a restructuring of
  `findings`.
- **`schema_version` key itself** (`src/report.zig`, T011): the literal
  `"schema_version": 2` top-level integer.

None of the above are implemented by this task (T001/T002); they are
listed so the field table above has one place to reconcile against once
they land, per FR-002's requirement that this document describe the
wave's *actual* final shape.

## SARIF / CycloneDX

`--format sarif` (SARIF 2.1.0) and `--format cyclonedx` (CycloneDX 1.6)
are separate, independently-versioned output formats (their own schemas
own their own compatibility, not `schema_version`) — see spec 006 User
Story 3 and `src/report/sarif.zig`/`src/report/cyclonedx.zig` (T009-T010).
They are out of scope for this document, which covers only z2's native
`--format json` report.
