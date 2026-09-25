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

`src/report.zig` adds a top-level `"schema_version": 2` integer key
(`report.schema_version`, always written first) so a reader can tell
versions 1 and 2 apart programmatically. Everything from version 1 above
is unchanged; version 2 only *adds* keys.

### Top-level `ignored` array (`src/policy.zig`, `src/main.zig`)

| Key       | Type                  | Notes |
|-----------|-----------------------|-------|
| `ignored` | array of `IgnoredFinding` | **Present only when at least one `.z2ignore`/`--ignorefile` rule actually suppressed something** (`ignored.length > 0`); omitted entirely otherwise — same "absent, not an empty array" convention as `timings`. |

`IgnoredFinding`:

| Key       | Type              | Notes |
|-----------|-------------------|-------|
| `id`      | string            | The suppressed vulnerability's id (post primary-id selection). |
| `package` | `{name, version}` | The finding's package; only these two fields, not the full `Package` object. |
| `reason`  | string            | The matching `.z2ignore` line's own `reason=` text, or `""` when the line gave none. **Never** the literal string `"ignorefile"`, `"severity"` or `"unfixed"` — see the note below. |

One entry per suppressed *vulnerability* (a finding whose several vulns
are all separately ignorefile-matched yields one `IgnoredFinding` per
vuln id, all sharing the same `package`), not per `Finding`.

**Only ignorefile suppressions are accounted for here.** `--severity` and
`--ignore-unfixed` are coarser policy cuts applied earlier in the same
pipeline (`main.zig`'s `runScan`, order: severity → ignore-unfixed →
ignorefile) and drop findings/vulnerabilities with **no per-item record
at all** — a vulnerability filtered out by `--severity` or dropped by
`--ignore-unfixed` appears in neither `findings` nor `ignored`; it is
simply absent from the report. Their only accounting is the *aggregate*
counters in `timings` below (`--timings` only). An earlier draft of this
document (written before T006-T008/T013/T015 landed) described a single
`ignored` array covering all three filters with a `reason` of
`"severity"`/`"unfixed"`/`"ignorefile"` — that shape was never
implemented; the table above is what `src/policy.zig`'s `IgnoredFinding`
and `main.zig`'s `writeJsonWithIgnored` actually produce.

### `Timings` gains (`src/scanner.zig`, T015)

Four more fields, alongside `Timings`'s existing ones (still only present
under `--timings`, same as version 1): `findings_found` (the pre-filter
count), `findings_severity_filtered`, `findings_ignore_unfixed_filtered`,
`findings_ignorefile_filtered` (how many findings each stage removed;
all `0` when the corresponding flag wasn't given).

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

### Target grouping is table-only

`src/report.zig` (T013, US4)'s table writer groups by target (OS, then
each language-ecosystem path). The JSON writer does **not** nest
`findings` by target: flat `findings` plus each `Finding.package.path`
already identifies the target, so no `targets` key exists in the JSON
report — spec's `Report` key entity ("schema version, image metadata,
os, targets, findings, ignored") is satisfied by `package.path`, not by a
separate structural grouping.

### Known gap: local-db-path severity precedence

Spec 006's Acceptance Scenario US1-1 ("distro-specific severity from the
ecosystem is preferred when present") is fully implemented for the
**online** path (`src/osv.zig`'s `buildVulnerability`: a co-present
`database_specific.severity` always wins over a CVSS-derived class). The
**local-db** path's precedence is decided once, at `z2 db update`
ingest time, by `src/db/partition.zig`'s `pickCvss` — a wave-4 file this
wave's task list (T003) never touched — which still prefers CVSS v3/v4
*over* `database_specific.severity`, the opposite order. `db/match.zig`
only reads whichever `severity_class`/`severity_source` the shard already
committed to and cannot recover the discarded alternative (the shard
format has no field for the value `pickCvss` didn't pick), so this is not
fixable by editing the match/read path; a corrected `pickCvss` plus a
`z2 db update` rebuild is needed. Tracked here rather than silently
assumed fixed.

### Known gap: `fixed_version` is always absent on the online path

`src/osv.zig`'s `buildVulnerability` always sets `fixed_version = null`
(the OSV.dev querybatch response's `affected[].ranges[].events[].fixed`
is never requested or parsed at all) — a scan that falls back to OSV.dev
online (`--online`, or no fresh local database present) reports **every**
vulnerability as `"not fixed"` regardless of what OSV.dev actually knows,
unlike the local-db path (`src/db/match.zig`), which does populate this
field from the shard's range data. This is more than a cosmetic gap:
since `--ignore-unfixed` (`src/policy.zig`) drops a finding only when
*none* of its vulnerabilities carry a `fixed_version`, an online-path
scan run with `--ignore-unfixed` drops every finding, unconditionally.
Reproducing the local-db path's interval-sweep-and-pick-the-lowest-fix
logic (`db/partition.zig`'s `sweepRange`) against OSV's differently-
shaped online JSON is real, scoped work, not a one-line fix — tracked
here rather than silently assumed equivalent to the local-db path.

## SARIF / CycloneDX

`--format sarif` (SARIF 2.1.0) and `--format cyclonedx` (CycloneDX 1.6)
are separate, independently-versioned output formats (their own schemas
own their own compatibility, not `schema_version`) — see spec 006 User
Story 3 and `src/report/sarif.zig`/`src/report/cyclonedx.zig` (T009-T010).
They are out of scope for this document, which covers only z2's native
`--format json` report.
