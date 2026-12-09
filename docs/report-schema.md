# JSON report schema

swivy's `--format json` output is a versioned contract (Constitution V,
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
noise to ignore (swivy's own tests parse reports with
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
| `ignored` | array of `IgnoredFinding` | **Present only when at least one `.swivyignore`/`--ignorefile` rule actually suppressed something** (`ignored.length > 0`); omitted entirely otherwise — same "absent, not an empty array" convention as `timings`. |

`IgnoredFinding`:

| Key       | Type              | Notes |
|-----------|-------------------|-------|
| `id`      | string            | The suppressed vulnerability's id (post primary-id selection). |
| `package` | `{name, version}` | The finding's package; only these two fields, not the full `Package` object. |
| `reason`  | string            | The matching `.swivyignore` line's own `reason=` text, or `""` when the line gave none. **Never** the literal string `"ignorefile"`, `"severity"` or `"unfixed"` — see the note below. |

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

### Resolved: local-db-path severity precedence (spec 006 T017)

Spec 006's Acceptance Scenario US1-1 ("distro-specific severity from the
ecosystem is preferred when present") is now implemented identically on
both paths: the **online** path (`src/osv.zig`'s `buildVulnerability`)
and the **local-db** path (`src/db/partition.zig`'s `pickCvss`, run once
at `swivy db update` ingest time) both prefer a co-present
`database_specific.severity` over a CVSS-derived class, falling back to
the best available CVSS v3/v4 class only when `database_specific.severity`
is absent or doesn't parse to a known bucket. (Previously `pickCvss` — a
wave-4 file spec 006's original task list, T003, never touched — preferred
CVSS over `database_specific.severity`, the opposite order; this is now
fixed.)

**Action needed for existing databases:** `db/match.zig` only reads
whichever `severity_class`/`severity_source` a shard already committed to
at build time and cannot recover the discarded alternative (the shard
format stores only the winning class, not both signals), so this fix does
not retroactively correct any database built before it. Any local
database built with a pre-fix `swivy` binary must be rebuilt with
`swivy db update` to pick up the corrected classification; there is no
read-time way to fix already-built shards.

### Resolved: `fixed_version` is now populated on the online path (spec 006 T018)

`src/osv.zig`'s `buildVulnerability` used to always set `fixed_version =
null` (the OSV.dev querybatch response's `affected[].ranges[].events[]`
was never requested or parsed at all) — a scan that fell back to OSV.dev
online (`--online`, or no fresh local database present) reported **every**
vulnerability as `"not fixed"` regardless of what OSV.dev actually knew.
Since `--ignore-unfixed` (`src/policy.zig`) drops a `Finding` only when
*none* of its vulnerabilities carry a `fixed_version`, this meant an
online-path scan run with `--ignore-unfixed` dropped every finding,
unconditionally.

`VulnRef` now requests/parses `affected[]` (package + `ranges[].events[]`)
from the querybatch response, and `buildVulnerability` sweeps it the same
way design.md §6.1 describes for the local-db build path (`introduced`
opens an interval, the next `fixed`/`last_affected`/`limit` closes it, a
trailing unclosed `introduced` is open-above): only `.fixed`/`.limit`-
closed intervals that actually contain the installed version populate
`fixed_version`; a `.last_affected`-closed or open-above containing
interval leaves it `null`, matching `db/match.zig`'s own `RangeRow.kind`
handling on the local-db path. When more than one interval contains the
installed version, the smallest candidate fix wins (this field's own doc
comment: "the smallest fixed version above the installed version, across
all affected ranges").

This is a **deliberate duplicate** of `db/partition.zig`'s `sweepRange`
(`src/osv.zig`'s own doc comment on `fixedVersionForAffected` has the full
reasoning), not a shared function, for two reasons: (1) this task ran
concurrently with another agent fixing an unrelated bug in
`db/partition.zig`, so touching that file's logic at all — even to route
through a new shared helper — was avoidable risk with no benefit; (2) the
two paths need different outputs from the same sweep shape anyway:
`db/partition.zig` builds order-preserving *encoded keys* for on-disk
shard storage, while this online path only ever needs a direct
"does this interval contain `version`" answer via the scheme's native
`compare` — the same thing `db/match.zig`'s own raw-fallback path already
does for un-encodable bounds. `db/partition.zig`'s exported, pure
`nativeSchemeForBase` (design.md §6.1's ecosystem→scheme table) *is*
reused as-is, not reimplemented.

**Documented simplification:** when an advisory's installed version falls
inside more than one matching interval whose ranges resolve to
*different* version schemes (only possible when one `ranges[]` block is
`SEMVER`-typed and another is the base ecosystem's differently-schemed
native type on the same advisory — vanishingly rare in practice), there is
no single comparator to rank the two candidates against each other; the
first one found (JSON array order) wins rather than guessing which scheme
should take precedence.

## schema_version 2 additions (spec 007, real-world validation)

Still version 2: both changes below are additive.

### Top-level `packages` array (`src/report.zig`)

| Key        | Type               | Notes |
|------------|--------------------|-------|
| `packages` | array of `Package` | **Always present** (empty array when nothing was inventoried). Every package the scan found, vulnerable or not, one entry per `(name, version, path)` as the analyzers produced it, in the same shape as `findings[].package` (`name`, `version`, `ecosystem`, `epoch`, `arch`, `path`, `source_name`, `source_version`). `package_count` is kept for version-1 readers and always equals `packages.length`. |

It sits between `package_count` and `findings`. The Trivy parity harness
(`bench/parity`) diffs this list name-by-name and version-by-version
against Trivy's `--list-all-pkgs` output; a CycloneDX consumer already had
the same data through `--format cyclonedx`.

### `Timings` gains `bytes_downloaded` (`src/scanner.zig`, `src/main.zig`)

| Key                | Type              | Notes |
|--------------------|-------------------|-------|
| `bytes_downloaded` | integer or `null` | Compressed layer bytes a registry pull consumed (corail's per-layer `LayerResult.bytes`, summed after the pull). A layer answered from swivy's layer cache is skipped before any blob request (spec 008 T010) and counts 0, so a fully cached image reads 0. `null` for a `--tar`/`--oci-layout`/`--from docker` scan, which downloads nothing. Only present with `--timings`, like every other `Timings` field. The live benchmark (`moon run bench-live`) records it as "bytes downloaded". |

## schema_version 2 additions (spec 009, filesystem/repo/SBOM scan targets)

Still version 2: additive.

### Top-level `target` object (`src/report.zig`, FR-005)

| Key      | Type                  | Notes |
|----------|-----------------------|-------|
| `target` | `Target` object       | **Present only when the caller set one** (`main.zig`'s `runScan`, for every scan since this wave — in practice always present from the CLI); omitted entirely, never `null`, for a report built without one (e.g. a bare library call in a test) — same "absent, not an empty/null placeholder" convention as `timings`/`ignored` above. |

`Target`:

| Key      | Type              | Notes |
|----------|-------------------|-------|
| `kind`   | string enum       | One of `image`, `fs`, `repo`, `sbom` — matching spec.md's `TargetSource` key entity exactly. Every source that existed before this wave (a `docker save` tarball, an OCI layout directory, `--from docker`, a direct registry pull) reports `image`, unchanged in substance, just now named in the output. `fs` is a `--fs <dir>` directory walk. `repo` is a `--repo <path\|url>` git working tree or shallow clone. `sbom` is a `--sbom <file>` SBOM document read directly. |
| `path`   | string            | The image reference/tarball path/OCI-layout directory/`--fs` directory/`--repo` path-or-url/`--sbom` file path, exactly as given on the command line. For a `--repo <url>` clone, this is the original URL, **never** the scratch clone directory (which is deleted once the scan finishes, so recording it would name a path that no longer exists by the time a reader sees the report). |
| `commit` | string or `null`  | `git rev-parse HEAD` for a `.repo` target, when it could be determined (best-effort: absent for a plain directory that isn't a git repository, or if `git` itself is unavailable — never a scan failure). Always `null` for `image`/`fs`/`sbom` targets. |

`.table`'s writer gains a matching `target: <kind> <path> [(<commit>)]` line, present under the same "only when set" condition, printed before the `scanned N layer(s)...` summary line. `.sarif`/`.cyclonedx` do not read `WriteOptions.target` as of this wave — FR-005 asks for those two formats as well, left for a follow-up that touches `src/report/sarif.zig`/`src/report/cyclonedx.zig` themselves (their own file scope, not `src/report.zig`'s).

## SARIF / CycloneDX

`--format sarif` (SARIF 2.1.0) and `--format cyclonedx` (CycloneDX 1.6)
are separate, independently-versioned output formats (their own schemas
own their own compatibility, not `schema_version`) — see spec 006 User
Story 3 and `src/report/sarif.zig`/`src/report/cyclonedx.zig` (T009-T010).
They are out of scope for this document, which covers only swivy's native
`--format json` report.
