# Feature Specification: trivy-db Ingestion

**Feature Branch**: `main` | **Created**: 2026-09-26 | **Status**: Draft

**Input**: "It should use the same data as trivy uses" — clarified in
conversation as: consume Trivy's own published `trivy-db` OCI artifact
(`ghcr.io/aquasecurity/trivy-db:2`) and ingest it, at build time, into swivy's
own Strata database format, so the existing massively-concurrent, zero-lock
match path is untouched — trivy-db is a new build-time data *source*, not a
second query-time format.

## Context

OSV.dev (swivy's current sole `db update` source) has thin or no coverage for
several ecosystems Trivy covers well: Red Hat, SUSE, Photon OS, Azure Linux,
CBL-Mariner, wolfi, and third-party rebuild distributions (rapidfort,
root.io, seal). Wave 7's parity run already found and documented one gap
from this (the UBI9 194-unfixed-Red-Hat-CVE case, an OSV data-source limit,
not a swivy bug). `trivy-db` is Trivy's own published, pre-built vulnerability
database and is the most direct way to close this gap with the exact data
Trivy itself scans against.

`trivy-db` is distributed as an OCI artifact containing a gzipped tarball of
a **BoltDB** file (`trivy.db`, Go's `go.etcd.io/bbolt` embedded KV store) plus
`metadata.json`. Zig has no existing BoltDB reader (stdlib or otherwise), so
this wave adds one, scoped to read-only access of the specific bucket shapes
trivy-db actually uses (confirmed empirically against a real downloaded
`trivy-db:2` artifact — see Research below), not general BoltDB read/write.

### trivy-db schema (empirically confirmed, 2026-09-26, against a real
`ghcr.io/aquasecurity/trivy-db:2` artifact, ~1.4 GB uncompressed)

- **`vulnerability` bucket** — keyed by advisory ID (CVE/GHSA/AQUA-\*/BDSA-\*
  etc.), value is shared metadata JSON: `Title`, `Description`, `Severity`
  (string: `UNKNOWN`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), `VendorSeverity`
  (map of vendor name → small integer), `CVSS` (map of vendor name →
  `{V2Vector, V2Score, V3Vector, V3Score}`), `References` (string array).
  Fields are sparse — any of them may be absent per entry.
- **`data-source` bucket** — keyed by a per-distro-version bucket name (e.g.
  `"Azure Linux 3.0"`), value `{"ID":..., "Name":..., "URL":...}`: source
  attribution for that bucket.
- **Per-OS-distro-version top-level buckets** (e.g. `"debian 12"`,
  `"ubuntu 22.04"`, `"wolfi"`, `"alpine 3.20"`, `"Red Hat"`, `"SUSE Linux
  Enterprise 15.3"`, `"Photon OS 4.0"`, `"rocky 9"`, `"rapidfort ubuntu
  22.04"`, `"root.io alpine 3.20"`, `"seal Red Hat 9"`, ~100+ names total):
  each contains one **nested bucket per package name**; inside a package's
  nested bucket, keys are advisory IDs and values are small JSON records,
  each present record shaped as either `{"FixedVersion":"<version string>"}`
  or `{"Severity":<int>}` (present when no fix is known yet) — never both
  observed together in sampled records. wolfi additionally uses the
  sentinel `"FixedVersion":"0"` on some entries (meaning not yet fully
  characterized as of this spec — treat as "no known fix", i.e. equivalent
  to omitting `FixedVersion`, pending confirmation during implementation).
- **Per-language-ecosystem buckets**, named `"<ecosystem>::<source name>"`
  (e.g. `"npm::GitHub Security Advisory npm"`, `"rubygems::Ruby Advisory
  Database"`, `"seal npm::Seal Security Database"`, `"swift::GitHub Security
  Advisory Swift"`): same nested-bucket-per-package-name shape, but each
  advisory record is instead `{"VendorIDs":["GHSA-..."],
  "VulnerableVersions":["<range string>", ...]}` — no `FixedVersion`; ranges
  are free-form strings like `">=1.0.0, <=1.6.3"` and must be parsed per
  ecosystem the same way OSV.dev affected ranges already are.

## Clarifications

### Session 2026-09-26
- Q: How should trivy-db fit alongside the existing OSV.dev-based `db
  update` path? → A: Additional source, selectable per update — `swivy db
  update` gains a `--source osv|trivy-db|both` flag (default remains `osv`),
  both sources feed the same Strata ingestion pipeline and shard format.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Ingest trivy-db into a local database (Priority: P1)
A user runs `swivy db update --source trivy-db` (or `--source both`). swivy
fetches the `trivy-db:2` OCI artifact from `ghcr.io/aquasecurity/trivy-db`
(anonymous pull, same low-level registry-API path already used for image
layers), extracts `db.tar.gz`, opens `trivy.db` read-only with the new
BoltDB reader, and ingests every bucket into `AdvisoryRow` records through
the existing `partition.zig`-style pipeline, producing shards identical in
format to an OSV.dev-built database. `swivy scan` against that database uses
the exact same zero-lock match path, unmodified.

**Independent test**: build a database with `--source trivy-db` only,
`swivy db verify` passes, `swivy db status` shows nonzero advisory counts for at
least one OS ecosystem trivy-db uniquely covers (e.g. wolfi).

**Known limitation, found during real-artifact verification (2026-09-26,
not closed in this wave)**: the real `"Red Hat"` top-level bucket — the
ecosystem that actually motivated this wave (wave 7's UBI9
194-unfixed-CVE gap) — does **not** use the `{FixedVersion}`/`{Severity}`
record shape every other real bucket this wave inspected uses (debian,
wolfi, azure, cbl-mariner, photon, oracle, rocky, the language
ecosystems). Its real records are
`{"Entries":[{"Affected":[<int index>,...],"Cves":[{"Severity":N}],
"Status":N}]}` — integer indices into a separate `"Red Hat CPE"` bucket's
CPE-string lookup table, with no per-package-per-CVE fixed-version string
anywhere in the record. (Oracle Linux 5-9 and rocky 8/9/10 also use an
`"Entries"` array internally, but — unlike Red Hat — additionally carry a
plain top-level `"FixedVersion"` sibling this wave's existing lenient
parse already extracts correctly; `"Red Hat"` is the one real exception.)
An earlier pass mistook a large, error-free advisory count from ingesting
`"Red Hat"` with the wrong shape for correct ingestion — `std.json`'s
lenient `.ignore_unknown_fields` parse doesn't error, it just leaves
`FixedVersion`/`Severity` both `null` — so every one of those rows
actually carried no usable signal at all, a silent-success bug caught
only by an end-to-end real Trivy parity re-run (`moon run parity-check`
against a real `--source both` database), not by any unit test against
the small hand-built fixture. `src/db/trivydb/drive.zig` now explicitly
skips `"Red Hat"` and `"Red Hat CPE"` (logged, not silent) rather than
ingesting meaningless rows. Decoding the real `Entries`/`Status`/CPE-index
model into per-RHEL-version fixed ranges, and reconciling it with the
scanner's existing `"Red Hat:enterprise_linux:<major>"` channel-based
query naming (`src/osrelease.zig`), is real follow-up work, tracked in
`specs/ROADMAP.md`, not attempted in this wave. Wave 7's UBI9 gap is
therefore **still open** after this wave.

### User Story 2 - Combine both sources (Priority: P2)
`--source both` ingests OSV.dev and trivy-db into the same generation.
Where both sources cover the same ecosystem, records from both are present
(dedup by advisory ID is out of scope for this wave — Trivy itself does not
dedup across its own sources either); `swivy db status` reports counts per
source alongside per-ecosystem counts.

### User Story 3 - Attribution and freshness (Priority: P3)
`swivy db status` surfaces trivy-db's own `metadata.json` (`Version`,
`UpdatedAt`, `NextUpdate`) alongside swivy's own generation timestamp, and
`data-source` bucket attribution is preserved in shard metadata so a
finding can be traced back to its originating distro feed.

## Edge Cases
- A `FixedVersion` of `"0"` (wolfi sentinel) is treated as no known fix.
  **Confirmed 2026-09-26** (task T020), from two independent live sources:
  (1) trivy-db's own upstream Go source
  (`github.com/aquasecurity/trivy-db/pkg/vulnsrc/wolfi/wolfi.go`,
  `saveSecFixes`) shows `FixedVersion` is passed through completely
  uninterpreted — it is literally the key of Wolfi's own upstream
  `secfixes` map (`https://packages.wolfi.dev/os/security.json`), not a
  value trivy-db invents or special-cases itself; (2) fetching that real,
  live `security.json` directly (6.9 MB, 1436 packages) confirms `"0"` is
  Wolfi's own upstream convention, not a trivy-db artifact: 1070 of 1436
  packages carry at least one `secfixes["0"]` entry, and packages that have
  *both* a `"0"` key and one or more real version-numbered keys (e.g.
  `aactl`: `["0", "0.4.12-r10", "0.4.12-r11", ...]`) confirm `"0"` is used
  deliberately, per-CVE, alongside genuinely-fixed versions of the same
  package — i.e. "this CVE affects this package; no version-specific fix
  has been recorded yet" (matching Alpine's own long-established `secdb`
  convention that Wolfi's tooling is directly descended from), not a
  placeholder/typo. This confirms the existing documented behavior
  ("treated as no known fix") is correct; no code change was made.
- A record with neither `FixedVersion` nor `Severity` (or an empty JSON
  object) contributes only the shared `vulnerability` bucket metadata
  (title/description/severity/CVSS/references) with no fixed-version
  signal — same as an OSV.dev advisory with no fixed range today.
- The `vulnerability` bucket is the join key for severity/CVSS/description
  enrichment; an advisory ID present in a distro bucket but absent from
  `vulnerability` still ingests with only what the distro record itself
  carries (e.g. numeric `Severity`, mapped through the same
  `SeverityClass`/`SeveritySource` precedence `partition.zig`'s `pickCvss`
  already implements for OSV.dev's `database_specific.severity`).
- Language-ecosystem buckets' `VulnerableVersions` range strings must be
  parsed per-ecosystem version scheme; a range this wave's parser cannot
  confidently encode raw-falls-back exactly as `partition.zig` already does
  for OSV.dev ranges it cannot encode (counted, not dropped silently).
- `trivy.db`'s BoltDB page format must be read exactly as bbolt writes it;
  any page/branch layout this wave's reader does not recognize MUST fail
  the ingest loudly (no silent partial ingest), consistent with Constitution
  IV's non-negotiable stance on never silently producing wrong data.

## Requirements *(mandatory)*

### Functional Requirements
- **FR-001**: `swivy db update` MUST accept `--source osv|trivy-db|both`
  (default `osv`, preserving today's behavior exactly).
- **FR-002**: swivy MUST fetch `ghcr.io/aquasecurity/trivy-db:2` via the OCI
  registry API (anonymous token + manifest + blob, mirroring the existing
  registry-pull code path), extract `db.tar.gz`, and locate `trivy.db` and
  `metadata.json` without shelling out to `docker` or any external tool.
- **FR-003**: swivy MUST implement a read-only BoltDB reader sufficient to
  enumerate top-level buckets, nested buckets, and key/value pairs of
  `trivy.db` as it is actually laid out (page size, meta pages, freelist,
  branch/leaf B+tree pages, inline vs. non-inline buckets) — scoped to
  read-only traversal, not general BoltDB read/write.
- **FR-004**: swivy MUST map every bucket shape described above (shared
  `vulnerability` metadata, `data-source` attribution, per-distro nested
  package buckets, per-language-ecosystem nested package buckets) into
  `AdvisoryRow` records through the existing partition/shard pipeline,
  reusing `pickCvss`'s severity/CVSS precedence and `nativeSchemeForBase`'s
  per-ecosystem version encoding rather than a second, independent scheme.
- **FR-005**: Shards built from trivy-db data MUST be byte-for-byte the
  same format (`format.zig`) as shards built from OSV.dev; the scanner's
  match path MUST NOT need to know which source built a shard.
- **FR-006**: `swivy db status` MUST show trivy-db's own `metadata.json`
  freshness fields when the local database was built (in whole or part)
  from trivy-db.
- **FR-007**: Ingestion MUST run under the same `Io.Group`
  bounded-parallelism structure as OSV.dev ingestion (Constitution II) —
  one task per top-level bucket (or a bounded batch of small buckets), each
  with its own arena, no shared mutable state across tasks.
- **FR-008**: `moon run parity-check` MUST still pass (0 unexplained
  differences) after this wave, re-run against a database built with
  `--source both`.

### Key Entities
- **BoltDbReader** — new module (`src/db/trivydb/bolt.zig` or similar):
  memory-maps `trivy.db` read-only, walks the two meta pages (picks the
  valid one by checksum/txid as bbolt does), the root bucket's B+tree, and
  per-bucket B+trees, yielding `(bucket path, key, value)` triples.
- **TrivyDbSource** — new ingestion module
  (`src/db/trivydb/ingest.zig`): drives `BoltDbReader` over the buckets
  above and emits the same flattened-range records `partition.zig`
  produces from OSV.dev JSON, so both sources converge on one shard-writer
  entry point.

## Success Criteria *(mandatory)*
- **SC-001**: `swivy db update --source trivy-db` against the real, current
  `trivy-db:2` artifact completes and `swivy db verify` passes. **Met** —
  verified 2026-09-26 against the real artifact (901,228 advisories
  ingested across every supported bucket, `db verify` clean).
- **SC-002**: The wave-7 UBI9 unfixed-Red-Hat-CVE parity gap (194 findings
  Trivy reported that swivy did not) is closed when scanning with a
  `--source both` (or `trivy-db`-inclusive) database — re-verified with
  `moon run parity-check`. **Not met** — see this wave's Edge Cases: the real
  `"Red Hat"` bucket's record shape is out of scope for this wave (found
  during this exact real `moon run parity-check` re-run, still 194/194
  unexplained-by-closure findings, unchanged from wave 7). Tracked as
  follow-up in `specs/ROADMAP.md`, not silently dropped.
- **SC-003**: Ingesting the full real trivy-db artifact completes within a
  build-pipeline peak-RSS budget consistent with wave 8's existing OSV.dev
  shard-build target (no unbounded whole-file buffering — BoltDB pages are
  read via the memory map, not copied wholesale).
- **SC-004**: Existing OSV.dev-only `db update` behavior (no `--source`
  flag) is unchanged: same shards, same CLI output, same performance.
