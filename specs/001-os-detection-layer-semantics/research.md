# Phase 0 Research: OS Detection and Layer Semantics

All items below were `NEEDS CLARIFICATION` candidates in the Technical
Context; each is resolved here with a decision, rationale and the
alternatives considered.

## 1. `/etc/os-release` → OSV ecosystem mapping

**Decision**: Parse `os-release` as `KEY=VALUE` lines (values optionally
double-quoted, `\` escapes per the systemd spec) and read `ID`, `VERSION_ID`
and `ID_LIKE`. Map `(ID, VERSION_ID)` to an OSV ecosystem string with a fixed
table:

| ID | VERSION_ID example | OSV ecosystem |
|----|---------------------|----------------|
| alpine | 3.20.3 | `Alpine:v3.20` (major.minor only) |
| debian | 12 | `Debian:12` |
| ubuntu | 22.04 | `Ubuntu:22.04` |
| rhel | 9.4 | `Red Hat:9` (major only, matches OSV's granularity) |
| centos | 7 | `Red Hat:7` |
| rocky | 9.3 | `Rocky Linux:9` |
| almalinux | 9.3 | `AlmaLinux:9` |
| amzn | 2023 | `Amazon Linux:2023` |
| fedora | 40 | `Fedora:40` |
| opensuse-leap | 15.6 | `openSUSE:15.6` |
| sles | 15.6 | `SUSE Linux Enterprise Server:15.6` |

Unrecognised `ID` falls back to the existing generic family name
(`Ecosystem.osvName()`), matching FR-002's fallback clause. When `ID_LIKE`
names a known family and `ID` doesn't match the table, fall back to `ID_LIKE`'s
generic mapping (covers e.g. `ID=almalinux` missing from a hand-maintained
table gracefully once `ID_LIKE=rhel fedora` is present).

**Rationale**: OSV's own ecosystem strings are release-scoped exactly this
way (verified against OSV.dev's documented ecosystem list); matching their
granularity (Alpine/RHEL by major.minor or major only, Debian/Ubuntu by exact
version) is what makes queries precise instead of over- or under-matching.

**Alternatives considered**: Sending the full `VERSION_ID` (e.g.
`Alpine:v3.20.3`) — rejected, OSV Alpine/RHEL ecosystems are keyed by
major.minor / major, not patch, so a patch-precise string simply never
matches and silently returns zero results.

## 2. Layer whiteout semantics

**Decision**: During the merge step (parent, after `group.await`, already the
single-threaded phase), process layers in manifest (bottom-to-top) order.
Maintain a `StringHashMap` of live paths. For a `.wh.<name>` entry in layer N,
remove `<dir>/<name>` from every lower layer's contribution (mark as
"deleted", not merely absent, so a *lower* layer of the same path can't come
back). For `.wh..wh..opq` in directory `<dir>`, remove every path with prefix
`<dir>/` contributed by layers below N before applying layer N's own entries.
Deletions and opaque markers are recorded as they're discovered per-layer (in
the existing `LayerSlot`, which already lists every db-relevant path); the
parent then applies them in order when building `merged`.

**Rationale**: This matches the OCI/Docker image spec's documented layer
whiteout algorithm exactly (the same one Trivy and `containerd` implement) and
requires no change to the parallel extraction stage — only the already-serial
merge step gains a pass over recorded whiteout markers before building
`merged`.

**Alternatives considered**: Extracting and mounting a real overlay
filesystem — rejected, far slower and requires root/fuse; the scanner only
needs whiteout-aware presence/absence for the handful of paths it classifies,
not a full filesystem.

## 3. rpm header blob format (shared by all three db backends)

**Decision**: All three rpm database backends (sqlite, BerkeleyDB hash, ndb)
store the same payload per package: an rpm "header" blob — a binary
tag-value structure: an 8-byte magic+reserved header, then `il` (index length,
u32 BE) and `dl` (data length, u32 BE), then `il` index entries of
`{tag: i32 BE, type: u32 BE, offset: u32 BE, count: u32 BE}`, then a `dl`-byte
data blob the offsets point into. Implement one `parseHeaderBlob` that reads
`RPMTAG_NAME` (1000, string), `RPMTAG_VERSION` (1001, string),
`RPMTAG_RELEASE` (1002, string), `RPMTAG_EPOCH` (1003, int32, optional),
`RPMTAG_ARCH` (1022, string) and returns an `RpmPackage`. All three container
formats extract raw header blobs and hand them to this one function.

**Rationale**: This is the actual complexity of "rpm db parsing" — the three
container formats are comparatively thin wrappers. Sharing one blob parser
across all three backends means BDB/ndb support (the clarified scope) is
small incremental work once sqlite support exists, not three independent
efforts.

## 4. rpm sqlite backend (`var/lib/rpm/rpmdb.sqlite`)

**Decision**: Hand-roll a minimal read-only SQLite file parser: read the
database header (page size at offset 16), walk the schema table (page 1) to
find the `Packages` table's root page number, then walk that b-tree (table
leaf pages, cell pointer array, varint-encoded record headers per the SQLite
file format) to yield each row's `blob` column (the rpm header blob, column
`blob` in table `Packages(hnum INTEGER PRIMARY KEY, blob BLOB)`).

**Rationale**: SQLite's on-disk format is a public, stable, thoroughly
documented spec; a read-only single-table b-tree walk is a few hundred lines
and avoids linking `libsqlite3`, preserving the single-static-binary
principle (V). Trivy itself vendors a pure-Go SQLite reader for the same
reason.

**Alternatives considered**: Linking `libsqlite3` via Zig's C interop —
rejected per Principle V and the plan's Constitution Check; would also
complicate cross-compilation for the static-binary target set.

## 5. rpm BerkeleyDB hash backend (`var/lib/rpm/Packages`)

**Decision**: Implement a minimal, rpm-specific BDB hash-format reader per
the wave's clarification (not a general BDB library): parse the BDB generic
metadata page (magic `0x00061561`, page size, page count), then walk hash
pages by page number (they form the hash table directly, no separate
overflow-page traversal needed for rpm's typical single-page-per-bucket
databases; overflow pages are followed via the standard BDB `HOFFPAGE` /
`H_OFFPAGE` item type when a value doesn't fit one page), yielding each
key/value pair. rpm's key is a 4-byte big-endian package id (ignored); the
value is the same rpm header blob as the sqlite backend, fed to
`parseHeaderBlob`.

**Rationale**: BDB hash is a stable, decades-old on-disk format; rpm has used
it unchanged since rpm 4.x. Reading it directly (page magic → page walk →
item extraction) is bounded, well-precedented work (Trivy's Go implementation
does the same without linking libdb) and keeps the single-binary property.

**Alternatives considered**: Shelling out to a host `db_dump`/`python3-bsddb3`
— rejected, most modern base images and CI runners don't ship `db_dump`
(BerkeleyDB is deprecated upstream), making this an unreliable primary path;
also violates the "text in/out, no hidden host dependency" spirit of
Principle V. Skipping BDB entirely was the clarified-against alternative.

## 6. rpm ndb backend (`usr/lib/sysimage/rpm/Packages.db`)

**Decision**: Implement the ndb container format directly: an 8-byte header
(`RpmP` magic + version), a fixed slot table of `(pkgIndex, blobOffset,
blobLen, checksum)` entries, and per-package blob storage referenced by slot —
each blob is again the same rpm header blob, fed to `parseHeaderBlob`.

**Rationale**: ndb is rpm's newer (4.16+, default on openSUSE/SLES and
optional on Fedora) backend and is a purpose-built, much simpler format than
BDB (fixed-size slots, no hashing/paging); implementing it directly is small
once the shared header-blob parser exists.

## 7. OSV.dev pagination and retry

**Decision**: `queryBatch` becomes a loop: send the initial batch; for any
query whose result carries `next_page_token`, collect those (query, token)
pairs and issue a follow-up `querybatch` request for just that subset,
concurrently with other still-paginating subsets, merging vuln lists per
package across pages. Every HTTP call (initial or follow-up) goes through a
shared `fetchWithRetry` helper: on `429`/`5xx`, retry up to 3 attempts total,
sleeping `200ms * 2^attempt` plus up to `±25%` jitter between attempts;
non-retryable statuses fail immediately.

**Rationale**: Matches FR-007/FR-008 and the wave's clarification exactly.
Keeping pagination as new concurrent tasks (one per still-paginating subset,
spawned into the same `osv_group`-style pattern) preserves Principle II
(exclusive-slot concurrency) rather than adding a serial follow-up pass.

**Alternatives considered**: Serial pagination inside a single task per
original chunk — rejected, defeats the point of chunking if a handful of
packages with many pages of results serialise the whole chunk's completion.

## 8. Distroless `status.d` layout

**Decision**: Classify `var/lib/dpkg/status.d/<name>` (one file per package,
same RFC-822 stanza format as `status` but for a single package and without a
`Status:` line — presence implies installed) and feed each file's content
through the existing `parseDpkgStatus`, relaxed to accept a missing `Status:`
line as implicitly installed when the whole file is exactly one stanza.

**Rationale**: This is Google's distroless image layout (used widely as
minimal base images); Trivy has explicit support for it, so parity requires
it. Reusing `parseDpkgStatus` avoids a fourth parser.

## Summary of resolved unknowns

All Technical Context fields in `plan.md` are now concrete; no
`NEEDS CLARIFICATION` markers remain.
