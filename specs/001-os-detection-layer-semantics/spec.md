# Feature Specification: OS Detection and Layer Semantics

**Feature Branch**: `001-os-detection-layer-semantics`

**Created**: 2026-09-24

**Status**: Draft

**Input**: User description: "Accurate OS detection, layer whiteouts, rpm db, OSV pagination"

## Context

The scaffold already inventories apk and dpkg packages and queries OSV.dev, but
four known gaps make its findings differ from Trivy's: the OSV ecosystem is sent
without a distro release (`Alpine` instead of `Alpine:v3.20`), whiteout entries
are ignored when merging layers, rpm databases are skipped, and only the first
page of OSV results is read. This wave closes those gaps so that later waves can
benchmark like with like.

## Clarifications

### Session 2026-09-24

- Q: How much effort should the legacy BerkeleyDB rpm database format get in wave 1? → A: Implement a minimal, rpm-specific BerkeleyDB hash-format reader (not a general BDB library), so RHEL/CentOS 7-era images still get full parity.
- Q: What retry policy should OSV.dev queries use for transient failures (429/5xx) and pagination? → A: Up to 3 attempts per request, exponential backoff starting at 200ms and doubling each attempt, with random jitter.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Release-precise OS matching (Priority: P1)

A user scans an Alpine 3.20 or Debian 12 image and gets exactly the
vulnerabilities that apply to that release, not every advisory ever filed
against the package name.

**Why this priority**: Without the release suffix OSV returns far more (and
sometimes fewer) advisories than apply; this is the single largest source of
false positives today.

**Independent Test**: Scan the committed `alpine-3.20` fixture tarball offline
and assert the detected OS is `alpine 3.20.3` and every package carries the
`Alpine:v3.20` ecosystem.

**Acceptance Scenarios**:

1. **Given** an image containing `/etc/os-release` with `ID=alpine` and
   `VERSION_ID=3.20.3`, **When** the image is scanned, **Then** the report shows
   the OS as Alpine 3.20 and OSV queries use ecosystem `Alpine:v3.20`.
2. **Given** a Debian image with `VERSION_ID="12"`, **When** scanned, **Then**
   OSV queries use `Debian:12`.
3. **Given** an image with no `/etc/os-release` but a dpkg database, **When**
   scanned, **Then** the scan still succeeds with the generic `Debian` ecosystem
   and a warning on stderr.
4. **Given** a RHEL/UBI, Rocky, Alma, Amazon Linux or SUSE image, **When**
   scanned, **Then** the correct OSV ecosystem string is chosen for that distro.

---

### User Story 2 - Correct layer merging with whiteouts (Priority: P1)

A user scans an image whose Dockerfile removed or replaced a package database
in a later layer and gets the inventory of the final filesystem, not a stale one.

**Why this priority**: Ignoring whiteouts reports packages that no longer exist,
which Trivy handles correctly; parity requires it.

**Independent Test**: A fixture with three layers (install db, `.wh.status`
whiteout, reinstall smaller db) yields only the packages of the last layer.

**Acceptance Scenarios**:

1. **Given** layer N+1 contains `var/lib/dpkg/.wh.status`, **When** merged,
   **Then** the dpkg database from layer N is discarded.
2. **Given** layer N+1 contains `var/lib/.wh..wh..opq`, **When** merged,
   **Then** every file under `var/lib/` from lower layers is discarded.
3. **Given** the same database path appears in two layers, **When** merged,
   **Then** the copy from the higher layer wins.
4. **Given** a manifest with layers listed lowest-first, **When** scanned,
   **Then** merge order follows the manifest order regardless of the order in
   which concurrent layer tasks finished.

---

### User Story 3 - rpm-based images (Priority: P2)

A user scans a UBI, Rocky, Fedora or SUSE image and gets a full package
inventory from the rpm database.

**Why this priority**: rpm images are a large share of enterprise workloads; the
scanner currently reports zero packages for them.

**Independent Test**: The `ubi9-minimal` fixture yields the same package
name/version set as `rpm -qa` inside the image.

**Acceptance Scenarios**:

1. **Given** `var/lib/rpm/rpmdb.sqlite` (SQLite format), **When** scanned,
   **Then** every installed package is listed with name, version, release,
   epoch and architecture.
2. **Given** `var/lib/rpm/Packages` (BerkeleyDB format), **When** scanned,
   **Then** the same inventory is produced.
3. **Given** `usr/lib/sysimage/rpm/Packages.db` (ndb format), **When** scanned,
   **Then** the same inventory is produced.
4. **Given** a corrupt rpm database, **When** scanned, **Then** the scan fails
   with a clear error naming the file rather than reporting zero packages.

---

### User Story 4 - Complete OSV results (Priority: P2)

A user scanning a package with many advisories sees all of them, not just the
first page.

**Independent Test**: A recorded OSV response fixture with a `next_page_token`
produces findings from both pages.

**Acceptance Scenarios**:

1. **Given** OSV returns `next_page_token` for a query, **When** results are
   collected, **Then** follow-up requests are issued concurrently for every
   paginated query until no token remains.
2. **Given** OSV returns HTTP 429 or 5xx, **When** querying, **Then** the chunk
   is retried with exponential backoff up to a bounded number of attempts.

### Edge Cases

- `/etc/os-release` is a symlink to `/usr/lib/os-release` (must follow within
  the layer set).
- Distroless images: no os-release, no package db, but a
  `var/lib/dpkg/status.d/` directory of per-package files.
- Packages with epoch (`1:2.3-4`) and dpkg `Source:` fields with versions.
- Whiteout for a directory that never existed in lower layers.
- Layer tarballs using pax extended headers and long names.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The scanner MUST detect the OS family and release from
  `etc/os-release` (or `usr/lib/os-release`), applying the same layer-merge
  rules as package databases.
- **FR-002**: The scanner MUST map (family, release) to the OSV ecosystem
  string for Alpine, Debian, Ubuntu, RHEL/UBI, Rocky, AlmaLinux, Amazon Linux,
  Fedora, openSUSE and SLES, falling back to the generic family name.
- **FR-003**: Layer merging MUST honour file whiteouts (`.wh.<name>`) and
  opaque whiteouts (`.wh..wh..opq`) in manifest order.
- **FR-004**: The scanner MUST parse rpm databases in SQLite, BerkeleyDB hash
  and ndb formats using only the standard library. BerkeleyDB support is a
  minimal, rpm-specific hash-format reader (page layout, hash buckets,
  overflow pages as rpm actually writes them), not a general-purpose BDB
  library.
- **FR-005**: rpm packages MUST carry epoch, version, release and arch; the
  OSV version string MUST be `[epoch:]version-release`.
- **FR-006**: Distroless `status.d` databases MUST be parsed as dpkg packages.
- **FR-007**: OSV pagination MUST be followed to completion; pagination
  requests for different queries run concurrently.
- **FR-008**: Transient OSV failures (HTTP 429 and 5xx) MUST be retried up to
  3 attempts per request, with exponential backoff starting at 200ms and
  doubling each attempt, plus random jitter; permanent failures (after
  retries exhausted, or non-retryable 4xx) abort the scan with a non-zero
  exit code.
- **FR-009**: The `json` report MUST include an `os` object with `family` and
  `version`.
- **FR-010**: Fixture tarballs for each supported family MUST be committed
  under `testdata/` and exercised by `zig build test` without network access.

### Key Entities

- **OsRelease**: family, version id, pretty name; derived OSV ecosystem string.
- **LayerEntry**: path, kind (file/whiteout/opaque), layer index, content.
- **MergedFs**: the map from path to winning LayerEntry after whiteouts.
- **RpmPackage**: name, epoch, version, release, arch, source rpm.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On the reference set (alpine, debian, ubuntu, ubi9, distroless),
  the package inventory matches Trivy's name/version set exactly.
- **SC-002**: On the same set, the vulnerability ID set per package is equal to
  Trivy's or a superset with each extra ID explained in the fixture notes.
- **SC-003**: Whiteout fixture yields zero stale packages.
- **SC-004**: `zig build test` runs offline in under 30 seconds including all
  new fixtures.

## Assumptions

- OSV.dev remains the sole vulnerability source in this wave; the local
  database is wave 004.
- Fixture tarballs are trimmed to the package databases and os-release files
  to keep the repository small.
- BerkeleyDB support covers the hash format used by rpm 4.x only.
