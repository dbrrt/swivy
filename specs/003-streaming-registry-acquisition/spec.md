# Feature Specification: Streaming Registry Acquisition

**Feature Branch**: `003-streaming-registry-acquisition`

**Created**: 2026-09-24

**Status**: Draft

**Input**: User description: "Streaming registry pull and layer extraction without buffering"

## Context

Today swivy shells out to `docker save`, writes a tarball to disk, then each layer
task re-opens the tarball, reads the whole layer into memory, gunzips it into a
second buffer and only then walks it. That is the largest cost in the pipeline
and bounds memory by image size. This wave replaces it with direct registry
pulls and a streaming decompress-and-walk path with bounded memory, plus a
content-addressed layer cache so unchanged layers are never processed twice.

## Clarifications

### Session 2026-09-24

- Q: Is zstd decompression available without a dependency? → A: Yes, `std.compress.zstd` exists in Zig 0.16 alongside `std.compress.flate`; no new dependency.
- Q: How are layers inside a `docker save` tarball streamed without buffering? → A: One pass over the outer tar records each layer entry's byte offset and size; each layer task then reads its entry with positional reads (`Io.File.readPositional`) through a bounded reader, so tasks stream independently from one file with no seeking races.
- Q: What does the layer cache store? → A: Only extracted metadata per layer digest (package databases, whiteouts, os-release bytes), as a versioned binary file under `$XDG_CACHE_HOME/swivy/layers/<algo>/<hex>`; never blob bytes.
- Q: Which registry auth flows are in scope? → A: Anonymous, Basic, and Bearer token via `WWW-Authenticate` challenge; credentials from `~/.docker/config.json` `auths` and `credHelpers`/`credsStore` (exec `docker-credential-<name> get`), overridable by `--username/--password` and `SWIVY_REGISTRY_TOKEN`.
- Q: Default concurrency? → A: `--parallel` defaults to CPU count, capped at 16 for network blob downloads; extraction tasks are not capped beyond the download limit since each consumes its own stream.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Scan an image straight from a registry (Priority: P1)

A user runs `swivy scan alpine:3.20` with no Docker daemon and gets results.

**Why this priority**: Removes the `docker save` round-trip (often the majority
of wall time) and makes swivy usable in CI without a daemon.

**Independent Test**: With a local registry container serving a fixture image,
`swivy scan localhost:5000/alpine:3.20` produces the same report as the tarball
path.

**Acceptance Scenarios**:

1. **Given** a public image reference, **When** scanned, **Then** the manifest
   is resolved (including multi-arch index → platform manifest) and every layer
   blob is downloaded concurrently.
2. **Given** a private registry requiring a bearer token, **When** scanned,
   **Then** credentials from `~/.docker/config.json` (including credential
   helpers) are used and tokens are obtained via the WWW-Authenticate flow.
3. **Given** a reference by digest, **When** scanned, **Then** the exact
   manifest is fetched and every blob digest is verified.
4. **Given** `--platform linux/arm64`, **When** scanning a multi-arch image,
   **Then** the arm64 manifest is selected.

---

### User Story 2 - Bounded memory streaming extraction (Priority: P1)

A user scans a 5 GB image on a machine with 1 GB of RAM and the scan completes.

**Independent Test**: Scan the large reference image under a cgroup memory
limit of 512 MB.

**Acceptance Scenarios**:

1. **Given** a gzip or zstd compressed layer, **When** processed, **Then** bytes
   flow network → decompressor → tar iterator → classifier with a fixed-size
   window, never materialising the layer.
2. **Given** a layer entry that is not a package database or os-release,
   **When** encountered, **Then** its content is skipped without being copied.
3. **Given** a `docker save` tarball or OCI layout directory as input, **When**
   scanned, **Then** the same streaming path is used with a file reader as the
   source.

---

### User Story 3 - Layer cache (Priority: P2)

A user scans two images sharing a base and the second scan skips the shared
layers' extraction entirely.

**Independent Test**: Scan image A, then image B built `FROM A`; `--timings`
shows zero bytes extracted for the shared layers.

**Acceptance Scenarios**:

1. **Given** a layer digest already in the cache, **When** encountered,
   **Then** its extracted package-database entries are loaded from the cache
   instead of the blob.
2. **Given** `--no-cache`, **When** scanning, **Then** the cache is bypassed.
3. **Given** a cache entry written by an older swivy version, **When** read,
   **Then** it is ignored and rebuilt.

---

### User Story 4 - Resilient downloads (Priority: P3)

Transient registry errors do not fail the scan.

**Acceptance Scenarios**:

1. **Given** a blob download is interrupted, **When** retried, **Then** an
   HTTP Range request resumes from the last verified offset.
2. **Given** HTTP 429 with Retry-After, **When** received, **Then** the task
   waits the indicated time before retrying.

### Edge Cases

- Registries with schema-1 manifests (reject with a clear message).
- Layers referenced twice in one manifest.
- Foreign/non-distributable layers (Windows base layers).
- Tar entries larger than 8 GB (pax size headers).
- Hard links and symlinks pointing at package databases.
- Concurrency limit when an image has 100+ layers.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: swivy MUST implement the OCI Distribution API client: manifest and
  index resolution, blob download, token authentication, digest verification.
- **FR-002**: Layer blobs MUST be downloaded and processed concurrently with a
  configurable concurrency limit (`--parallel`, default: CPU count).
- **FR-003**: Decompression (gzip, zstd, uncompressed) and tar walking MUST
  operate on a streaming reader with bounded buffers.
- **FR-004**: Only entries classified as relevant (package databases,
  os-release, and in wave 005 language manifests) MAY be buffered; all other
  entry bodies MUST be skipped.
- **FR-005**: Whiteout and opaque markers from wave 001 MUST be recorded
  during streaming so merge order is preserved.
- **FR-006**: `docker save` tarballs and OCI layout directories MUST remain
  supported as sources through the same streaming pipeline; `docker save` via
  the daemon becomes an explicit `--from docker` fallback.
- **FR-007**: A content-addressed cache under `$XDG_CACHE_HOME/swivy/layers`
  MUST store the extracted relevant entries per layer digest with a format
  version.
- **FR-008**: Blob downloads MUST support resume via Range and bounded retries.
- **FR-009**: Docker credential store and credential helpers MUST be honoured;
  `--username/--password` and `SWIVY_REGISTRY_TOKEN` override them.

### Key Entities

- **ImageSource**: registry reference, tarball path or OCI layout; yields a
  manifest and an ordered list of layer descriptors.
- **LayerDescriptor**: digest, media type, size, index.
- **LayerCacheEntry**: digest, format version, relevant entries with whiteouts.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Median wall time on the reference set improves at least 3x over
  the `bench/baseline.json` recorded in wave 002.
- **SC-002**: Peak RSS on the large reference image stays under 256 MB.
- **SC-003**: Second scan of an image sharing all layers with a cached image
  spends less than 5% of its wall time in extraction.
- **SC-004**: Registry path and tarball path produce byte-identical JSON
  reports for every reference image.

## Assumptions

- zstd decompression is available in the Zig standard library; if not, it is
  the one justified dependency of this wave.
- The cache stores only extracted metadata, never full layers, so disk usage
  stays in the low megabytes per image.
