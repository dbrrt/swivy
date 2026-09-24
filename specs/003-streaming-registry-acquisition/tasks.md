# Tasks: Streaming Registry Acquisition

## Phase 1: Setup
- [ ] T001 Fixture registry under `testdata/registry/` (index.json, per-platform manifest, config, two layer blobs reusing existing fixture layer tars gzipped and zstd-compressed) and `testdata/oci-layout/` fixture; document in `testdata/README.md`.

## Phase 2: Foundational
- [ ] T002 `src/stream.zig`: media-type/magic-based decompressor selection returning an `Io.Reader`; SHA-256 verifying reader; tests with gzip, zstd, identity fixtures.
- [ ] T003 `src/source.zig`: `LayerDescriptor{digest, media_type, size, index}`, `ImageSource` tagged union, `openLayer(io, desc) !LayerStream`.
- [ ] T004 `src/image.zig`: outer-tar offset index and positional bounded reader; OCI layout reader.

## Phase 3: US2 Bounded-memory streaming extraction (P1)
- [ ] T005 [US2] `src/scanner.zig`: `scanLayer` consumes `LayerStream` through `std.tar.Iterator`, skipping irrelevant entry bodies; remove `maybeGunzip` buffering path.
- [ ] T006 [US2] Tarball and OCI layout sources wired through the same path; `--tar` and `--oci-layout <dir>` flags in `src/main.zig`.
- [ ] T007 [P] [US2] Tests: identical `ScanResult` for alpine fixture via tarball and OCI layout; a synthetic layer with a large irrelevant file proves no proportional allocation (use the counting allocator from wave 2 `--timings`).

## Phase 4: US1 Registry pull (P1)
- [ ] T008 [US1] `src/registry.zig`: reference parsing (`host/name:tag|@digest`, docker.io defaults), manifest/index fetch with Accept negotiation, platform selection (`--platform`), blob streaming with digest verification.
- [ ] T009 [US1] Bearer/Basic auth via `WWW-Authenticate`; `src/credentials.zig` for config.json and helpers; `Z2_REGISTRY_TOKEN`, `--username/--password`.
- [ ] T010 [US1] `src/main.zig`: image reference is the default source; `--from docker` keeps the `docker save` fallback.
- [ ] T011 [P] [US1] Tests: loopback registry server serving `testdata/registry/` with anonymous and bearer-challenge modes; digest mismatch → error; schema1 → clear error.

## Phase 5: US3 Layer cache (P2)
- [ ] T012 [US3] `src/layercache.zig`: versioned format, atomic write, lookup by digest, `--no-cache`, `$XDG_CACHE_HOME` resolution.
- [ ] T013 [US3] `scanner.zig`: cache lookup before download; write after extraction; `--timings` reports cache hits and bytes skipped.
- [ ] T014 [P] [US3] Tests: second scan hits cache; stale version ignored and rebuilt.

## Phase 6: US4 Resilient downloads (P3)
- [ ] T015 [US4] Range resume and bounded retries with Retry-After honoring in `registry.zig`; tests with a flaky loopback server.
- [ ] T016 [US4] `--parallel` cap via waves of `Io.Group`.

## Phase 7: Polish
- [ ] T017 `just bench` before/after on the ci set; record in `bench/baseline.json` history; update ROADMAP and tasks.
