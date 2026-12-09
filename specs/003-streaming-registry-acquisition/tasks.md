# Tasks: Streaming Registry Acquisition

**Revised 2026-09-24**: swivy depends on `../corail` (path dependency) for
registry auth, manifest resolution, blob streaming, decompression and tar
walking (`corail.registry`, `corail.manifest`, `corail.tarwalk`,
`corail.layer`, `corail.pull_stream`). swivy supplies only its own
`tarwalk.Sink` (route package-db/os-release/whiteout entries into the
existing `scanner.LayerSlot`, skip everything else), the tarball and
OCI-layout sources (corail doesn't cover those), and the layer metadata
cache. Tasks below replace the original from-scratch registry/stream/
credentials plan.

## Phase 1: Setup
- [x] T001 Add `.corail = .{ .path = "../corail" }` to `build.zig.zon`; `addImport("corail", ...)` for the `swivy` module in `build.zig`; verify `zig build test` still passes with the import present but unused.
- [x] T002 Fixture registry under `testdata/registry/` reusing corail's `TestRegistry` test helper (import `corail.registry.TestRegistry` in a swivy test) serving `testdata/alpine`'s content as an index→manifest→gzip-layer chain; document in `testdata/README.md`.
- [x] T003 `testdata/oci-layout/` fixture (`index.json`, `blobs/sha256/<hex>`) built from the alpine fixture content.

## Phase 2: Foundational — MetadataSink over corail.tarwalk
- [x] T004 `src/metadatasink.zig`: implement `corail.tarwalk.Sink` — `onEntry` classifies via the existing `pkgdb.classify`/`image.classifyWhiteout`/os-release path check and returns `.stream` (into an `Io.Writer.Allocating`) for wanted entries, `.skip` otherwise; `onStreamed` appends the collected bytes to the owning `LayerSlot` exactly as `scanLayer` does today. One `MetadataSink` instance per layer task (arena-owned), so Constitution II's exclusive-slot-ownership is unchanged — this only replaces *how* bytes reach the slot, not who owns it.
- [x] T005 [P] Tests: a synthetic layer with a large (multi-MB) irrelevant file proves no proportional allocation (reuse wave 2's counting allocator); a layer with package-db, os-release and whiteout entries mixed with junk yields the same `LayerSlot` contents as today's `scanLayer`.

## Phase 3: US2 Bounded-memory streaming extraction (P1)
- [x] T006 [US2] `src/scanner.zig`: `scanLayer` for the tarball source builds a `corail.layer.Decompressor` (media-type-or-magic-sniffed) over a positional bounded reader into the outer tar (see T008), then `corail.tarwalk.walk(dec.reader(), metadata_sink.sink(), &diag)` — removes the old `image.maybeGunzip` whole-buffer path.
- [x] T007 [US2] OCI-layout source: same walk, reader is a plain file open on `blobs/<algo>/<hex>`.
- [x] T008 `src/image.zig`: index the outer `docker save` tar once (entry name → byte offset/size) so each layer task gets a bounded, positional `Io.Reader` (`Io.File.readPositional`) with no shared cursor — no more whole-layer `readFileFromTar` buffering.
- [x] T009 [P] [US2] Tests: identical `ScanResult` for the alpine fixture via tarball and OCI layout; peak allocation stays bounded on a synthetic large-irrelevant-file layer.

## Phase 4: US1 Registry pull (P1) — thin wrapper over corail.pull_stream
- [x] T010 [US1] `src/main.zig`: an image reference (no `--tar`/`--oci-layout`) is the default source; build a `corail.registry.Reference` via `corail.registry.parseReference`, call `corail.pull_stream.pullStream(..., .{ .persist_blobs = false, .platform = <from --platform> }, sink_factory)` where `sink_factory` produces one `MetadataSink` per layer index, feeding the same `LayerSlot` array `scanImageTar` already builds. `--from docker` keeps the existing `docker save` fallback path (image.zig's `image.save`) unchanged.
- [x] T011 [US1] Credentials: `SWIVY_REGISTRY_TOKEN` → `corail.registry.Options.bearer_token`; `--username`/`--password` → `corail.registry.Credentials`; otherwise anonymous (Docker `~/.docker/config.json` parsing deferred — corail's `Session` already does the Hub fast path and generic `WWW-Authenticate` discovery for everything else).
- [x] T012 [P] [US1] Tests against `testdata/registry/`: anonymous pull, `SWIVY_REGISTRY_TOKEN` bearer pull, digest-mismatch layer surfaces as that layer's failure (via corail's `LayerResult.status`), schema1 manifest → clear swivy error.

## Phase 5: US3 Layer cache (P2)
- [x] T013 [US3] `src/layercache.zig`: versioned binary format (magic, version, digest, length-prefixed `MetadataSink` records incl. whiteouts/os-release), atomic write (temp file + rename), lookup by layer digest, `--no-cache`, `$XDG_CACHE_HOME/swivy/layers` resolution.
- [x] T014 [US3] `scanner.zig`/`pull_stream` wiring: cache lookup before a layer's `sink_factory` call (skip the download+walk entirely on hit — swivy's `sink_factory` closure checks the cache first and returns a no-op sink plus loads cached entries directly into the slot); write on a cache miss after `onStreamed` completes. `--timings` (wave 2) reports cache hits and bytes skipped via the existing `Timings.bytes_extracted` field (0 on a full hit).
- [x] T015 [P] [US3] Tests: second scan of an image sharing all layers with a cached one spends ~0 time in extraction (assert via `--timings`); a cache entry with a bumped format-version constant is ignored and rebuilt.

## Phase 6: US4 Resilient downloads (P3)
- [x] T016 [US4] Rely on corail's `BlobFetch.openSession` Range-resume (already landed); swivy only needs to pass a resumable retry loop around `pullStream` for a whole-layer failure (corail retries are per-request inside `Session`, not yet a resume-from-partial loop at the swivy call site — add one bounded retry around a failed `LayerResult` before giving up).
- [x] T017 [US4] `--parallel` flag maps to `corail.pull_stream.Options.max_workers`.

## Phase 7: Polish
- [x] T018 `moon run bench` before/after on the ci set (registry path needs a local loopback comparison, not live Docker Hub, to stay in CI's offline constraint); record in `bench/baseline.json`; update `specs/ROADMAP.md` and this file.

## Notes for implementers
- corail's `pull_stream.Options.persist_blobs = false` is exactly swivy's requirement: nothing touches disk, digest verified over compressed bytes, ordered per-layer results, no locks (see corail commit "Generalize the pull path...").
- `MetadataSink` must not allocate per entry on the skip path — mirror the zero-allocation guarantee corail's own `FileSystemSink` upholds.
- Whiteout/os-release detection logic (from wave 1) doesn't change; only its input (a `tarwalk.Entry` instead of a `std.tar.Iterator` entry) does.
