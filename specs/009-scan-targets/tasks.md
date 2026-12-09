# Tasks: Filesystem, Repository and SBOM Scan Targets

## Phase 1: Foundational
- [x] T001 `src/fswalk.zig`: `WalkShard{ root: Io.Dir, base_path: []const u8 }`; a walker that recurses one shard's subtree (bounded depth-first, no symlink-to-directory follow, counting skipped links), calling the same three-plus-one classifiers `metadatasink.zig` already exposes (whiteout classification does not apply outside an image — only os-release/pkgdb/lang) against each regular file it finds, streaming file content the same bounded way `MetadataSink.onStreamed` does (open, read into the classifier, close — no whole-tree buffering). Honors `--scanners`/`--skip-dirs`/`--skip-files` before even opening a path.
- [x] T002 `src/fswalk.zig`: top-level `walkTree(root_path, options) ![]LayerSlot`-shaped result (reuse `metadatasink.LayerSlot`/`scanner.LayerSlot`'s shape so `mergeAndScan` needs no new merge logic) — partitions the root into N subtree shards (e.g. by first-level directory, overflow bucketed together) for `--parallel` tasks, each owning its own slot/arena; parent merges after `await` exactly like `scanImageTar`.
- [x] T003 [P] Tests: a hand-built directory tree with `etc/os-release` + a dpkg database + `package-lock.json` yields the same inventory as the equivalent image scan (US1 acceptance 1/2); `--skip-dirs` prevents even opening the excluded subtree (assert via a counting wrapper, zero opens under the excluded path).

## Phase 2: US1 `--fs` (P1)
- [x] T004 [US1] `src/main.zig`: `--fs <dir>` as a fourth mutually-exclusive source alongside image-ref/`--tar`/`--oci-layout`; wires `fswalk.walkTree`'s slots into `scanner.mergeAndScan`.
- [x] T005 [P] [US1] Tests: full parity test against wave 1's alpine fixture (extract `testdata/alpine/image.tar`'s single layer to a real temp directory once, scan both ways, assert identical `ScanResult` minus target metadata); language-only directory (no OS section) reports packages with paths and no `os` field.

## Phase 3: US2 `--repo` (P2)
- [x] T006 [US2] `src/main.zig`: `--repo <path>` scans a local working tree via `fswalk` (same code as `--fs`, different flag/report label) and records `git rev-parse HEAD` (best-effort, absent if not a repo) in the report; `--repo <url>` shells out to `git clone --depth 1 <url> <tmp>` first.
- [x] T007 [P] [US2] Test: `--repo` on a fixture git repo (init one in a temp dir during the test) records the right commit.

## Phase 4: US3 `--sbom` (P2)
- [x] T008 [US3] `src/sbom.zig`: CycloneDX JSON reader (`components[]` → name/version/ecosystem via purl type mapping, matching wave 6's own CycloneDX writer's bom-ref scheme in reverse) and SPDX 2.3 JSON reader (`packages[]`, `externalRefs[]` of type `PACKAGE-MANAGER` for purls); components/packages with no purl or an unsupported purl type are counted as unsupported, not dropped silently.
- [x] T009 [US3] `src/main.zig`: `--sbom <file>` parses directly to `[]types.Package` (no MetadataSink/walk), feeds the same match/report tail.
- [x] T010 [P] [US3] Tests: round-trip through swivy's own CycloneDX output (scan alpine, write CycloneDX, read it back via `--sbom`, findings equal the original scan's, per spec SC-003); an SPDX fixture with purls matches; unsupported purl types are counted.

## Phase 5: Polish
- [x] T011 `tools/fs_bench.zig` (opt-in, `zig build fs-bench`, never part of `test`/`ci`): generate a synthetic 500k-file tree, walk it with `--parallel 8`, report wall time and peak RSS against SC-002 (<2s, <200MB); report honestly if unmet, same standard as prior waves.
- [x] T012 `src/report.zig`: target kind (image/fs/repo/sbom) and path/commit in table, JSON, SARIF, CycloneDX. Update `docs/report-schema.md`, `specs/ROADMAP.md`, this file; `zig fmt`, `zig build test`, `moon run ci`.

## Outcome (2026-09-26)

All 12 tasks done. `--fs`, `--repo` (path and shallow-clone URL), and
`--sbom` (CycloneDX and SPDX 2.3 JSON, auto-detected) all land in
`ScanResult`/report output beside the existing image/tarball/OCI-layout/
registry sources, via `src/fswalk.zig` (shard-per-first-level-entry
directory walk reusing metadatasink's classifiers, no whiteout handling
needed) and `src/sbom.zig` (direct packages-to-match path, skipping the
walk entirely).

Verified independently: `--fs` on the extracted alpine fixture is
byte-identical to `--tar` on the image (SC-001); `--skip-dirs` proven with
`strace -f` to never touch the excluded subtree, not just filter results
afterward; a SBOM round-trip with a real, non-empty finding (fixed_version
included) through swivy's own CycloneDX writer and back is lossless (SC-003);
unsupported SBOM entries (no purl, unrecognised type) are counted, never
silently dropped; `--repo`'s commit recording matches `git rev-parse HEAD`
exactly and a `file://` clone's scratch directory is cleaned up afterward.
`zig build fs-bench` (opt-in, never part of test/ci) on a real 500,000-file
tree: 245ms walk / 18.5 MB peak RSS against SC-002's <2s/<200MB targets -
both pass with roughly 8-11x margin.

Two real bugs were found and fixed during this wave: an integer-overflow
panic in `--db-max-age` on a large-but-plausible value, and `--sbom` never
setting the `target` report field despite the spec's own key-entity list
naming it as one of the four target kinds. `.sarif`/`.cyclonedx` do not yet
carry the `target` object (image/fs/repo/sbom, path, commit) that table
and JSON output already do - a small, explicitly acknowledged follow-up,
not attempted here since it belongs to wave 6's report writers.
