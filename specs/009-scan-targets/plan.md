# Implementation Plan: Filesystem, Repository and SBOM Scan Targets

**Branch**: `main` | **Date**: 2026-09-26 | **Spec**: [spec.md](./spec.md)

## Summary

Add two new sources beside the existing image sources (tarball, OCI layout,
registry), reusing the same `MetadataSink`/merge pipeline wherever possible:
`--fs <dir>` walks a real directory tree with one task per subtree shard,
each running the same `MetadataSink` classifiers (whiteout/os-release/pkgdb/
lang) directly against `Io.Dir` entries instead of a `corail.tarwalk.Sink`
callback — a second, small adapter, not a second classification path.
`--sbom <file>` is not a walk at all: one parse task turns a CycloneDX or
SPDX JSON document directly into `types.Package`s, skipping the sink layer
entirely, and feeds the same `mergeAndScan`/match/report tail every other
source already uses. `--repo <path|url>` is `--fs` over a working tree (or
a shallow `git clone` result), with the commit recorded in the report.

## Technical Context

Zig 0.16 stdlib only. Storage: N/A. Tests: offline, fixture directory trees
and fixture SBOM documents under `testdata/fs/` and `testdata/sbom/`; the
`--fs` vs image-scan parity test reuses wave 1's alpine fixture content
extracted to a real directory once at test setup. Target Linux
x86_64/aarch64. Performance: SC-002 (500k files, 8 cores, <2s, <200MB) is
measured with a generated synthetic tree, gated by wave 2's harness pattern
applied locally (not part of `zig build test`'s default run — a `--fs-bench`
opt-in step, same isolation as `verify-online`/`db-mp-stress`).

## Constitution Check

I PASS (walk shards are parallel tasks like layer tasks; SBOM parse is one
task, no serial cost added to the image path). II PASS (`WalkShard` tasks
own their arena/slot exactly like `LayerSlot`; no shared mutable walk
state). III PASS (`--fs` on an extracted reference image must equal the
image scan — SC-001 is the literal parity bar). IV PASS (fixture trees and
SBOM documents, no network). V PASS (no YAML/SBOM library; a minimal stdlib
JSON-based reader for both SBOM formats, since both are JSON here — CycloneDX
JSON and SPDX JSON, not SPDX tag-value). VI PASS (one new `TargetKind` enum
value per source, dispatched the same way the existing three already are in
`main.zig`).

No violations.

## Project Structure

```text
src/fswalk.zig        directory walk into shards, MetadataSink adapter
src/sbom.zig           CycloneDX JSON and SPDX JSON -> []types.Package
src/main.zig            --fs, --repo, --sbom flags; exactly one source
src/report.zig          target kind + path/commit in table/JSON/SARIF/CycloneDX
tools/fs_bench.zig      opt-in synthetic-tree walk benchmark (SC-002)
testdata/fs/             directory-tree fixtures
testdata/sbom/           CycloneDX/SPDX JSON fixtures, incl. swivy's own output
```
