# Implementation Plan: Language Ecosystem Analyzers

**Branch**: `main` | **Date**: 2026-09-24 | **Spec**: [spec.md](./spec.md)

## Summary

Each analyzer is `fn(entry_path, content_reader_or_bytes) ![]LangPackage`
plumbed into `src/metadatasink.zig`'s `onEntry`/`onStreamed` alongside the
existing whiteout/os-release/pkgdb classifiers (wave 3's `MetadataSink`):
`onEntry` recognises a language-manifest path (lockfile, `node_modules/*/
package.json`, `*.dist-info/METADATA`, a Go ELF binary, a `.jar`/`.war`/
`.ear`, `Gemfile.lock`/`*.gemspec`, a `cargo auditable` binary) and returns
`.stream`; `onStreamed` runs the matching analyzer and appends results to
the layer's slot, extending `metadatasink.LayerSlot`/`scanner.LayerSlot`
with a `lang_packages: std.ArrayList(LangPackage)` alongside `dbs`. No new
concurrency: analyzers run inside the same per-layer task wave 3 already
parallelises.

## Technical Context

Zig 0.16 stdlib only (`std.json`, `std.zip` for jars, ELF/Mach-O section
parsing via manual header reads — no new dependency for Go build-info).
Storage: N/A. Tests: fixture layer tar entries (lockfiles, `node_modules`
trees, jars, Go binaries with build-info, Gemfiles, `cargo auditable`
binaries) under `testdata/lang/`, driven through `zocker.tarwalk.walk` +
`MetadataSink` exactly like wave 3's tests, fully offline. Target Linux
x86_64/aarch64. Performance: SC-002 (≤15% wall-time overhead on OS-only
images — classification cost only, since `onEntry` still returns `.skip`
for every non-matching path) is gated by wave 2's `bench-check`.

## Constitution Check

- I Performance: PASS — analyzers run inside the existing per-layer task;
  no new stage; SC-002/SC-003 are measured against wave 2's harness.
- II Concurrency: PASS — no new task type; each layer task's `MetadataSink`
  already owns its slot/arena exclusively (wave 3).
- III Parity: PASS — SC-001 is the bar (matches Trivy's inventory for the
  six ecosystems on reference application images).
- IV Tests: PASS — offline fixtures under `testdata/lang/`.
- V Stdlib: PASS — `std.zip` for jars, manual ELF/Mach-O header parsing for
  Go build-info; no new dependency.
- VI Simplicity: one function per ecosystem, same shape as `pkgdb.parse*`;
  `Analyzer` is a small dispatch table, not a plugin framework.

No violations.

## Project Structure

```text
src/lang/
├── npm.zig          package-lock.json v1/v2/v3, node_modules/*/package.json
├── pypi.zig          *.dist-info/METADATA, requirements.txt (pinned only)
├── go.zig             ELF/Mach-O build-info section extraction
├── maven.zig          jar/war/ear central directory, pom.properties, nested jars (depth 3)
├── gem.zig            Gemfile.lock, specifications/*.gemspec
└── cargo.zig          cargo-auditable binary section
src/metadatasink.zig    onEntry/onStreamed gain language-manifest recognition
src/scanner.zig         LayerSlot gains lang_packages; --scanners/--skip-dirs/--skip-files
src/types.zig           Package gains path (source location) and normalises
                         ecosystem beyond the OS-only enum (see wave 4 design.md
                         §4.3's ECO table for the eventual OSV-ecosystem string
                         mapping — this wave only needs to emit the right name,
                         not query it, since wave 4 owns the local db and wave 1
                         owns OSV.dev queries)
testdata/lang/          fixtures per ecosystem
```
