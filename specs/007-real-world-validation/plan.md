# Implementation Plan: Real-World Validation and Release

**Branch**: `main` | **Date**: 2026-09-25 | **Spec**: [spec.md](./spec.md)

## Summary

Add a `parity` tool (Zig, `zig build parity`, `moon run parity`/`moon run parity-check`)
that pulls pinned reference images with Docker, scans them with swivy (registry
path and `--from docker`) and Trivy, diffs inventories and finding ids, and
classifies differences against `bench/parity/explained.toml`. Extend the
wave 2 bench harness with a `live` image set and a `swivy-registry` tool
variant with cold/warm cache runs. Embed version and git SHA via a build
option; add `moon run release` cross-compiling three static binaries. Re-enable
CI with a corail checkout pinned by `corail.lock` and a deploy-key secret.
Every real-image bug found is fixed in this wave.

## Technical Context

Zig 0.16 stdlib only; `std.process` to drive `docker`, `trivy` and the swivy
binary; `std.json` for Trivy's JSON and swivy's schema 2. Storage:
`bench/parity/` (explained.toml, latest.json), `bench/cache/` (git-ignored
image tarballs), `dist/` (git-ignored binaries). Tests: parity/diff logic is
unit-tested offline on recorded Trivy and swivy JSON fixtures; the live run is
opt-in (`moon run parity`, needs Docker, Trivy, network). Target Linux
x86_64/aarch64, macOS aarch64 (build only). Performance: not a hot-path
change; the live bench proves wave 3's SC-001.

## Constitution Check

- I: PASS — this wave measures; bench-check keeps gating.
- II: PASS — parity runs images in parallel tasks with per-task slots.
- III: PASS — this wave is the parity bar made executable.
- IV: PASS — diff logic tested offline on recorded fixtures; live run opt-in.
- V: PASS — `git`, `docker`, `trivy` are invoked as processes, not linked.
- VI: PASS — one tool, one TOML-ish key=value parser for explained.toml
  (or JSON to avoid a parser: decision in research, use JSON).

No violations.

## Project Structure

```text
bench/parity/main.zig      parity tool: pull, scan, diff, classify, report
bench/parity/explained.json  accepted divergences (image, package, class, reason)
bench/parity/images.json     pinned reference images (name, ref, digest)
bench/main.zig               live set, swivy-registry variant, cold/warm cache
bench/images.json            "live" set of pinned digests
build.zig                    parity step; -Dversion/-Dgit_sha options; release targets
src/main.zig                 --version
moon.yml                     parity, parity-check, release
corail.lock                  pinned corail commit
.github/workflows/ci.yml     corail checkout via deploy key, lock check
```
