# Tasks: Real-World Validation and Release

## Phase 1: Setup
- [ ] T001 `bench/parity/images.json`: pinned reference images (alpine:3.20, debian:12-slim, ubuntu:22.04, redhat/ubi9-minimal, gcr.io/distroless/base-debian12, python:3.12-slim, node:20-slim, golang:1.22, eclipse-temurin:21-jre, ruby:3.3-slim, rust:1.80-slim) resolved to digests with `docker manifest inspect`; `bench/cache/` for tarballs (git-ignored).

## Phase 2: US1 Parity harness (P1)
- [ ] T002 [US1] `bench/parity/main.zig`: for each image, `docker pull` by digest, `docker save` to cache, run `trivy image --input <tar> --format json --offline-scan --skip-db-update` and `z2 scan --tar <tar> --format json --db-only` (and `z2 scan <ref>@<digest>` registry path), parse both, normalise (lowercase names, alias-fold ids to CVE when present), diff inventories and finding ids, classify: missing_package, extra_package, version_mismatch, missing_finding, extra_finding, id_spelling.
- [ ] T003 [US1] `bench/parity/explained.json` matching (image glob, package glob, class, reason); `--check` exits 1 on unexplained differences; report JSON + table with tool versions, DB snapshot dates (Trivy `trivy --version` DB date; z2 `db status`), digests, host.
- [ ] T004 [P] [US1] Offline unit tests of the diff/classify/explain logic on recorded Trivy and z2 JSON fixtures under `bench/parity/testdata/`.
- [ ] T005 [US1] `zig build parity` step, `just parity`, `just parity-check`; run it for real on this machine and fix every z2-side difference found (inventory, matching, reporting) or record it as explained with a reason.

## Phase 3: US2 Live benchmark (P1)
- [ ] T006 [US2] `bench/main.zig`: `live` set (pinned digests), tool variants `z2-registry` (cold: `--no-cache` and an empty layer cache dir; warm: second run) and `z2-docker` (`--from docker`), plus trivy; record bytes downloaded from z2 `--timings`.
- [ ] T007 [US2] Run `just bench --set live`, record a `live` section in `bench/baseline.json`, and report wave 3 SC-001 (>=3x vs docker path) and this wave's SC-003 pass/fail per image.

## Phase 4: US3 Release (P2)
- [ ] T008 [US3] `build.zig`: `-Dgit_sha` option defaulting to `git rev-parse --short HEAD` at configure time; version from `build.zig.zon`; expose both to `src/main.zig` via a generated options module; `z2 --version` prints `z2 <version> (<sha>)`; bench tool's version probe now works.
- [ ] T009 [US3] `just release`: cross-compile ReleaseFast static binaries for x86_64-linux-musl, aarch64-linux-musl, aarch64-macos into `dist/`, write `SHA256SUMS`; verify the linux binaries run here.

## Phase 5: US4 CI (P2)
- [ ] T010 [US4] `zocker.lock` (commit hash) and a `just zocker-check` that fails when `../zocker` HEAD differs; CI workflow checks out `dbrrt/zocker` at that commit beside z2 using `ZOCKER_DEPLOY_KEY`, runs `just ci` and `just bench-check`; parity job gated by `PARITY=1`.
- [ ] T011 [US4] Document the owner action (add the deploy key secret) in `CLAUDE.md` and the CI file; re-enable the workflow with `gh workflow enable` only after the owner confirms the secret exists.

## Phase 6: Polish
- [ ] T012 Update `bench/README.md`, `specs/ROADMAP.md`, this file; `zig fmt`, `zig build test`, `just ci`.
