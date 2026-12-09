# Tasks: Real-World Validation and Release

## Phase 1: Setup
- [x] T001 `bench/parity/images.json`: pinned reference images (alpine:3.20, debian:12-slim, ubuntu:22.04, redhat/ubi9-minimal, gcr.io/distroless/base-debian12, python:3.12-slim, node:20-slim, golang:1.22, eclipse-temurin:21-jre, ruby:3.3-slim, rust:1.80-slim) resolved to digests with `docker manifest inspect`; `bench/cache/` for tarballs (git-ignored). All 11 resolved (linux/amd64 digests, 2026-09-25); Docker Hub's anonymous limit forced the last resolutions through `mirror.gcr.io` (content-addressed, identical), hence the tool's `--mirror` option.

## Phase 2: US1 Parity harness (P1)
- [x] T002 [US1] `bench/parity/main.zig`: for each image, `docker pull` by digest, `docker save` to cache, run `trivy image --input <tar> --format json --offline-scan --skip-db-update` and `swivy scan --tar <tar> --format json --db-only` (and `swivy scan <ref>@<digest>` registry path), parse both, normalise (lowercase names, alias-fold ids to CVE when present), diff inventories and finding ids, classify: missing_package, extra_package, version_mismatch, missing_finding, extra_finding, id_spelling. Trivy runs are serialised (its bbolt DB rejects a second process); every language package/finding carries its path (swivy `package.path`, Trivy `FilePath`/`PkgPath`/`Target`). The registry-path variant is measured by T006/T007 rather than repeated here (same inventory code, `--no-cache`).
- [x] T003 [US1] `bench/parity/explained.json` matching (image glob, package glob, id glob, path glob, class, reason); `--check` exits 1 on unexplained differences; report JSON + table with tool versions, DB snapshot dates (Trivy `trivy --version` DB date; swivy `db status`, which now prints an absolute `built:` date and each ecosystem's upstream `Last-Modified`), digests, host.
- [x] T004 [P] [US1] Offline unit tests of the diff/classify/explain logic on recorded Trivy and swivy JSON fixtures under `bench/parity/testdata/` (19 tests, part of `zig build test`).
- [x] T005 [US1] `zig build parity` step, `moon run parity-db`, `moon run parity`, `moon run parity-check`; run for real on this machine (11/11 images, swivy database of the 10 needed OSV ecosystems built 2026-09-25, Trivy DB 2026-09-25 06:36 UTC). Eight swivy bugs fixed with regression tests (Ubuntu `:LTS` ecosystem names; distroless `Source:`; rpm sqlite overflow pages and magic-less header blobs; Red Hat per-channel ecosystem names via prefix resolution; Go `SEMVER` ranges under the `gomod` scheme; Go `stdlib` pseudo-package; range sweep keeping `introduced 0` first; `specifications/default/*.gemspec`), npm dev-dependency entries skipped like Trivy, `packages[]` added to the JSON report; everything else recorded in `explained.json` with a verified reason (`bench/parity/README.md`). `moon run parity-check` passes: 0 unexplained.

## Phase 3: US2 Live benchmark (P1)
- [x] T006 [US2] `bench/main.zig`: `live` set (pinned digests), tool variants `swivy-registry-cold` (`--no-cache` and empty layer/corail caches), `swivy-registry-warm` (primed cache), `swivy-docker` (`--from docker`), plus trivy; swivy now emits `timings.bytes_downloaded` (spec 007, `docs/report-schema.md`) which the bench records.
- [x] T007 [US2] `moon run bench-live` run for real (3 iterations, 2026-09-25); `bench/baseline.json` gained a `live` section (per-image medians, ratios, pass/fail) and the wave 3 SC-001 (>=3x vs docker path) / wave 7 SC-003 (>=5x vs Trivy) verdicts are in `bench/README.md` ("Live results").

## Phase 4: US3 Release (P2)
- [x] T008 [US3] `build.zig`: `-Dgit_sha` option defaulting to `git rev-parse --short HEAD` at configure time; version from `build.zig.zon`; both exposed to `src/main.zig` via a generated options module; `swivy --version` prints `swivy <version> (<sha>)`; the bench and parity tools' version probes work.
- [x] T009 [US3] `moon run release`: cross-compiles ReleaseFast static binaries for x86_64-linux-musl, aarch64-linux-musl, aarch64-macos into `dist/`, writes `SHA256SUMS`; the x86_64 linux binary runs here (`--version`), aarch64-linux is a static stripped ELF (no binfmt/qemu on this host to execute it), all three under 8 MB.

## Phase 5: US4 CI (P2)
- [x] T010 [US4] `corail.lock` (commit hash) and `moon run corail-check` that fails when `../corail` HEAD differs; CI workflow checks out `coraild-labs/corail` at that commit beside swivy using `CORAIL_DEPLOY_KEY`, runs `moon run ci` and `moon run bench-check`; parity job gated by `PARITY=1` runs `moon run parity-db` then `moon run parity-check`.
- [ ] T011 [US4] Owner action documented in `CLAUDE.md` and the CI file (done); re-enabling the workflow with `gh workflow enable` waits for the owner to add the secret — not done by agents.

## Phase 6: Polish
- [x] T012 `bench/README.md`, `bench/parity/README.md`, this file updated; `zig fmt`, `zig build test`, `moon run ci`, `moon run bench-check` green. `specs/ROADMAP.md`'s status table is the orchestrator's to update on commit.

## Outcome (2026-09-25)
- Parity: 11/11 real images, 0 unexplained differences after eight swivy
  fixes found only by real images (Ubuntu LTS ecosystem string, distroless
  `Source:`, rpm SQLite overflow pages and header magic, Red Hat channel
  ecosystem names, Go `v` prefix on the local-db path, Go stdlib
  pseudo-package, range-sweep `introduced 0` ordering false positive,
  bundled gemspecs). See bench/parity/README.md and explained.json.
- Live bench: SC-003 (5x vs Trivy) and wave 3 SC-001 (3x vs docker path)
  FAIL on every image (0.03x-0.34x): the registry path downloads every
  layer (20-30 MB/s, one connection per layer, warm == cold because the
  layer cache cannot skip a fetch through corail's sink API) while the
  docker path and Trivy scan bytes already on disk and Trivy's analysis
  cache was warm. A like-for-like spec (charge `docker pull` to the other
  side, clear Trivy's cache) and the corail per-layer skip signal are
  tracked in wave 8. A real perf bug was fixed on the way: swivy did not
  install corail's connect policy, so every pull raced 16 connects per host
  and burned 24 s of CPU (now 1.5 s wall, 0.09 s CPU on alpine).
- Data-source gap (not a swivy bug): OSV's Red Hat feed is errata-only, so the
  194 unfixed CVEs Trivy reports on ubi9-minimal from Red Hat CSAF/VEX are
  invisible to swivy (1 finding). Red Hat CSAF/VEX ingestion is wave 8 backlog.
- T011 (owner): push coraild-labs/corail commits 7c7148b and c2b1946, add the
  CORAIL_DEPLOY_KEY secret, then `gh workflow enable CI`. Until then
  `moon run corail-check` fails by design and the workflow stays disabled.
