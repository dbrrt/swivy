# Feature Specification: Real-World Validation and Release

**Feature Branch**: `main` (no feature branches) | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Real-image Trivy parity, live registry benchmarks, release binaries, CI re-enabled"

## Context

Waves 1–6 were built and verified against synthetic fixtures, with two
exceptions that already paid off: wave 4's opt-in online verification found a
crash on real Go advisories and a broken download URL for multi-word
ecosystems, bugs no fixture had ever exercised. Every remaining parity claim
(Constitution III) rests on fixtures. This wave measures swivy against Trivy on
real images pulled from real registries, turns the result into a repeatable
parity harness, and makes swivy shippable: versioned static binaries and CI that
runs again.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Parity report against Trivy on real images (Priority: P1)

A maintainer runs one command that pulls a reference set of real images
(alpine, debian, ubuntu, ubi9, distroless, python, node, golang, eclipse-temurin,
ruby, rust), scans each with swivy and Trivy, and gets a per-image diff of
package inventories and vulnerability id sets with every difference
classified (missing package, extra package, version mismatch, missing
finding, extra finding, primary-id spelling).

**Independent Test**: `moon run parity` on this machine produces
`bench/parity/latest.json` and a table; the explained-differences file lists
every non-identical entry.

**Acceptance Scenarios**:
1. **Given** Docker and Trivy are installed, **When** `moon run parity` runs,
   **Then** each reference image is scanned by both tools in offline mode
   against the same vulnerability snapshot date and the diff is written.
2. **Given** a difference class that is a known, accepted divergence (for
   example Trivy's rpm binary-name matching), **When** it is listed in
   `bench/parity/explained.toml`, **Then** it is reported as explained, not
   as a failure.
3. **Given** an unexplained difference, **When** `moon run parity-check` runs,
   **Then** it exits non-zero and names the image, package and class.

### User Story 2 - Live registry benchmark (Priority: P1)

A maintainer measures swivy's registry path (wave 3) against `docker save` +
scan and against Trivy on real images, with cold and warm layer cache.

**Acceptance Scenarios**:
1. **Given** network access, **When** `moon run bench -- --set live` runs, **Then**
   wall, CPU, peak RSS and bytes downloaded are recorded for swivy registry,
   swivy `--from docker`, and Trivy, cold and warm, and `bench/baseline.json`
   gains a `live` section.
2. **Given** the wave 3 spec's SC-001 (3x over the wave 2 baseline), **When**
   the live results are compared, **Then** the report states pass or fail
   per image with the measured ratio.

### User Story 3 - Versioned release binaries (Priority: P2)

A user downloads a static swivy binary for their platform and `swivy --version`
prints the version and git commit.

**Acceptance Scenarios**:
1. **Given** `moon run release`, **When** it runs, **Then** static binaries for
   linux/x86_64, linux/aarch64 and macos/aarch64 are produced under
   `dist/` with SHA-256 sums, built with `-Doptimize=ReleaseFast`.
2. **Given** any binary, **When** `swivy --version` runs, **Then** it prints
   `swivy <semver> (<short sha>)` sourced from `build.zig.zon` and git.

### User Story 4 - CI runs again (Priority: P2)

Every push to `main` runs fmt, tests and bench-check on GitHub Actions,
including the private corail dependency.

**Acceptance Scenarios**:
1. **Given** a deploy key for `coraild-labs/corail` stored as a repository secret,
   **When** CI runs, **Then** corail is checked out beside swivy at the commit
   pinned in `corail.lock` and the build passes.
2. **Given** corail's pinned commit changes, **When** `corail.lock` is not
   updated, **Then** CI fails with a message naming the mismatch.

### Edge Cases
- Trivy DB and swivy's OSV snapshot differ in date: pin both to a snapshot
  recorded in the parity report and treat findings newer than the older
  snapshot as explained.
- Images whose tags move: the parity set pins digests.
- Registry rate limits: the live set is small and retries use wave 1's
  backoff.
- macOS cross-compilation cannot run tests here; the release step builds
  only.

## Requirements *(mandatory)*

- **FR-001**: A `parity` tool MUST scan each pinned reference image with swivy
  and Trivy and diff inventories (name, version, ecosystem) and finding ids
  (after alias normalisation), classifying every difference.
- **FR-002**: Differences MUST be matched against `bench/parity/explained.toml`
  entries (image glob, package glob, class, reason); unexplained ones fail
  `moon run parity-check`.
- **FR-003**: The parity report MUST record swivy and Trivy versions, DB
  snapshot dates, image digests and the host.
- **FR-004**: `bench/images.json` MUST gain a `live` set of pinned digests and
  the bench tool MUST support swivy's registry path as a tool variant, cold and
  warm cache.
- **FR-005**: `swivy --version` MUST print the `build.zig.zon` version and the
  git short SHA embedded at build time via a build option.
- **FR-006**: `moon run release` MUST cross-compile static ReleaseFast binaries
  for linux-x86_64, linux-aarch64 and macos-aarch64 into `dist/` with a
  `SHA256SUMS` file.
- **FR-007**: CI MUST check out corail at the commit in `corail.lock` using a
  read-only deploy key secret and run `moon run ci` and `moon run bench-check`.
- **FR-008**: Bugs found by parity or live runs MUST be fixed in this wave
  when they are in swivy's inventory, matching or reporting code, or recorded
  as explained divergences with a reason when they are Trivy-side.

### Key Entities
- **ParityRun**: image digest, tool versions, snapshot dates, per-image
  inventory diff and finding diff, explained/unexplained counts.
- **ExplainedDifference**: image glob, package glob, class, reason.
- **LiveBenchRun**: tool variant (swivy-registry, swivy-docker, trivy), cold/warm,
  wall, cpu, rss, bytes.

## Success Criteria *(mandatory)*
- **SC-001**: Package inventories are identical to Trivy's on all OS-only
  reference images; language images have zero unexplained differences.
- **SC-002**: Finding id sets have zero unexplained differences on the
  reference set at the same snapshot date.
- **SC-003**: swivy's registry path is at least 3x faster than `--from docker`
  and at least 5x faster than Trivy on cold cache over the live set (median).
- **SC-004**: CI is green on `main` with corail checked out from the lock.
- **SC-005**: `moon run release` produces three binaries under 8 MB each.

## Assumptions
- Docker and Trivy are available on the maintainer machine (true here);
  CI runs parity only when a `PARITY=1` variable is set, since it needs
  network and Docker.
- The owner adds the `CORAIL_DEPLOY_KEY` secret; until then CI stays
  disabled and this wave's CI change is verified with `act` or a manual
  run.
