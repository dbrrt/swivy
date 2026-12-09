# swivy Constitution

swivy is a container image vulnerability scanner in the spirit of Trivy, built in Zig
with one overriding goal: be dramatically faster than Trivy at equal or better
accuracy by parallelising every stage of the scan and never doing work twice.

## Core Principles

### I. Performance Is the Product
Every stage of the pipeline (acquire, extract, inventory, match, report) MUST be
designed as a streaming, parallel stage from the start. Whole-layer or whole-image
buffering in memory is forbidden except behind an explicit, documented fallback.
Every feature that touches the hot path MUST ship with a benchmark and MUST NOT
regress the CI performance budget. "Fast enough" is decided by measurement
against Trivy on the reference image set, never by intuition.

### II. Structured Concurrency, Exclusive Ownership
Parallelism uses `std.Io` structured concurrency (`Io.Group`, `concurrent` with
`async` fallback). Every concurrent task writes only to a slot it exclusively
owns and allocates from its own arena. Shared mutable state guarded by locks is a
last resort and MUST be justified in the plan. Results are merged by the parent
after `await`, never concurrently. Tasks report failure through their slot; the
parent decides whether a failure is fatal.

### III. Trivy Parity as the Correctness Bar
On the reference image set, swivy's findings MUST be equal to or a superset of
Trivy's for supported ecosystems, with every difference explained in a fixture
note. Package inventories are compared name-by-name and version-by-version.
Accuracy features (OS release detection, whiteouts, version comparison) are
never traded for speed.

### IV. Fixture-Driven, Network-Free Tests (NON-NEGOTIABLE)
Every parser and matcher has unit tests on real-world excerpts. Every pipeline
stage has integration tests on small committed fixture tarballs. `zig build test`
MUST pass offline and in under a minute; any network-dependent verification lives
behind a separate, opt-in build step. Tests are written with or before the code
they cover.

### V. Single Static Binary, Stdlib First
swivy ships as one statically linked binary per target. New dependencies (Zig
packages or C libraries) require an entry in the plan's Complexity Tracking
table explaining why the stdlib cannot do the job. Output formats are stable,
versioned contracts: `table` for humans, `json` (and later `sarif`, `cyclonedx`)
for machines, with errors on stderr and meaningful exit codes.

### VI. Simplicity and Explicit Resource Ownership
Every allocation has one obvious owner; result data lives in the caller's arena,
scratch data in the task's arena. No hidden global state, no background threads
outside `Io.Group`. Prefer a plain function over an abstraction until a second
caller exists.

## Technical Constraints

- Language: Zig 0.16 (`minimum_zig_version` in `build.zig.zon`), `std.Io` APIs.
- Targets: Linux x86_64 and aarch64 first-class; macOS best effort.
- Formatting: `zig fmt` clean (`moon run fmt-check`).
- Vulnerability source of truth: OSV.dev schema. Other feeds map onto it.
- Image inputs: `docker save` tarball, OCI layout directory, direct registry pull.
- Memory: peak RSS during a scan MUST stay bounded by the largest single layer
  entry being processed plus the package inventory, not by image size.
- Threat database: the local vulnerability database MUST be fully parallel in
  every operation. Download, index build, and matching are sharded by ecosystem
  (and by name-hash within an ecosystem) so that N shards use N cores with no
  shared lock. Shards are immutable once built and are read concurrently by all
  scan tasks; updates build new shards and swap them in atomically.

## Development Workflow

- Work is organised in waves. Each wave is one Spec Kit feature under `specs/NNN-*`
  and moves through `/speckit-specify` → `/speckit-clarify` → `/speckit-plan` →
  `/speckit-tasks` → `/speckit-implement`. `specs/ROADMAP.md` fixes wave order and
  dependencies.
- All work lands directly on `main`; no feature branches. The spec directory
  (`.specify/feature.json`) selects the active wave, not the git branch.
- CI gates on every PR: `moon run fmt-check`, `moon run test`, and (once wave 002 lands)
  the benchmark regression check.
- A plan's Constitution Check MUST call out any principle it bends, with the
  justification in Complexity Tracking.

## Governance

This constitution supersedes ad-hoc conventions. Amendments are made by editing
this file in a PR that states the rationale and bumps the version: MAJOR for a
removed or redefined principle, MINOR for a new principle or section, PATCH for
wording. Every plan and code review verifies compliance with Principles I–VI.

**Version**: 1.0.2 | **Ratified**: 2026-09-24 | **Last Amended**: 2026-12-09
