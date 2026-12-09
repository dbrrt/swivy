# Feature Specification: Benchmark Harness and Performance Budgets

**Feature Branch**: `002-benchmark-harness`

**Created**: 2026-09-24

**Status**: Draft

**Input**: User description: "Reproducible benchmark harness against trivy with CI perf budgets"

## Context

Performance is swivy's reason to exist (Constitution Principle I). Before the
engine is optimised in waves 003 and 004 there must be a reproducible way to
measure wall time, CPU time and peak memory for swivy and Trivy on the same
images, and a CI gate that fails when a change regresses.

## Clarifications

### Session 2026-09-24

- Q: How many iterations and which statistic gate the budget? → A: 5 iterations by default (`--iterations`), median is the gated statistic; min/max reported for context.
- Q: What noise tolerance applies to budget checks? → A: 15% above the ceiling by default, per-metric overridable in `bench/budget.json`.
- Q: What does CI benchmark against? → A: A `ReleaseFast` swivy build over the committed `testdata/*/image.tar` fixtures only, offline; Trivy is never required in CI.
- Q: How is Trivy detected and invoked? → A: `trivy` on `PATH`; run as `trivy image --input <tar> --offline-scan --skip-db-update --format json`, timed like swivy; absent → "n/a" columns.
- Q: Where does per-stage timing come from? → A: Monotonic `std.Io.Clock` timestamps taken in `scanner.scanImageTar` around each stage, stored in a `Timings` struct on `ScanResult`, only when `Options.timings` is set (zero cost otherwise).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Compare swivy and Trivy on a reference set (Priority: P1)

A maintainer runs one command and gets a table of wall time, CPU time, peak RSS
and finding counts for swivy and Trivy on each reference image.

**Why this priority**: Every later performance claim depends on this.

**Independent Test**: `moon run bench` on a machine with Trivy installed prints a
comparison table and writes a JSON results file.

**Acceptance Scenarios**:

1. **Given** the reference image tarballs are present locally, **When**
   `moon run bench` runs, **Then** each image is scanned N times by both tools and
   median/min/max wall time, user+sys CPU and peak RSS are reported.
2. **Given** Trivy is not installed, **When** `moon run bench` runs, **Then** only
   swivy is measured and the Trivy columns read "n/a".
3. **Given** the network is disabled, **When** `moon run bench -- --offline` runs,
   **Then** both tools run in their offline modes so timings exclude network.

---

### User Story 2 - Per-stage timing inside swivy (Priority: P1)

A maintainer sees how long acquire, extract, inventory, match and report took,
and how many tasks ran concurrently, to know what to optimise next.

**Independent Test**: `swivy scan --tar x.tar --timings` prints a stage breakdown
on stderr.

**Acceptance Scenarios**:

1. **Given** `--timings`, **When** a scan completes, **Then** stderr shows each
   stage's wall time, the number of concurrent tasks and bytes processed.
2. **Given** `--format json --timings`, **When** a scan completes, **Then** the
   JSON report includes a `timings` object with the same data.

---

### User Story 3 - CI regression gate (Priority: P2)

A pull request that makes the scan slower or heavier than the budget fails CI
with a message naming the metric and the delta.

**Independent Test**: Lower the budget artificially and confirm CI fails.

**Acceptance Scenarios**:

1. **Given** a checked-in budget file, **When** CI runs the benchmark on the
   fixture set, **Then** any metric exceeding budget by more than the noise
   tolerance fails the job.
2. **Given** a deliberate improvement, **When** the maintainer updates the
   budget file in the same PR, **Then** CI passes and the new budget is recorded.

---

### User Story 4 - Profiling hooks (Priority: P3)

A maintainer can produce a CPU profile and allocation counts for a scan.

**Acceptance Scenarios**:

1. **Given** a `ReleaseFast` build with `-Dprofile`, **When** a scan runs,
   **Then** `perf record` yields symbolised frames for swivy functions.
2. **Given** `--timings`, **When** a scan runs, **Then** per-stage allocation
   bytes are reported.

### Edge Cases

- Noisy CI runners: budgets compare against a tolerance band, not exact values.
- Large images that do not fit the CI cache: the CI set is a small subset.
- Trivy's own DB download must be excluded from timed runs.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: A `bench/` tool (Zig, built by `zig build bench`) MUST run a
  configurable number of iterations of swivy and, when available, Trivy on each
  image in a manifest file and record wall, user, sys and max RSS.
- **FR-002**: Results MUST be written as JSON with tool versions, host CPU
  count and git SHA, and printed as a table.
- **FR-003**: swivy MUST expose per-stage timings and concurrency counts via
  `--timings`, in both stderr and JSON report forms.
- **FR-004**: A budget file MUST define per-image, per-metric ceilings and a
  tolerance; a `moon run bench-check` target MUST exit non-zero on violation.
- **FR-005**: CI MUST run `moon run bench-check` on the committed fixture subset
  on every pull request.
- **FR-006**: The reference image manifest MUST include at least: alpine,
  debian-slim, ubuntu, ubi9-minimal, distroless, and one large multi-layer image
  (for example a 1 GB+ ML base image) for local runs.
- **FR-007**: Timing instrumentation MUST add no measurable overhead when
  `--timings` is absent.

### Key Entities

- **BenchRun**: tool, image, iteration, wall, user, sys, max RSS, findings.
- **Budget**: image, metric, ceiling, tolerance.
- **StageTiming**: stage name, wall ns, tasks spawned, bytes in, bytes out.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: `moon run bench` produces identical result columns across two runs
  on the same machine with less than 10% median variance.
- **SC-002**: CI benchmark job completes in under 5 minutes.
- **SC-003**: A synthetic 2x slowdown injected in the extract stage is caught by
  `moon run bench-check`.
- **SC-004**: Baseline numbers for the scaffold are recorded in
  `bench/baseline.json` so the gains of waves 003 and 004 are provable.

## Assumptions

- Trivy is installed on developer machines for full comparisons; CI compares
  swivy against its own budget only.
- Reference tarballs are fetched by a script into a git-ignored cache; only the
  small fixture subset is committed.
