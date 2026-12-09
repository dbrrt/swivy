# Implementation Plan: Benchmark Harness and Performance Budgets

**Branch**: `main` (no feature branches) | **Date**: 2026-09-24 | **Spec**: [spec.md](./spec.md)

## Summary

Add a `bench/` Zig tool that times swivy (and Trivy when present) over a manifest
of image tarballs, records wall/user/sys/max-RSS per iteration as JSON plus a
table, and checks medians against `bench/budget.json` with a tolerance. Add
`--timings` to swivy: per-stage monotonic timings and task counts captured inside
`scanner.scanImageTar` behind an `Options.timings` flag, printed to stderr and
emitted in the JSON report. Wire `zig build bench`, `moon run bench`,
`moon run bench-check`, a `-Dprofile` build option, and a CI job that runs
`bench-check` over the committed fixtures in `ReleaseFast`.

## Technical Context

**Language/Version**: Zig 0.16, stdlib only. **Dependencies**: none new; child
processes via `std.process.run`; resource usage via `std.process.Child`'s
`resource_usage_statistics` (fallback: wall only, flagged in output).
**Storage**: JSON files under `bench/` (`images.json`, `budget.json`,
`baseline.json`, `results/*.json` git-ignored). **Testing**: unit tests for
the JSON schemas, statistics (median), budget evaluation, and the `Timings`
accounting; an integration test that runs the bench tool once over
`testdata/alpine/image.tar`. **Target**: Linux x86_64/aarch64. **Performance
goal**: instrumentation is branch-on-a-bool when disabled; bench overhead is
irrelevant to measured child processes. **Constraints**: CI job under 5
minutes; fixtures only in CI. **Scale**: 6 small fixtures in CI; a
git-ignored `bench/cache/` for large local images fetched by `bench/fetch.sh`.

## Constitution Check

- I Performance: PASS, this wave creates the measurement and the CI budget gate.
- II Concurrency: PASS, `Timings` counters are written only by the parent
  between stages, never by concurrent tasks; task counts are known at spawn
  time in the parent.
- III Parity: PASS, findings counts per tool are recorded for later parity work.
- IV Tests: PASS, offline; bench integration test uses committed fixtures.
- V Stdlib/static: PASS. VI Simplicity: PASS, one new executable, one struct.

No violations.

## Project Structure

```text
bench/
├── main.zig          # bench tool: run, stats, table, JSON, --check mode
├── images.json       # manifest: ci subset (testdata/*) + local large images
├── budget.json       # per-image medians ceilings + tolerance
├── baseline.json     # recorded scaffold numbers (SC-004)
├── fetch.sh          # pulls large reference images into bench/cache/ (git-ignored)
└── README.md
src/scanner.zig       # Timings struct, Options.timings, stage stamps
src/report.zig        # timings in JSON; stderr summary helper
src/main.zig          # --timings flag
build.zig             # `bench` step, `-Dprofile`
moon.yml              # bench, bench-check
.github/workflows/ci.yml  # bench-check job (ReleaseFast, fixtures)
```
