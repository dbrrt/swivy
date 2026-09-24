# Tasks: Benchmark Harness and Performance Budgets

## Phase 1: Setup
- [ ] T001 Create `bench/` with `README.md`, `.gitignore` entries for `bench/cache/` and `bench/results/`.

## Phase 2: Foundational
- [ ] T002 Add `Timings` struct and `Options.timings` to `src/scanner.zig`; stamp stage boundaries with `std.Io.Clock` monotonic time; record layer task count, OSV task count, bytes extracted.

## Phase 3: US1 Compare z2 and Trivy (P1)
- [ ] T003 [US1] Implement `bench/main.zig`: parse `bench/images.json`, run z2 (and Trivy if on PATH) N iterations, capture wall/user/sys/maxrss/finding count, compute median/min/max.
- [ ] T004 [P] [US1] Write `bench/images.json` (ci subset = testdata fixtures; local = large images) and `bench/fetch.sh`.
- [ ] T005 [US1] Table and JSON output with tool versions, cpu count, git SHA; `--offline` passthrough.
- [ ] T006 [US1] `zig build bench` step in `build.zig`; `just bench` in `justfile`.

## Phase 4: US2 Per-stage timings (P1)
- [ ] T007 [US2] `--timings` flag in `src/main.zig`; stderr stage breakdown.
- [ ] T008 [US2] `timings` object in JSON report (`src/report.zig`).
- [ ] T009 [P] [US2] Tests: `Timings` accounting unit test; JSON report includes `timings` when enabled and omits it otherwise.

## Phase 5: US3 CI regression gate (P2)
- [ ] T010 [US3] `bench/budget.json` schema + `--check` mode in `bench/main.zig` comparing medians to ceilings×(1+tolerance); exit 1 with violation list.
- [ ] T011 [US3] `just bench-check`; CI job in `.github/workflows/ci.yml` running it on fixtures in ReleaseFast.
- [ ] T012 [US3] Record `bench/baseline.json` from a real run over the fixtures.

## Phase 6: US4 Profiling (P3)
- [ ] T013 [US4] `-Dprofile` option in `build.zig` (ReleaseFast, keep symbols/frame pointers).
- [ ] T014 [US4] Per-stage allocation bytes in `Timings` via a counting allocator wrapper when `--timings` is set.

## Phase 7: Polish
- [ ] T015 `zig fmt`, `zig build test`, update `specs/ROADMAP.md`.
