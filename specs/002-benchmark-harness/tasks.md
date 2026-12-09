# Tasks: Benchmark Harness and Performance Budgets

## Phase 1: Setup
- [x] T001 Create `bench/` with `README.md`, `.gitignore` entries for `bench/cache/` and `bench/results/`.

## Phase 2: Foundational
- [x] T002 Add `Timings` struct and `Options.timings` to `src/scanner.zig`; stamp stage boundaries with `std.Io.Clock` monotonic time; record layer task count, OSV task count, bytes extracted.

## Phase 3: US1 Compare swivy and Trivy (P1)
- [x] T003 [US1] Implement `bench/main.zig`: parse `bench/images.json`, run swivy (and Trivy if on PATH) N iterations, capture wall/user/sys/maxrss/finding count, compute median/min/max.
- [x] T004 [P] [US1] Write `bench/images.json` (ci subset = testdata fixtures; local = large images) and `bench/fetch.sh`.
- [x] T005 [US1] Table and JSON output with tool versions, cpu count, git SHA; `--offline` passthrough.
- [x] T006 [US1] `zig build bench` step in `build.zig`; `moon run bench` in `moon.yml`.

## Phase 4: US2 Per-stage timings (P1)
- [x] T007 [US2] `--timings` flag in `src/main.zig`; stderr stage breakdown.
- [x] T008 [US2] `timings` object in JSON report (`src/report.zig`).
- [x] T009 [P] [US2] Tests: `Timings` accounting unit test; JSON report includes `timings` when enabled and omits it otherwise.

## Phase 5: US3 CI regression gate (P2)
- [x] T010 [US3] `bench/budget.json` schema + `--check` mode in `bench/main.zig` comparing medians to ceilings×(1+tolerance); exit 1 with violation list.
- [x] T011 [US3] `moon run bench-check`; CI job in `.github/workflows/ci.yml` running it on fixtures in ReleaseFast.
- [x] T012 [US3] Record `bench/baseline.json` from a real run over the fixtures. (Recorded 2026-09-24: ReleaseFast, 5 iterations, offline, 22-CPU dev host, sha f3d2e0b; swivy medians 1.1-1.6 ms wall / 1.5-2.0 MB RSS. Ceilings in `bench/budget.json`: wall_ms 25 = median+20 ms floor rounded up, max_rss_kb = 1.5x median rounded up.)

## Phase 6: US4 Profiling (P3)
- [x] T013 [US4] `-Dprofile` option in `build.zig` (ReleaseFast, keep symbols/frame pointers).
- [x] T014 [US4] Per-stage allocation bytes in `Timings` via a counting allocator wrapper when `--timings` is set. (Scope: `alloc_bytes` counts the parent result arena only; per-task arenas are not counted, to keep tasks lock-free per Principle II.)

## Phase 7: Polish
- [x] T015 `zig fmt`, `zig build test`, update `specs/ROADMAP.md`.
