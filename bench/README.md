# bench — z2 benchmark harness

Reproducible wall-time, CPU-time and peak-RSS measurements of z2 (and Trivy,
when installed) over a manifest of `docker save` tarballs, plus a budget check
that CI runs on every pull request. Spec: `specs/002-benchmark-harness/`.

## Quick start

```sh
just bench                          # ReleaseFast build, ci set, 5 iterations
just bench -- --set local           # large images (fetch them first, see below)
just bench -- --iterations 10 --timings
just bench-check                    # what CI runs: ci set, 3 iterations, budget gate
zig build bench -- --help           # all options
```

`just bench` builds z2 and the harness in ReleaseFast and runs
`zig-out/bin/bench`. Without `-Doptimize=ReleaseFast` you measure a Debug z2,
which is meaningless for budgets.

## What is measured

For each image in the chosen set and each tool, the harness spawns the tool
`--iterations` times (default 5) as a child process:

| tool  | command                                                                                |
|-------|----------------------------------------------------------------------------------------|
| z2    | `<z2> scan --tar <path> --format json --offline [--timings]`                           |
| trivy | `trivy image --input <path> --skip-db-update --format json --offline-scan`             |

Per iteration it records:

- `wall_ns`: monotonic `std.Io.Clock` time from spawn to exit.
- `user_ns`, `sys_ns`, `max_rss_kb`: from the child's `rusage`
  (`std.process.Child` with `request_resource_usage_statistics`); `null`
  where the platform does not provide them.
- `findings`: length of the `findings` array in z2's JSON, or the sum of
  `Results[].Vulnerabilities` in Trivy's JSON.
- `timings`: z2's per-stage `timings` object when `--timings` is passed and
  the binary emits it (`manifest_ns`, `layers_ns`, `inventory_ns`, `match_ns`,
  `layer_tasks`, `osv_tasks`, `bytes_extracted`).

Per metric it reports **median** (the gated statistic), min and max. z2 exits 1
when findings exist; the harness treats exit codes 0 and 1 as a successful z2
run. Trivy must exit 0. If `trivy` is not on `PATH`, its rows read `n/a`.

`--offline` is the default: z2 skips OSV.dev and Trivy skips every download,
so timings exclude the network. `--online` lets both tools reach their sources
(Trivy still gets `--skip-db-update`; run `trivy image --download-db-only`
beforehand so the DB fetch is never inside a timed run).

## Options

```
--manifest <path>    image manifest (default: bench/images.json)
--set <name>         set from the manifest to run (default: ci)
--iterations <n>     runs per image and tool (default: 5)
--z2 <path>          z2 binary to measure (default: zig-out/bin/z2)
--offline            z2 --offline, trivy --offline-scan (default)
--online             let both tools reach their vulnerability sources
--timings            pass --timings to z2 and record its stage timings
--json <path>        results file (default: bench/results/latest.json)
--check <budget>     compare z2 medians to budget ceilings; exit 1 on violation
```

## Output

A table on stdout, and a JSON results file (default
`bench/results/latest.json`, git-ignored) with:

```json
{
  "schema": 1,
  "set": "ci", "iterations": 5, "offline": true,
  "host": { "os": "linux", "arch": "x86_64", "cpu_count": 22, "git_sha": "3c70caa" },
  "tools": [ { "name": "z2", "path": "zig-out/bin/z2", "available": true, "version": "unknown" },
             { "name": "trivy", "path": "trivy", "available": true, "version": "Version: 0.67.0" } ],
  "images": [ { "name": "alpine", "path": "testdata/alpine/image.tar", "tools": [
    { "tool": "z2", "available": true,
      "samples": [ { "wall_ns": 1300000, "user_ns": 300000, "sys_ns": 900000,
                     "max_rss_kb": 1292, "findings": 0, "exit_code": 0, "timings": null } ],
      "stats": { "wall_ms": { "median": 1.3, "min": 1.3, "max": 1.4 },
                 "user_ms": {}, "sys_ms": {}, "max_rss_kb": {}, "findings": {},
                 "timings": null } } ] } ]
}
```

Tool versions come from `<tool> --version` (first stdout line); a tool without
`--version` is recorded as `"unknown"`. The git SHA is `git rev-parse --short
HEAD`, best effort.

## Manifest: `bench/images.json`

```json
{ "sets": {
    "ci":    [ { "name": "alpine", "path": "testdata/alpine/image.tar" }, ... ],
    "local": [ { "name": "python-3.12", "ref": "docker.io/library/python:3.12",
                 "path": "bench/cache/python-3.12.tar" }, ... ] } }
```

- `ci`: the six committed fixtures under `testdata/` (alpine, debian, ubuntu,
  ubi9, distroless, whiteout). Small, offline, what CI runs.
- `local`: large public images for developer machines. Fetch them with
  `bench/fetch.sh [--force] [name ...]` (POSIX sh, needs `docker`), which
  pulls each `ref` and `docker save`s it to `bench/cache/<name>.tar`
  (git-ignored). Existing tarballs are kept unless `--force` is given. Keep
  each `local` entry on one line: the script reads them with `sed`/`grep`.
- An image whose tarball is missing is skipped with a warning.

Any other set name works the same way; pick it with `--set`.

## Budget: `bench/budget.json`

```json
{ "tolerance": 0.15,
  "tolerances": { "max_rss_kb": 0.25 },
  "images": { "alpine": { "wall_ms": 500, "max_rss_kb": 200000 }, ... } }
```

`--check <budget>` compares the **z2 median** of each listed metric to
`ceiling * (1 + tolerance)`; `tolerances.<metric>` overrides the global
tolerance for one metric. Every violation is printed with the ceiling, the
tolerated limit, the observed median and the delta over the ceiling, and the
harness exits 1. An image with no budget entry, or a budgeted metric that was
not measured, is a warning, not a failure.

The committed ceilings were derived from the `ReleaseFast` run recorded in
`bench/baseline.json` (5 iterations, offline, 22-CPU dev host): `wall_ms` is
the median plus a 20 ms floor rounded up (25 ms), `max_rss_kb` is 1.5x the
median rounded up. The wall floor absorbs process-spawn noise on CI runners,
which also means it only catches gross regressions on the tiny fixture set;
re-derive the ceilings from a fresh run when the scan gets faster or the
fixture set grows. A deliberate improvement lowers the ceilings in the same
PR.

## CI

`.github/workflows/ci.yml` has a `bench` job (after `test`) that runs
`just bench-check`: a ReleaseFast build, the `ci` set with 3 iterations, and
the budget gate. Trivy is never required in CI. The results JSON is uploaded as
the `bench-results` artifact.

## Profiling

`zig build -Dprofile` (or `just build-profile`) builds z2 in ReleaseFast with
symbols and frame pointers kept, so `perf record -g zig-out/bin/z2 scan ...`
resolves z2 frames:

```sh
just build-profile
perf record -g --call-graph fp zig-out/bin/z2 scan --tar bench/cache/python-3.12.tar --offline
perf report
```
