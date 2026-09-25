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

### Live set: registry images (spec 007 T006)

A manifest entry with a `ref` and a pinned `digest` (and no `path`) is a
registry image. `just bench-live` (`--set live --iterations 3`) measures each
one with four tool variants instead of the tarball pair. Every z2 variant
scans `<repo>@<digest>` (the tag is dropped: a digest pins the image by
itself, and `docker save`/`trivy image` find a digest-pulled image by
`repo@digest`), gets `--format json --offline --timings`, and exits 0 or 1
like any z2 scan:

| tool               | command                                                                  |
|--------------------|--------------------------------------------------------------------------|
| `z2-registry-cold` | `<z2> scan <repo>@<digest> --no-cache ...` in a cache directory wiped before every iteration |
| `z2-registry-warm` | `<z2> scan <repo>@<digest> ...` (cache enabled) in a directory primed by one untimed run |
| `z2-docker`        | `<z2> scan <repo>@<digest> --from docker --no-cache ...` after an untimed `docker pull` |
| `trivy`            | `trivy image <repo>@<digest> --skip-db-update --format json --offline-scan` on the pulled image |

"Cold" means every cache a scan can touch: the registry variants run with
`XDG_CACHE_HOME`, `XDG_DATA_HOME` and `ZOCKER_ROOT` all pointed at
`bench/cache/live-cache/<image>/<variant>` (git-ignored, removed after the
image), which covers z2's layer-metadata cache (`$XDG_CACHE_HOME/z2/layers`)
and zocker's blob/token/manifest store (`$ZOCKER_ROOT`, else
`$XDG_DATA_HOME/zocker`; z2 resolves it from the same variables through
`zocker.image_store.init`, so an anonymous Docker Hub token cached by one
run lands in that directory and nowhere else). The cold variant additionally passes `--no-cache`
so nothing is written either; the warm variant runs once untimed to fill the
directory, then `--iterations` timed runs against it. The `docker pull`
happens once per image, after the registry variants and before `z2-docker`
and `trivy`, so both measure the scan of an image the daemon already holds.

Besides wall/CPU/RSS, each z2 sample keeps the `timings` object, and
`timings.bytes_downloaded` (compressed layer bytes the registry pull
consumed, summed from zocker's per-layer counters; `null` for the docker
and tarball variants, which download nothing) is recorded from z2's
`--timings` output (spec 007 T007, `docs/report-schema.md`). The table
prints it as `downloaded N bytes` next to `extracted`.

To see where a registry scan spends its time, run z2 with `ZOCKER_TRACE=1`:
zocker's pull marks (DNS/connects, token, manifest, per-layer stream
begin/done) are printed on stderr with microsecond timestamps, exactly as
`zocker pull` prints them. z2 installs zocker's connection policy
(`zocker.netpolicy`) on the HTTP client it hands to `pullStream`: without
it Zig's `HostName.connect` races one `connect()` per resolved address (16
on Docker Hub) and the cancelled losers spin the thread pool — the first
live run of this benchmark measured a cold alpine pull at 8-13 s and 24 s
of CPU that way (spec 007 T007), 1.5 s and 0.1 s with the policy.

Registry images need the network, so they run only when `--set` names their
set explicitly, and never with `--check`: `bench-check` and CI run the `ci`
set and cannot reach them. The pinned digests are the multi-arch index
digests of `alpine:3.20`, `debian:12-slim`, `python:3.12-slim`, `node:20-slim`
and `golang:1.22`, resolved on 2026-09-25; re-pin with
`docker manifest inspect <ref>` (or the Docker Hub tags API when the pull
rate limit bites) and keep them in step with `bench/parity/images.json`.

### Live results (spec 007 T007, 2026-09-25)

`just bench-live` on this host (22 CPUs, Docker Hub over a residential
uplink, 3 iterations, medians; `bench/baseline.json` keeps the full report
under `live`). The registry path pulls every byte of the image from Docker
Hub inside the timed run; `z2-docker` and `trivy` scan an image the daemon
already holds, so they never touch the network.

| image | z2-registry-cold | z2-registry-warm | z2-docker | trivy | downloaded | docker/cold (SC-001 >= 3x) | trivy/cold (SC-003 >= 5x) |
|-------|-----------------:|-----------------:|----------:|------:|-----------:|------------:|-----------:|
| alpine-3.20 | 1781 ms | 1532 ms | 61 ms | 56 ms | 3.6 MB | 0.03x FAIL | 0.03x FAIL |
| debian-12-slim | 2407 ms | 2560 ms | 378 ms | 70 ms | 28.2 MB | 0.16x FAIL | 0.03x FAIL |
| python-3.12-slim | 2794 ms | 2732 ms | 564 ms | 79 ms | 43.2 MB | 0.20x FAIL | 0.03x FAIL |
| node-20-slim | 3727 ms | 3894 ms | 934 ms | 97 ms | 71.4 MB | 0.25x FAIL | 0.03x FAIL |
| golang-1.22 | 10347 ms | 10377 ms | 3511 ms | 618 ms | 298.6 MB | 0.34x FAIL | 0.06x FAIL |

Both success criteria **fail** on every image: the registry path is
network-bound (0.5-1 s of token/index/manifest round trips plus the layer
downloads at roughly 20-30 MB/s on this link) and is being compared with
scans that start from bytes already on the local disk. On the same host
`zocker pull alpine:3.20` takes 1.67 s, so z2's registry path now runs at
zocker's own speed; a like-for-like "cold" comparison would have to charge
`docker pull` (and Trivy's own registry fetch) to the other side, which
this harness does not measure. Two things the run also shows:

- The first live run measured 8-13 s and 22-30 s of CPU per registry scan
  (`bench/baseline.json` history: alpine cold 8085 ms, user 22.9 s). z2 was
  handing zocker a plain `std.Io` — see "Diagnosing the registry path"
  above — and resolved the manifest twice (a probe `Session` before
  `pullStream`, ~1 s of serial round trips). Both are fixed in
  `src/main.zig`; the numbers above are the second run.
- `z2-registry-warm` equals cold: z2 runs `pullStream` with
  `persist_blobs = false` (no blob on disk, spec 003), so a warm layer cache
  skips only the extraction CPU while every byte is downloaded again
  (`downloaded` is identical). Skipping the fetch on a cache hit needs a
  zocker API to say "do not fetch layer N" (see `RegistrySinkCtx.make`).
  The table above also predates `zocker.image_store.init` in `src/main.zig`
  (review of T007): until then z2 left zocker's store root at its
  compile-time default `/var/lib/zocker`, unwritable rootless, so no run
  ever read or wrote the anonymous Hub token cache and the per-variant
  `ZOCKER_ROOT` above never reached zocker. With the fix a second alpine
  scan against the same `ZOCKER_ROOT` logs `pull: token cache hit`
  (`ZOCKER_TRACE=1`) and saves ~35 ms (1588 -> 1553 ms), inside the noise of
  the table; a full re-measurement was not possible the same day because
  Docker Hub's anonymous pull limit answered the 29th pull of the run with
  `RateLimited` (which z2 reports as a hard scan failure and the harness
  as an aborted run with no report).

Two asymmetries in the comparison itself, both measured on this host so
the ratios above can be read for what they are:

- Every z2 row runs `--offline`, i.e. inventory only — no vulnerability
  matching (`findings` reads 0) — while `trivy --offline-scan` still
  matches against its local DB. Re-run with the parity database
  (`just bench -- --set live --iterations 3 --db-dir bench/parity/db`)
  z2 matches too (findings 0/40/35/56/132 packages) and the cold medians
  are 1515, 2302, 2853, 3848 and 10992 ms for the five images: within run
  noise of the table, so the pull dominates and the verdicts do not move
  (docker/cold 0.04-0.33x, trivy/cold 0.02-0.06x).
- The `trivy` row scans with a warm analysis cache (`~/.cache/trivy`'s
  per-layer results, filled by the parity run and by its own first
  iteration; the harness does not clear it). After `trivy clean
  --scan-cache` the same command takes 141 ms on alpine (56 ms cached) and
  4919 ms on golang (607 ms cached). Against a cold-cache Trivy the golang
  ratio would read 0.48x rather than 0.06x — still a fail — and z2's
  `--from docker` scan of the same image (3511 ms, `--no-cache`) is 1.4x
  faster than Trivy's cold-cache scan. Clearing Trivy's scan cache before
  each timed live iteration is a harness follow-up; the committed table
  keeps the warm-cache numbers because the ratios were recorded that way.

## Options

```
--manifest <path>    image manifest (default: bench/images.json)
--set <name>         set from the manifest to run (default: ci); registry
                     images (live) run only when named explicitly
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
  "schema": 2,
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
HEAD`, best effort. Schema 2: a registry image has `"path": null` and
`"ref": "<repo>@<digest>"`, its `tools` are the four live variants, and
`timings` may carry `bytes_downloaded`.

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
- `live`: registry images pinned by digest (`{ "name", "ref", "digest" }`,
  no `path`), see "Live set" above. `just bench-live` runs it.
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
