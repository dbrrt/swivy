# bench — swivy benchmark harness

Reproducible wall-time, CPU-time and peak-RSS measurements of swivy (and Trivy,
when installed) over a manifest of `docker save` tarballs, plus a budget check
that CI runs on every pull request. Spec: `specs/002-benchmark-harness/`.

## Quick start

```sh
moon run bench                          # ReleaseFast build, ci set, 5 iterations
moon run bench -- --set local              # large images (fetch them first, see below)
moon run bench -- --iterations 10 --timings
moon run bench-check                    # what CI runs: ci set, 3 iterations, budget gate
zig build bench -- --help           # all options
```

`moon run bench` builds swivy and the harness in ReleaseFast and runs
`zig-out/bin/bench`. Without `-Doptimize=ReleaseFast` you measure a Debug swivy,
which is meaningless for budgets.

## What is measured

For each image in the chosen set and each tool, the harness spawns the tool
`--iterations` times (default 5) as a child process:

| tool  | command                                                                                |
|-------|----------------------------------------------------------------------------------------|
| swivy    | `<swivy> scan --tar <path> --format json --offline [--timings]`                           |
| trivy | `trivy image --input <path> --skip-db-update --format json --offline-scan`             |

Per iteration it records:

- `wall_ns`: monotonic `std.Io.Clock` time from spawn to exit.
- `user_ns`, `sys_ns`, `max_rss_kb`: from the child's `rusage`
  (`std.process.Child` with `request_resource_usage_statistics`); `null`
  where the platform does not provide them.
- `findings`: length of the `findings` array in swivy's JSON, or the sum of
  `Results[].Vulnerabilities` in Trivy's JSON.
- `timings`: swivy's per-stage `timings` object when `--timings` is passed and
  the binary emits it (`manifest_ns`, `layers_ns`, `inventory_ns`, `match_ns`,
  `layer_tasks`, `osv_tasks`, `bytes_extracted`).

Per metric it reports **median** (the gated statistic), min and max. swivy exits 1
when findings exist; the harness treats exit codes 0 and 1 as a successful swivy
run. Trivy must exit 0. If `trivy` is not on `PATH`, its rows read `n/a`.

`--offline` is the default: swivy skips OSV.dev and Trivy skips every download,
so timings exclude the network. `--online` lets both tools reach their sources
(Trivy still gets `--skip-db-update`; run `trivy image --download-db-only`
beforehand so the DB fetch is never inside a timed run).

### Live set: registry images (spec 007 T006, like-for-like since 008 T011)

A manifest entry with a `ref` and a pinned `digest` (and no `path`) is a
registry image. `moon run bench-live` (`--set live --iterations 3 --db-dir
bench/parity/db`; extra harness args go after `--`) measures each one with five tool
variants instead of the tarball pair, and every variant starts from "the
image is not on this host", so the registry pull that swivy does inside its
scan is charged to the docker/Trivy side as well. Every variant scans
`<repo>@<digest>` (the tag is dropped: a digest pins the image by itself,
and `docker save`/`trivy image` find a digest-pulled image by
`repo@digest`); every swivy row gets `--format json --timings` plus the same
vulnerability source (`--db-only --db-dir <dir>` with `--db-dir`, else
`--offline`), so with the parity database swivy matches the way Trivy
matches against its DB, and exits 0 or 1 like any swivy scan:

| tool                    | untimed, before each iteration                  | timed (one measurement)                                                              |
|-------------------------|-------------------------------------------------|--------------------------------------------------------------------------------------|
| `swivy-registry-cold`      | wipe the cache directory                        | `<swivy> scan <repo>@<digest> --no-cache ...`                                           |
| `swivy-registry-warm`      | (one untimed priming run before the iterations) | `<swivy> scan <repo>@<digest> ...` (cache enabled)                                      |
| `docker-pull+swivy-docker` | `docker rmi <repo>@<digest>`                    | `docker pull <repo>@<digest>` + `<swivy> scan <repo>@<digest> --from docker --no-cache ...` |
| `docker-pull+trivy`     | `docker rmi`, `trivy clean --scan-cache`        | `docker pull <repo>@<digest>` + `trivy image <repo>@<digest> --skip-db-update --format json --offline-scan` |
| `trivy-warm-pull`       | `trivy clean --scan-cache`                      | `trivy image ...` on the image the last pull left in the daemon                      |

"Cold" means every cache a scan can touch: the registry variants run with
`XDG_CACHE_HOME`, `XDG_DATA_HOME` and `CORAIL_ROOT` all pointed at
`bench/cache/live-cache/<image>/<variant>` (git-ignored, removed after the
image), which covers swivy's layer-metadata cache (`$XDG_CACHE_HOME/swivy/layers`)
and corail's blob/token/manifest store (`$CORAIL_ROOT`, else
`$XDG_DATA_HOME/corail`; swivy resolves it from the same variables through
`corail.image_store.init`, so an anonymous Docker Hub token cached by one
run lands in that directory and nowhere else). The cold variant
additionally passes `--no-cache` so nothing is written either; the warm
variant runs once untimed to fill the directory, then `--iterations` timed
runs against it.

The two `docker-pull+…` variants time `docker pull` and the scan as one
measurement: the wall clock runs from before the pull's spawn to after the
scan's exit, `pull_ns` keeps the pull alone (the table prints `docker pull
N ms, scan M ms`), `user_ns`/`sys_ns` sum both children (the pull's bytes
move inside dockerd, whose CPU no child rusage can see) and `max_rss_kb`
is the larger of the two. `docker rmi` of a digest reference deletes the
image and its layers when nothing else names them; if another tag still
does, the harness logs that the next pull is not cold. After the last
variant the image is removed again so the next image's pull cannot reuse
a layer this run fetched. `trivy clean --scan-cache` drops Trivy's
per-layer analysis results (`~/.cache/trivy/fanal`), which otherwise make
a second `trivy image` of the same image a cache replay (wave 7 measured
56 ms cached vs 141 ms cold on alpine, 607 ms vs 4919 ms on golang);
Trivy's vulnerability DB is left alone (`--skip-db-update`).

Besides wall/CPU/RSS, each swivy sample keeps the `timings` object, and
`timings.bytes_downloaded` (compressed layer bytes the registry pull
consumed, summed from corail's per-layer counters; `null` for the docker
and tarball variants, which download nothing) is recorded from swivy's
`--timings` output (spec 007 T007, `docs/report-schema.md`). The table
prints it as `downloaded N bytes` next to `extracted`.

After the table the harness prints the **live summary** and stores it as
`live` in the results JSON: per image the medians of the five variants,
the pull alone, `bytes_downloaded`, and the ratios `other side / swivy` (so
`>= 1` means swivy is faster) with their verdicts: `docker-pull+swivy-docker /
swivy-registry-cold` against wave 3 SC-001 (`>= 3x`), `docker-pull+trivy /
swivy-registry-cold` against wave 7 SC-003 (`>= 5x`), the same two ratios
over `swivy-registry-warm`, and `trivy-warm-pull / swivy-registry-cold` (the
"image already on disk" comparison wave 7 printed, now with Trivy's
analysis cache cleared). The summary line gives the pass count and the
median ratio over the images that have one.

A failed iteration (Docker Hub answering `RateLimited`, a pull error, a
child that exits with an unexpected code or prints no JSON) no longer
aborts the run: the tool row is marked `FAILED` with the reason (last line
of the child's stderr), keeps the samples taken before it, the image is
marked `failed`, the remaining variants and images still run, the report
is written, and the harness exits 1 at the end so a script notices. A
ratio whose operand is missing prints `n/a` and counts as neither pass
nor fail.

`--mirror <host>` rewrites the registry host of every live ref
(`docker.io/library/alpine@sha256:…` becomes
`mirror.gcr.io/library/alpine@sha256:…`) for the swivy and the docker/Trivy
side alike. A pull-through cache serves the same content-addressed
manifest and layers under the same digest, so the comparison stays
like-for-like while Docker Hub's anonymous pull limit (100 pulls per hour
per IP, `ratelimit-remaining` on any manifest response) is exhausted;
what changes is the link to the mirror, so the absolute numbers are not
comparable with a Hub run. `moon run bench-live -- --mirror mirror.gcr.io`.

To see where a registry scan spends its time, run swivy with `CORAIL_TRACE=1`:
corail's pull marks (DNS/connects, token, manifest, per-layer stream
begin/done) are printed on stderr with microsecond timestamps, exactly as
`corail pull` prints them. swivy installs corail's connection policy
(`corail.netpolicy`) on the HTTP client it hands to `pullStream`: without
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

### Persisted cache across CI runs (`--persist-cache`)

The live set's `swivy-registry-warm` variant primes its own cache with an
untimed run before every invocation, so on its own it only shows a within-
process cache hit, never whether a cache a *separate, earlier* process
left behind is actually reused — which is the real question for a CI
pipeline that persists `swivy`'s layer-metadata cache (`$XDG_CACHE_HOME/swivy/
layers`) and corail's blob/token/manifest store (`$CORAIL_ROOT`) in its own
cache mechanism between pipeline runs.

`--persist-cache <dir>` points each image's `swivy-registry-cold`/
`swivy-registry-warm` cache at `<dir>/<image>` instead of a scratch directory
deleted at the end of the run, and (only when this flag is given) skips
`swivy-registry-warm`'s own self-priming step, so the numbers reflect exactly
what was actually left on disk, not what this invocation manufactured:

```sh
moon run bench-live -- --mirror mirror.gcr.io --persist-cache /var/cache/swivy-bench
moon run bench-live -- --mirror mirror.gcr.io --persist-cache /var/cache/swivy-bench  # a second, later run
```

Run 1 (2026-09-27) started from an empty `/tmp/swivy-persist-cache`; run 2
pointed at the same, now-populated directory, simulating two separate CI
pipeline runs sharing a persisted cache:

| image | warm, run 1 (median) | warm, run 2 (median) | bytes downloaded, run 2 |
|-------|----------------------:|----------------------:|------------------------:|
| alpine-3.20 | 233 ms | 260 ms | 0 |
| debian-12-slim | 265 ms | 231 ms | 0 |
| python-3.12-slim | 245 ms | 233 ms | 0 |
| node-20-slim | 551 ms | 235 ms | 0 |
| golang-1.22 | 275 ms | 264 ms | 0 |

Every image in run 2 downloads **zero bytes** — the cache a wholly
separate process invocation left behind is reused exactly the way an
in-run "warm" measurement always was, proving the mechanism actually
works across process boundaries (not just within one benchmark run,
where that could plausibly be an artifact of shared OS page cache or a
still-warm DNS/TLS session). `swivy-registry-cold` (always `--no-cache` by
design) is unaffected in both runs, as expected — it exists specifically
to measure the no-cache-at-all case regardless of what's on disk.

Since the layer-metadata cache has no expiry of its own (a changed layer
gets a new digest automatically, but nothing ever removes an *old* one —
see `layercache.zig`'s module doc comment), a pipeline that persists this
directory across runs should also run `swivy cache gc --max-size-mb <n>`
(see `docs/site/src/reference/cli.md`) periodically to keep it bounded.

### Live results (spec 008 T011, 2026-09-25)

`moon run bench-live -- --mirror mirror.gcr.io` on this host (22 CPUs, residential
uplink, 3 iterations, medians, swivy matching against `bench/parity/db`;
`bench/baseline.json` keeps the full report under `live`, with the wave 7
run under `live.wave7`). Every variant starts without the image on the
host, so both sides pay for the same bytes: swivy inside its scan, the other
side as `docker pull`. Docker Hub's anonymous limit (100 pulls per hour)
was exhausted by the day's parity and bench runs, so both sides pulled
through `mirror.gcr.io` (same digests); the absolute numbers are therefore
not comparable with the wave 7 Hub run, only the ratios are.

| image | swivy-registry-cold | swivy-registry-warm | docker-pull+swivy-docker (pull / scan) | docker-pull+trivy (pull / scan) | trivy-warm-pull | downloaded | docker/cold (SC-001 >= 3x) | trivy/cold (SC-003 >= 5x) | docker/warm | trivy/warm |
|-------|-----------------:|-----------------:|------------------------------------:|--------------------------------:|----------------:|-----------:|------------:|-----------:|-----------:|-----------:|
| alpine-3.20 | 977 ms | 397 ms | 1737 ms (1665 / 72) | 1727 ms (1598 / 137) | 155 ms | 3.6 MB | 1.78x FAIL | 1.77x FAIL | 4.37x | 4.35x |
| debian-12-slim | 2966 ms | 325 ms | 4125 ms (3693 / 432) | 4180 ms (3566 / 614) | 600 ms | 28.2 MB | 1.39x FAIL | 1.41x FAIL | 12.71x | 12.88x |
| python-3.12-slim | 3739 ms | 343 ms | 3243 ms (2516 / 715) | 3359 ms (2516 / 876) | 854 ms | 43.2 MB | 0.87x FAIL | 0.90x FAIL | 9.45x | 9.79x |
| node-20-slim | 4976 ms | 315 ms | 6362 ms (5372 / 1015) | 6695 ms (5375 / 1320) | 1275 ms | 71.4 MB | 1.28x FAIL | 1.35x FAIL | 20.20x | 21.26x |
| golang-1.22 | 15383 ms | 321 ms | 20334 ms (16543 / 3763) | 21715 ms (17221 / 4494) | 4537 ms | 298.6 MB | 1.32x FAIL | 1.41x FAIL | 63.33x | 67.63x |

**Verdict: wave 3 SC-001 and wave 7 SC-003 both fail on every image**
(SC-001 0/5, median docker/cold 1.32x against 3x; SC-003 0/5, median
trivy/cold 1.41x against 5x). Like-for-like, swivy's registry path is
faster than pull-then-scan on four images and slower on python, never by
the required factor. What the numbers say:

- Both sides are bound by the same download. swivy's cold scan takes about
  as long as `docker pull` alone (alpine 977 vs 1665 ms, debian 2966 vs
  3693, python 3739 vs 2516, node 4976 vs 5372, golang 15383 vs 16543:
  roughly 20 MB/s for golang on either side), and `timings.layers_ns` is
  95-99% of swivy's wall time. swivy's advantage is that its extraction and
  inventory overlap the download, so the whole scan-after-pull (72 ms to
  3.8 s for swivy, 137 ms to 4.5 s for Trivy) disappears; a 3x or 5x gap
  would need swivy to move the same bytes 3-5x faster than the daemon over
  the same link, which no scanner can do. The two criteria were written
  before wave 7 showed the pull dominating, and measure the link, not
  the scanner.
- Run to run the pull is noisy (python's docker pull spread 2.3-2.9 s,
  swivy's 3.6-3.9 s; debian's swivy cold max was 5.6 s), so single-image
  ratios move by tens of percent between runs; the medians above come
  from the second full run (the first, discarded, had warm docker pulls:
  see below).
- Warm, swivy is 4-68x faster than either pull-then-scan: with a primed
  cache `swivy-registry-warm` downloads 0 bytes (`downloaded 0 bytes`: the
  layer cache now skips the fetch, the per-layer skip tracked as wave 8
  T010) and spends ~300 ms on the manifest round trips and the
  cache read, independent of image size.
- Scan-only, image on disk, both caches cold: `trivy-warm-pull` (analysis
  cache cleared) against swivy's `--from docker` half is 155 vs 72 ms on
  alpine, 600 vs 432 debian, 854 vs 715 python, 1275 vs 1015 node,
  4537 vs 3763 golang: swivy 1.2-2.2x faster, with 3-6x less CPU
  (user+sys 69 ms-1.0 s vs 216 ms-6.0 s; on the docker path the
  decompression happens inside dockerd's `docker save` for swivy, so its
  share shows up as `sys_ms`). Wave 7's "trivy 56 ms" rows were
  replays of Trivy's analysis cache.
- `findings` are not one-to-one (debian 40 vs 226, golang 132 vs 8675):
  Trivy counts one row per vulnerability per package occurrence,
  including unfixed ones, and reports findings for every Go binary in
  the image; `bench/parity/` is where the two are reconciled.

Two harness lessons from this run, both fixed in `bench/main.zig`:
`docker rmi <repo>@<digest>` only untags that reference, and the image
survived under wave 7's `docker.io/library/<repo>@<digest>` references
(and the mirror's own re-serialised index digest), so the first full run
measured 0.5 s "pulls" of a 300 MB image; the harness now untags every
reference that carries the digest, whichever registry it came from, and
warns when a real tag still pins the image. Harness options go after `--`
(`moon run bench-live -- --mirror mirror.gcr.io`).

## Options

```
--manifest <path>    image manifest (default: bench/images.json)
--set <name>         set from the manifest to run (default: ci); registry
                     images (live) run only when named explicitly
--iterations <n>     runs per image and tool (default: 5)
--swivy <path>          swivy binary to measure (default: zig-out/bin/swivy)
--offline            swivy --offline, trivy --offline-scan (default)
--online             let both tools reach their vulnerability sources
--persist-cache <dir> live set: keep each image's swivy-registry-cold/warm
                     cache under <dir>/<image> across separate invocations
                     instead of a scratch dir wiped at the end of the run
                     (see "Persisted cache across CI runs" above)
--timings            pass --timings to swivy and record its stage timings
--json <path>        results file (default: bench/results/latest.json)
--check <budget>     compare swivy medians to budget ceilings; exit 1 on violation
--db-dir <dir>       measure swivy with `--db-only --db-dir <dir>` instead of --offline
--mirror <host>      live set: pull every registry image from this host (same digest)
```

## Output

A table on stdout, and a JSON results file (default
`bench/results/latest.json`, git-ignored) with:

```json
{
  "schema": 3,
  "set": "ci", "iterations": 5, "offline": true, "db_dir": null, "mirror": null,
  "host": { "os": "linux", "arch": "x86_64", "cpu_count": 22, "git_sha": "3c70caa" },
  "tools": [ { "name": "swivy", "path": "zig-out/bin/swivy", "available": true, "version": "unknown" },
             { "name": "trivy", "path": "trivy", "available": true, "version": "Version: 0.67.0" } ],
  "images": [ { "name": "alpine", "path": "testdata/alpine/image.tar", "tools": [
    { "tool": "swivy", "available": true,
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
`"ref": "<repo>@<digest>"`, its `tools` are the live variants, and
`timings` may carry `bytes_downloaded`. Schema 3 (spec 008 T011): the
report carries `db_dir` and `mirror`; a `docker-pull+…` sample has
`pull_ns` and its stats `pull_ms`/`scan_ms`; a tool that failed has
`"failed": true` and `failure` (the reason) with the samples taken before
it, and its image `"failed": true`; a live set adds `live` with
`per_image[]` (medians, pull, ratios, `sc001_pass`/`sc003_pass`) and
`summary` (counts and median ratios).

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
  no `path`), see "Live set" above. `moon run bench-live` runs it.
- An image whose tarball is missing is skipped with a warning.

Any other set name works the same way; pick it with `--set`.

## Budget: `bench/budget.json`

```json
{ "tolerance": 0.15,
  "tolerances": { "max_rss_kb": 0.25 },
  "images": { "alpine": { "wall_ms": 500, "max_rss_kb": 200000 }, ... } }
```

`--check <budget>` compares the **swivy median** of each listed metric to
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
`moon run bench-check`: a ReleaseFast build, the `ci` set with 3 iterations, and
the budget gate. Trivy is never required in CI. The results JSON is uploaded as
the `bench-results` artifact.

## Profiling

`zig build -Dprofile` (or `moon run build-profile`) builds swivy in ReleaseFast with
symbols and frame pointers kept, so `perf record -g zig-out/bin/swivy scan ...`
resolves swivy frames:

```sh
moon run build-profile
perf record -g --call-graph fp zig-out/bin/swivy scan --tar bench/cache/python-3.12.tar --offline
perf report
```
