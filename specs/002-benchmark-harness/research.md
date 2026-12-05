# Research: Benchmark Harness

1. **Measuring child resource usage** — Decision: use `std.process.Child` with
   `request_resource_usage_statistics = true` and read `resource_usage_statistics`
   (rusage on Linux: user/sys time, max RSS). Wall time from `std.Io.Clock`
   monotonic before spawn and after wait. Alternatives: `/usr/bin/time -v`
   parsing (rejected: external dependency, locale-sensitive output).
2. **Statistic** — median of N=5 by default; report min/max. Rationale: robust
   to a single noisy iteration on CI runners.
3. **Trivy invocation** — `trivy image --input <tar> --offline-scan
   --skip-db-update --format json`, DB pre-downloaded outside timing. Absent
   binary → columns "n/a".
4. **Stage timings in swivy** — stamps taken in `scanImageTar` at stage
   boundaries (manifest read, layer scan, merge+inventory, OSV match) plus
   report writing in `main.zig`. `Timings` lives on `ScanResult`; `--timings`
   prints to stderr and adds a `timings` object to JSON.
5. **Budget file** — `{ "tolerance": 0.15, "images": { "<name>": { "wall_ms":
   N, "max_rss_kb": N } } }`; check mode compares medians, exits 1 listing
   violations. Improvements update ceilings in the same commit.
6. **Profiling** — `-Dprofile` sets ReleaseFast with frame pointers and
   symbols kept so `perf record` resolves swivy frames.
