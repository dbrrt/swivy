# z2 Roadmap — Waves

z2 is a high-performance, highly parallel Trivy-style image scanner in Zig.
The scaffold (commit `77eaecf`) already does: `docker save` → concurrent layer
scan → apk/dpkg inventory → concurrent OSV.dev `querybatch` → table/json.

Each wave is a Spec Kit feature. Run the Spec Kit skills from the wave's
directory context (`export SPECIFY_FEATURE=<dir>` or let the skills pick it up
from `.specify/feature.json`).

| Wave | Feature | Goal | Depends on |
|------|---------|------|------------|
| 1 | `001-os-detection-layer-semantics` | Correct inventories: OS release detection, whiteouts, rpm databases, OSV pagination | — |
| 2 | `002-benchmark-harness` | Reproducible benchmark vs Trivy, perf budgets in CI, profiling hooks | 001 (reference fixtures) |
| 3 | `003-streaming-registry-acquisition` | Pull straight from registries via the generalized zocker engine, stream tar entries into an in-memory metadata sink, bounded memory, layer cache | 002 (to prove the win), zocker generalization |
| 4 | `004-local-vuln-db` | Fully parallel local threat database: sharded download, index build and matching with no shared lock | 001, 002 |
| 5 | `005-language-ecosystems` | npm, Python, Go binaries, Java, Ruby, Rust analyzers run in parallel with OS analyzers | 001, 003 |
| 6 | `006-reporting-policy` | Severity/fix enrichment, `--severity`, ignore files, SARIF, CycloneDX, exit-code contract | 004 |

## Why this order

1. **Correctness before speed.** Wave 1 closes the known gaps (`TODO`s in
   `src/`) so that later benchmarks compare like with like against Trivy.
2. **Measure before optimising.** Wave 2 establishes the baseline and the CI
   budget that every later wave must respect (Constitution Principle I).
3. **Remove the two big bottlenecks.** Wave 3 removes `docker save` and
   in-memory layer buffering; Wave 4 removes the network round-trip per scan.
4. **Widen coverage, then polish the contract.** Waves 5 and 6 bring parity
   with Trivy's everyday feature set once the engine is fast.

## Status

| Wave | Spec | Clarified | Plan | Tasks | Implemented |
|------|------|-----------|------|-------|-------------|
| 1 | drafted | done | done | done | done (T039 manual Trivy parity check pending: needs Docker + Trivy) |
| 2 | drafted | done | done | done | done (baseline recorded on dev host; `alloc_bytes` counts the parent arena only; CI `bench` job runs once CI is re-enabled after wave 3 zocker dependency note) |
| 3 | drafted | done | done | done | done |
| 4 | drafted | design done (see design.md) | done | done | core engine done (T001-T029: format, 8 version schemes, read path, build pipeline, publish/GC, db update/status/verify/gc/rollback CLI, scanner integration); T030-T033 open (opt-in live-OSV verification, multi-process concurrency test, synthetic-corpus bench validation, 3 of 6 crash-injection fault points still untested) |
| 5 | drafted | done | done | done | done |
| 6 | drafted | done | done | done | done (T001-T016 complete: severity/CVSS/fixed-version/alias/reference enrichment on both match paths, `--severity`/`--ignore-unfixed`/`--ignorefile`/`--exit-code` policy filters, SARIF 2.1.0 and CycloneDX 1.6 writers, `schema_version` 2, `--output`/`--quiet`, table grouped by target and sorted by severity with TTY-only colour, `--timings` policy-filter counts; SC-004 measured on a small local-db fixture — see tasks.md T016 note. Two known gaps from the adversarial verify pass: (1) local-db severity precedence (`db/partition.zig`, wave 4, CVSS-first) still disagrees with the online path's spec-correct database_specific-first precedence — fixing it needs `db/partition.zig` plus a `db update` rebuild of any existing database; (2) the online (OSV.dev) path never populates `fixed_version`, so `--ignore-unfixed` silently drops every finding on any scan that falls back online — needs porting `partition.zig`'s interval-sweep against OSV's online JSON shape) |
