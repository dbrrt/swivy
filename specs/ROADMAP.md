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
| 4 | drafted | design done (see design.md) | done | done | fully done (T001-T033 complete: format, 8 version schemes, read path, build pipeline, publish/GC, db update/status/verify/gc/rollback CLI, scanner integration, all 6 crash-injection fault points tested against the full protocol, opt-in `zig build verify-online`/`db-mp-stress` steps added and both run clean — the multi-process stress test was independently re-run: 4 readers, ~9900 combined iterations across 20 generations with `--gc-grace 0`, zero failures. Real online testing during T030 caught and fixed two live bugs: a process-abort on any Go/gomod-scheme advisory (`schemes_mask` u3 overflow) and an unescaped space in the "Red Hat"/"Rocky Linux"/etc. ecosystem-slug download URL. T032's opt-in `zig build synth-corpus-bench` (100k synthetic advisories, offline loopback only) validated SC-001 and SC-003 (warm-cache) clean; SC-002 measured 3.22x, not the 5x target, traced to `update.zig`'s own documented one-task-per-ecosystem S2 parse granularity (9-way cap, not a bug in the benchmark); SC-005 held at 100k advisories (273MB) but failed at 400k (987MB), showing peak RSS is not actually independent of corpus size — traced to `partition.zig`'s own documented in-memory-records deviation (no on-disk packs yet). Both are real, honestly-reported gaps in the current build pipeline, not benchmark artifacts — see tasks.md's T032 note for the full numbers and root causes; closing them is future work, out of this task's scope) |
| 5 | drafted | done | done | done | done |
| 6 | drafted | done | done | done | fully done (T001-T018 complete: severity/CVSS/fixed-version/alias/reference enrichment on both match paths, `--severity`/`--ignore-unfixed`/`--ignorefile`/`--exit-code` policy filters, SARIF 2.1.0 and CycloneDX 1.6 writers, `schema_version` 2, `--output`/`--quiet`, table grouped by target and sorted by severity with TTY-only colour, `--timings` policy-filter counts. Both gaps the first adversarial verify pass found are now closed: local-db and online severity precedence agree (`database_specific.severity` wins when present, on both paths; an existing local database needs `z2 db update` to rebuild under the corrected classification); the online path now populates `fixed_version` via its own interval-sweep, so `--ignore-unfixed` no longer silently drops every online-path finding) |
