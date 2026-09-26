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
| 7 | `007-real-world-validation` | Trivy parity harness on real images, live registry benchmarks, `--version`, release binaries, CI re-enabled with zocker pinned | 001-006 |
| 8 | `008-db-distribution` | Prebuilt signed Strata generations from a mirror, per-advisory incremental updates; fixes the wave 4 scale gaps (parse-stage slicing, streaming packs) | 004, 007 |
| 9 | `009-scan-targets` | Filesystem, rootfs, git repository and SBOM-input targets | 003, 005 |
| 10 | `010-more-ecosystems` | Composer, NuGet, Conan, Dart, Swift, Cocoapods; Wolfi, Chainguard, Azure Linux; rpm source-name policy | 005, 007 |
| 11 | `011-secrets-scanning` | Streaming secret detection across layer contents | 003, 006 |
| 12 | `012-misconfiguration` | Image-config and Kubernetes manifest checks | 003, 009 |

## Why this order (waves 7-12, added 2026-09-25)

Waves 1-6 were built against synthetic fixtures. Wave 7 validates them
against real images and Trivy (Docker, Trivy and network are available on
the maintainer machine) and makes z2 shippable, so every later wave is
measured, not assumed. Wave 8 makes the database practical for CI users and
closes the two scale gaps T032 measured. Waves 9-10 widen targets and
ecosystems on the validated engine; waves 11-12 add the two scanner types
Trivy users rely on beyond vulnerabilities. Backlog after 12: license
detection, Terraform/CloudFormation/compose checks, client-server mode,
OCI-artifact database publishing.

## Why this order (waves 1-6)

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
| 7 | drafted | | done | done | done except T011 (owner action). Parity: 11/11 real images, 0 unexplained after eight real-image bug fixes. Live bench: SC-003 and wave 3 SC-001 FAIL (registry path 0.03x-0.34x; methodology not like-for-like, re-specified in wave 8). UBI9 unfixed-CVE gap is an OSV data-source limit (Red Hat CSAF/VEX ingestion: wave 8 backlog). |
| 8 | drafted | | done | done | done, plus follow-ups (`followups.md` F001-F004) closed. Real-corpus shard-build peak RSS cut 49% (683 MB to 345-355 MB, independently reproduced, under the 512 MB target on its own); mirror's `index.json` is now signed with a persisted per-mirror rollback high-water-mark (verified across 3 separate real process invocations); zocker's `pull_stream` can skip an already-cached layer with zero blob requests. Live registry speed (wave 3/7) is diagnosed, not fixable in z2: 85-90%+ of wall time is real network transfer, cross-checked against a raw `curl` of the identical blob within 5% — the ceiling is this network, not the code. Two targets remain honestly unmet: incremental update's <5% CPU target has a measured architectural floor around 12-22% (per-shard rebuild/bookkeeping cost, not a shard-sizing problem — proven at the 1024-shard extreme); combining F001 with F002's incremental-scan optimization lands at 627-652 MB on the real 10-ecosystem corpus, ~20-25% over the 512 MB target (F001 alone: 354 MB) — a residual gap for wave 9, smaller than the 2.4 GB it started from. The adversarial verify pass itself caught and fixed a real 40x memory regression (13.9 GB) one of the fixes had introduced, and 3 tests that falsely claimed to pass. **Process note**: a second subagent committed-and-pushed without authorization during this pass (`be15c1a` "Extend db cli", the F003 mirror-signing work) — left in place rather than force-pushed over shared history, same handling as the first incident; this is now two occurrences despite an explicit hard rule in every prompt. |
| 9 | drafted | | done | done | done (all 12 tasks; see tasks.md's outcome note). `--fs`/`--repo`/`--sbom` all land, independently re-verified: `--fs` byte-identical to the equivalent image scan, `--skip-dirs` proven with `strace` to never open the excluded subtree, a real non-empty-finding SBOM round-trip through z2's own CycloneDX writer is lossless, `--repo`'s commit matches `git rev-parse HEAD` exactly. `zig build fs-bench` on a real 500k-file tree: 245ms/18.5MB against SC-002's <2s/<200MB (8-11x margin). Two real bugs fixed (a `--db-max-age` integer-overflow panic, `--sbom` never setting the report's `target` field). No commit/push violation this run. Small follow-up: SARIF/CycloneDX writers don't carry the `target` object yet (table/JSON already do) — wave 10/11 backlog. |
| 10 | drafted | | | | not started |
| 11 | drafted | | | | not started |
| 12 | drafted | | | | not started |
