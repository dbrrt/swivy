# Quickstart: validating trivy-db ingestion

## Prerequisites
- Network access to `ghcr.io` (for the real-artifact path only).
- `moon run build` succeeds.

## Fixture-driven check (offline, part of `zig build test`)
1. `tests/fixtures/trivydb/mini.trivy.db` (committed) exercises every
   bucket shape from spec.md: `vulnerability`, `data-source`, one
   OS-distro nested package bucket, one language-ecosystem nested package
   bucket, a `FixedVersion:"0"` sentinel entry, and a severity-only
   (no-fixed-version) entry.
2. `zig build test` runs `BoltDb.open`/`cursor` against it and asserts
   the expected `(bucket, package, advisory_id) -> record` triples, and
   runs `TrivyDbSource`'s mapper against those same triples, asserting
   the resulting `AdvisoryRow`s match hand-computed expected values
   (severity class, fixed-version key encoding, raw-fallback count).

## Real-artifact check (opt-in, network-gated, mirrors `bench-live`)
```sh
zig build trivydb-live -Doptimize=ReleaseFast -- --db-dir /tmp/swivy-trivydb-check
```
Fetches the real `ghcr.io/aquasecurity/trivy-db:2`, ingests it, and
asserts: `swivy db verify` passes; `swivy db status --ecosystems` shows nonzero
counts for at least `Red Hat` and `wolfi`; ingestion completes within the
peak-RSS budget from plan.md's Constraints.

## End-to-end parity re-check
```sh
moon run parity-db                                   # existing OSV.dev-only db, for comparison
zig-out/bin/swivy db update --db-dir bench/parity/db --source both --ecosystems "Alpine,Debian,Ubuntu,Red Hat,npm,PyPI,Maven,RubyGems,Go,crates.io"
moon run parity-check
```
Expected: 0 unexplained differences (SC-002/FR-008), and the wave-7
UBI9 unfixed-Red-Hat-CVE case is no longer an unexplained gap.
