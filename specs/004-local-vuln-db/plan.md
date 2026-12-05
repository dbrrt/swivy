# Implementation Plan: Fully Parallel Local Threat Database

**Branch**: `main` | **Date**: 2026-09-24 | **Spec**: [spec.md](./spec.md) | **Design**: [design.md](./design.md)

## Summary

design.md is the Phase 0/1 output for this wave: architecture, on-disk
format (byte-exact), sharding/routing, read path, version matching,
generation publish/pin/reclaim, build pipeline, failure modes, performance
model, testing strategy, rejected alternatives and 16 spec amendments
(already applied to spec.md). This plan only adds the execution structure
Spec Kit expects (Constitution Check, project structure, task ordering);
it does not restate the design.

## Technical Context

Zig 0.16 stdlib only (`std.Io`, `std.crypto.hash.Blake3`, `std.hash.XxHash3`,
`std.hash.crc.Crc32Iscsi`, `std.zip`, `std.http.Client`, `Io.File`
memory-mapping/locking, `Io.Dir.createFileAtomic`/`hardLink`). Storage:
`$XDG_CACHE_HOME/swivy/db` (design.md §3.1). Tests: fully offline —
`testdata/osv-corpus/` holds small hand-built OSV JSON excerpts per
ecosystem (real advisory shapes, trimmed), from which a miniature database
is built in tests; a separate `zig build verify-online` step (not part of
`zig build test`) does one real `db update` + parity check against live
OSV.dev, per design.md §11 item 10. Target Linux x86_64/aarch64, macOS
best-effort. Performance goals: SC-001 through SC-005 (design.md §10 has
the back-of-envelope model). Constraints: zero locks/atomics/allocation on
the match path (design.md §1.1 G1); build memory bounded (design.md §8.9).

## Constitution Check

- I Performance: PASS — read path is the explicit target of this design;
  build is staged `Io.Group` fan-out; wave 2's harness gates it (design.md
  §10.4).
- II Concurrency: PASS — every stage's tasks own an exclusive output
  (pack file, shard file, match slot); the only lock is `UPDATE.lock`
  (writer-only) plus `.building`'s liveness flock, neither ever opened by a
  reader (design.md §7, §8).
- III Parity: PASS — OSV's own ecosystem-suffix and `versions[]` semantics
  are reproduced explicitly (design.md §4.3, §6.1); SC-004 is the bar.
- IV Tests: PASS — fixture corpus, no live network in `zig build test`
  (design.md §11).
- V Stdlib: PASS — no C dependency; SQLite/LMDB/RocksDB explicitly rejected
  (design.md §12).
- VI Simplicity: the format is intricate by necessity (a zero-copy,
  zero-lock mmap format has no simpler shape that still meets G1); every
  piece of complexity is justified in Complexity Tracking below, pointing
  at the design section that argues it.

## Complexity Tracking

| Item | Why needed | Simpler alternative rejected because |
|------|------------|---------------------------------------|
| Custom binary shard format (not JSON/SQLite) | G1: zero-copy, zero-lock, mmap'd reads | JSON needs parsing (allocates, not zero-lock-cheap); SQLite/LMDB/RocksDB are C deps (Constitution V) — design.md §12 |
| Per-scheme order-preserving version-key encoders | O(1) match-time comparison, no version parsing on the hot path | Storing raw strings and parsing at match time reintroduces the cost this wave removes — design.md §6.2 |
| Generation directories + CURRENT rename + GC grace | Zero-lock, multi-process-safe snapshot isolation | A single mutable file (like a SQLite DB) requires locking or WAL replay by every reader — design.md §7 |
| Two-level sharding (base ecosystem + 1024 sub-buckets, shard = a range) | Shard count can change per build without ever remapping a key | A shard-count-dependent hash (mod N) forces a full rebuild+remap whenever N changes — design.md §4.1 |

## Project Structure

See design.md §2.3 for the full module layout (`src/db/**`); this plan adds
only:

```text
src/db/                  (design.md §2.3 — format/current/manifest/reader/
                           match/names/version/*/cvss/fetch/zipcd/partition/
                           shard_writer/publish/update/cli)
src/scanner.zig           Stage 3 calls src/db/match.zig when a database is
                           present and fresh (FR-010); --db-only/--online
src/types.zig             Package gains source_name/source_version (FR-012)
src/pkgdb.zig             dpkg Source:, apk o: origin extraction (FR-012)
src/main.zig              swivy db update|status|verify|gc|rollback subcommands;
                           --db-only/--online/--db-dir/--db-max-age/--parallel/
                           --mem-budget/--shards/--shard-bytes/--ecosystems
testdata/osv-corpus/      hand-built OSV JSON excerpts per ecosystem
testdata/osv-corpus/vectors/  vendored reference version-comparison test
                           vectors (dpkg t-version, rpm rpmvercmp, etc.)
```
