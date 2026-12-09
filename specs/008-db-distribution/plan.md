# Implementation Plan: Database Distribution and Incremental Updates

**Branch**: `main` | **Date**: 2026-09-25 | **Spec**: [spec.md](./spec.md) | **Design**: [../004-local-vuln-db/design.md](../004-local-vuln-db/design.md) §7, §8

## Summary

Four pieces, in dependency order. (1) Close the two wave 4 scale gaps that
T032 measured: S2 splits each ecosystem's central directory into K slices
with one task each, and streams records into bounded 16 MiB packs on disk
(design.md §8.3/§8.9). (2) Phase B incremental updates: record a
central-directory table per ecosystem in the manifest and re-parse only
changed entries. (3) Mirror distribution: `swivy db pack` writes a
content-addressed, Ed25519-signed mirror layout; `swivy db update --mirror`
installs the newest compatible generation, downloading only missing shards,
verifying hashes and signature, publishing through the existing atomic
path. (4) Inherited follow-ups: registry `RateLimited` backoff in swivy,
corail's sink API gains a per-layer skip so the layer cache avoids
downloads, and the live bench becomes like-for-like (charge `docker pull`
to the docker/Trivy side, clear Trivy's scan cache per iteration).

## Technical Context

Zig 0.16 stdlib only (`std.crypto.sign.Ed25519`, `std.crypto.hash.Blake3`,
`std.zip`, `std.http`). Storage: mirror layout on local dir or HTTPS.
Tests: offline (loopback HTTP mirror, local-dir mirror, ephemeral keys,
fixture corpus; T032's synthetic corpus tool re-run for the scale gaps).
Performance: SC-002 5x and SC-005 <512 MB from wave 4 become pass;
incremental update <5% of full CPU at 0.1% change.

## Constitution Check

I PASS (scale gaps are the point; measured by synth-corpus-bench). II PASS
(slices and packs are per-task exclusive files; mirror downloads are one
task per shard). III PASS (mirror generations are byte-identical to local
builds; parity harness unchanged). IV PASS (loopback mirror, ephemeral
keys). V PASS (Ed25519/BLAKE3 in stdlib). VI: the `.zent` table and pack
directory add format-minor fields; justified by design.md phase B.

## Project Structure

```text
src/db/partition.zig    K-slice parse tasks; streaming 16 MiB packs (§8.3)
src/db/update.zig        S2 wave scheduling, memory budget, incremental path
src/db/zent.zig          central-directory table write/diff (§8.2 phase B)
src/db/mirror.zig        pack layout, index.json, Ed25519 sign/verify, install
src/db/cli.zig           db pack, db update --mirror/--mirror-key, db status source
src/main.zig             RateLimited backoff on registry pulls
../corail/src/image/pull_stream.zig   SinkFactory may return .skip for a layer
bench/main.zig           live set: docker-pull-inclusive variants, trivy cache clear
tools/synth_corpus_bench.zig   unchanged; used to re-measure SC-002/SC-005
```
