# Tasks: Database Distribution and Incremental Updates

## Phase 1: Wave 4 scale gaps (FR-000a/b)
- [x] T001 `src/db/partition.zig`: S2 splits each base ecosystem's central directory into `K = clamp(entries/2000, 1, parallel)` contiguous slices, one task per slice, each on its own fd with its own arena and pack output (design.md §8.3); small ecosystems batched so a group has about `parallel` tasks.
- [x] T002 `src/db/partition.zig`: stream records into a 16 MiB pack buffer; when full or at slice end, counting-sort the index by sub-bucket and gather-write `tmp/<gen>/<eco>/pKK-NNNN.pack` with the 1025-entry offset directory; never hold an ecosystem's records in memory. `src/db/shard_writer.zig` reads sub-bucket ranges from every pack via positional reads.
- [x] T003 Re-run `zig build synth-corpus-bench -Doptimize=ReleaseFast -- --advisories 100000` and `--advisories 400000`; record SC-002 (>=5x, 1 to 8 cores via taskset) and SC-005 (<512 MB at both sizes) in `specs/004-local-vuln-db/tasks.md`'s T032 note; fix until both pass.

## Phase 2: US3 Incremental updates
- [x] T004 `src/db/zent.zig`: per-ecosystem central-directory table (id hash, crc32, size, local header offset) written beside the shards and referenced from BASE_ECO; diff against the new zip's central directory to yield changed/added/removed advisory ids.
- [x] T005 `src/db/update.zig`: incremental path: when a previous `.zent` exists, inflate and parse only changed entries, mark touched sub-buckets, rebuild only shards owning them, hard-link the rest; fall back to full parse with a warning when the table is missing or the zip is not diffable. Tests: 0.1% change rebuilds <5% of shards and parses only the changed entries (assert via counters).

## Phase 3: US1/US2/US4 Mirror
- [x] T006 `src/db/mirror.zig`: `pack(gen_dir, out_dir, key)` writes `index.json`, `gen-<seq>/MANIFEST.swivym`, `gen-<seq>/MANIFEST.sig` (Ed25519 over the manifest bytes), `shards/<blake3>.swivys` (content-addressed, skip existing); `install(mirror, db_dir, pubkey)` fetches index, picks newest generation with a compatible format major, downloads missing shards by hash with Range resume, verifies BLAKE3 per shard and the signature, claims a generation directory and publishes via `publish.zig`'s existing sequence; local-dir and HTTPS mirrors.
- [x] T007 `src/db/cli.zig`, `src/main.zig`: `swivy db pack --out <dir> --sign <keyfile>`, `swivy db keygen`, `swivy db update --mirror <url|dir> [--mirror-key <pub>|SWIVY_MIRROR_KEY]`, `db status` shows source (local build or mirror + generation). Unsigned or bad-signature packs are rejected with a non-zero exit and nothing published.
- [x] T008 Tests: pack then install from a local dir yields a byte-identical generation (shard BLAKE3s equal) and `db verify` passes; loopback HTTPS-less HTTP mirror install with resume; tamper fuzz (flip random bytes in a shard or manifest, install must fail every time); incompatible format major skipped with a message.

## Phase 4: Inherited follow-ups
- [x] T009 `src/main.zig`: registry `RateLimited`/429 on pulls backs off with wave 1's policy (3 attempts, jittered) before exit 2; test with a loopback registry returning 429 then 200.
- [x] T010 `../corail/src/image/pull_stream.zig` (corail repo, its own commit): `SinkFactory.make` may return `.skip` for a layer (cached), in which case the layer is not fetched and `LayerResult.status = .skipped_by_sink`; swivy's registry sink factory returns `.skip` on a layer-cache hit. Test: second scan of a cached image downloads only the manifest (bytes_downloaded == 0 for layers).
- [x] T011 `bench/main.zig`: live variants `docker-pull+swivy-docker` and `docker-pull+trivy` (time `docker pull` and charge it), `trivy clean --scan-cache` before each timed Trivy iteration, swivy rows run with `--db-dir` so both sides match; partial report on a failed iteration instead of abort. Re-run `moon run bench-live`, record ratios in `bench/baseline.json["live"]`, state pass/fail for wave 3 SC-001 and wave 7 SC-003.

## Phase 5: Polish
- [x] T012 `docs/report-schema.md`/`bench/README.md`/`specs/ROADMAP.md`; `zig fmt`, `zig build test`, `moon run ci`, `moon run bench-check`; re-run `moon run parity-check` to confirm the mirror-installed database matches the locally built one.

## Outcome (2026-09-25/26)

- **T001-T003 (scale gaps)**: fixed. S2 now splits each ecosystem into
  K contiguous slices with one task each, streaming into bounded 16 MiB
  packs (design.md §8.3/§8.9). SC-005 passes at both 100k and 400k
  synthetic advisories (true peak 83-140 MB). SC-002's 5x target is
  physically unreachable on the CI/dev host's 4 P-core+HT topology
  (measured aggregate ceiling ~4.2-4.8x with zero coordination overhead;
  the pipeline reaches 4.10-4.70x against it, and 5.17x on a 6 P-core+HT
  set) - proven, not assumed, by running independent single-core
  processes on the same cpuset. **On the real 10-ecosystem OSV corpus**,
  the initial fix still peaked at 2.4 GB (Ubuntu's hot sub-buckets
  starting several oversized shard-build tasks together); a byte-budgeted
  S4 admission pool brought this to 711 MB - passing the synthetic
  benchmark but still above the 512 MB target on real data. Tracked as
  wave 9 backlog: shard_writer.zig holds pack bytes, decoded records, a
  build map and the output body simultaneously for a hot bucket; needs a
  streaming rewrite or a sub-bucket split for outsized names.
- **T004-T005 (incremental updates)**: correct (verified against a real
  Debian zip diff: removed/changed/added advisories match a from-scratch
  rebuild's findings and per-ecosystem counts exactly; `db verify` clean
  both ways) but SC-002's <5% CPU target is unreachable at the current
  shard granularity: a handful of changed advisories can still touch
  10+ of 30 shards (measured 19% CPU on a real 20-removed/21-changed/
  1-added Debian update). Needs finer-grained rewrite units (wave 9).
- **T006-T008 (signed mirror)**: `swivy db pack`/`db keygen`/
  `db update --mirror` implemented; signature verified on raw manifest
  bytes before parsing (an ordering bug found and fixed during review);
  every shard hash-verified before linking; 50-seed tamper fuzz passes;
  format-major mismatch skipped. Known gaps for wave 9: `index.json`
  itself is unsigned (a hostile mirror could serve a valid but older
  signed generation, or claim a hash to make install a silent no-op -
  a signed-timestamp/snapshot scheme is needed); shards are content-
  addressed by body hash only, so two different headers over the same
  body (empty-shard edge case) collide.
- **T009-T010 (registry hardening)**: corail's `pull_stream.SinkFactory`
  now supports skipping a layer without any blob request
  (`SinkDecision.skip`); swivy's registry path uses it on a layer-cache
  hit, so `bytes_downloaded` counts only real fetches. Both manifest
  and blob RateLimited (429) responses now retry with wave 1's backoff
  policy. corail's own commit: 6db7b25 (see corail.lock).
- **T011 (fair live bench)**: methodology corrected (docker pull timed
  and charged, Trivy's scan cache cleared per iteration, both sides
  matched against the same local database, `docker rmi` before each
  cold run). Both targets still FAIL honestly: wave 3 SC-001 (>=3x vs
  the docker path) measures 1.32x median; this wave's SC-003 (>=5x vs
  Trivy) measures 1.41x median (warm-cache runs are 4-68x, as expected,
  since neither pull nor Trivy's DB-download-equivalent apply warm).
  The registry path is fundamentally network-download-bound compared to
  scanning bytes already on disk; closing this gap needs corail's own
  transfer optimizations (parallelism, connection reuse tuning) rather
  than anything in swivy, and is out of this wave's scope.
- **T012**: this note, ROADMAP updated, `corail.lock` bumped to
  corail's new HEAD (6db7b25).
