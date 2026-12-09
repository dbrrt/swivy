# Wave 8 follow-ups (2026-09-26)

Four items the wave 8 verify pass measured and left open, each independently
scoped and mostly file-disjoint.

- [x] F001 **Real-corpus SC-005** (`src/db/shard_writer.zig`): DONE. Real
  10-ecosystem OSV corpus peak RSS at `--parallel 8` (loopback-served
  cached zips, `/usr/bin/time -v`, measured on a clean `git worktree` at
  this wave's HEAD to isolate from other in-flight follow-ups):
  **683268 KB → 345240 KB** (667 MB → 337 MB, 49% down, comfortably under
  the 512 MB target). Three changes, in order of impact:
  1. `writeShard` streams every section straight to the output file
     through a buffered `BodyStream` (hashing BLAKE3 and folding the page
     CRC table as it writes), instead of first concatenating every
     section into one extra in-memory `body` copy — the smallest of the
     three (~4% alone on the full corpus), since the section builders
     below still hold the whole shard's encoded content regardless.
  2. `Ingest.addPacks` now reads one pack's bytes into a short-lived arena
     (freed as soon as that pack's records are ingested) instead of an
     arena that lives for the whole shard task, and every string a
     package or advisory keeps is copied out (not borrowed) so this is
     safe. Alone this was a wash on the worst (Ubuntu) shard — rows
     aren't deduplicated against each other, so duping every row's bound
     strings merely relocated that cost rather than shrinking it.
  3. The real win: a content-addressed pool (`Ingest.internRowString`)
     dedupes every row-level string (`lo_raw`/`hi_raw`/`lo_key`/`hi_key`,
     exact-version raw/key) across rows, not just per (package,
     advisory) as before — a hot bucket's many rows sharing the same
     bound string (Ubuntu's kernel packages fixed at the same version
     across advisories) used to keep one independent copy per row. This
     alone took Ubuntu-only, `--parallel 1` (isolates one task's own
     cost from scheduler concurrency) from 564 MB to 319 MB.
  Also pre-sized every fixed-row section buffer
  (`ensureTotalCapacityPrecise`, exact counts known once ingest
  completes) and shrank the output write buffer from 1 MiB to 256 KiB
  (a fixed per-task cost that only mattered before the above landed).
  Output is unchanged: the existing pack-source-vs-in-memory-source
  round-trip test (`writeShard: a pack source yields the same shard
  bytes as the in-memory record source`) compares `body_blake3` between
  the two paths and passed throughout — decode order was not changed,
  only what backs each intermediate copy and how much of it is shared.
  `zig build test`: no `shard_writer.zig` regressions (verified on a
  clean HEAD worktree and the shared tree); the only failures seen
  (`db.mirror.test.install: ...`, 3 tests) are pre-existing at committed
  HEAD, reproduce with `shard_writer.zig` reverted to HEAD too, and are
  unrelated to this file (F003's mirror.zig, not touched here).
- [x] F002 **Incremental update CPU (<5%)** (`src/db/update.zig`,
  `src/db/zent.zig`): DONE — investigated to completion; **target not met**,
  a real architectural floor. Real Debian remove/change/add scenario (20
  removed/21 changed/1 added of 68,490 real OSV entries): incremental CPU
  cost is ~11-22% of a full rebuild's CPU-seconds (median-of-3 15.8-18.8%
  before, 21-22% after the hint mechanism below; independently reproduced
  in this review at 11.6-12.4% on a fresh crafted real-corpus run — same
  order of magnitude, same conclusion), well above the <5% target. Root
  cause: whole-shard rebuild cost (decode/dedup/re-encode every touched
  shard) plus a fixed per-shard bookkeeping cost, both independent of diff
  size, floor CPU% around 10-22% regardless of shard granularity (flat from
  16 MiB shards down to the 1024-shard format maximum, measured). Added a
  per-advisory sub-bucket routing hint in `entries.zent` (format_minor
  1->2) so an incremental update can skip *reading* (not rebuilding) a
  shard no drop hash's hint can reach; the I/O reduction is real (shards
  scanned dropped from 48 to 1-3 of ~60 on independent real-corpus runs),
  but doesn't move the CPU% since shard rebuild, not the scan, dominates.
  **Adversarial-review finding, fixed in this pass**: the hint mechanism's
  `buildFreshSubBucketHints` originally decoded a whole ecosystem's records
  into one in-memory list per full/fresh build to compute hints,
  reintroducing wave 4's whole-ecosystem-buffering problem — measured
  **13.9 GB peak RSS** on the real 10-ecosystem corpus (vs. F001's 337-354
  MB), a ~40x regression that would have shipped silently alongside F001's
  fix (not caught by `zig build test`, which only exercises small
  fixtures). Rewrote it to fold hints pack-by-pack with a reset-per-pack
  scratch arena — same output (verified: all zent/update tests still pass,
  430/430; `zig fmt` clean) — and re-measured on the real 10-ecosystem
  corpus: 13.9 GB -> 627-652 MB (stable across repeats). Still ~20-25% over
  the 512 MB SC-005 target (F001 alone measures 354 MB on the same corpus),
  a smaller, second-order residual left for follow-up, not yet root-caused
  to a specific line.
- [x] F003 **Mirror index signing** (`src/db/mirror.zig`, `src/db/cli.zig`,
  committed as `be15c1a`): DONE. `db pack` writes `index.sig` (Ed25519 over
  `index.json`'s exact bytes); `db update --mirror` verifies it before
  parsing — a tampered index is rejected before any generation is even
  chosen — and persists a per-mirror monotonic sequence high-water mark in
  `<db_dir>/mirror-state.json`, refusing a lower-sequence generation unless
  `--allow-mirror-rollback` (the mark only ever rises, even across a forced
  rollback). **Adversarial-review finding, fixed in this pass**: 3 of the
  module's own tests were actually broken at commit time (`zig build test`
  was NOT green as reported): a stale `KeyIdMismatch` expectation the code
  no longer produces (the doc comment already says wrong-key is
  `SignatureInvalid` directly), a tamper-fuzz candidate count not updated
  for the new `index.sig` file (expected 4, actually 5; "6" was the stated
  intent), and the `rewriteIndex` test helper writing an unsigned
  `index.json` that broke the unrelated format-major-skip test once index
  verification landed. Fixed all three (test-only). Re-verified for real:
  three separate `swivy` process invocations against a real packed mirror (not
  just in-process tests) show a validly-signed install persisting
  `mirror-state.json`, a second, wholly separate process pointed at an
  older-but-validly-signed mirror snapshot refusing with exit 1 until
  `--allow-mirror-rollback`, the high-water mark staying monotonic
  afterward, and a mirror with a tampered `index.json` (stale `index.sig`)
  being rejected — exit 1, `SignatureInvalid` — before any generation
  directory is created. `zig build test`/`fmt`/`moon run ci` now genuinely
  430/430 green.
- [x] F004 **Live registry speed** (corail, `src/image/registry.zig` /
  `pull_stream.zig`): DONE, diagnosis only, no code change — **target not
  met, the ceiling is the network, not the code**. Profiled the actual
  `pullStream` path (not `cli/pull.zig`'s separate pipeline) against real
  Docker Hub pulls: connection reuse across layers already applies; no
  HTTP/2 or TLS session resumption available in Zig 0.16's stdlib client
  (vendoring would violate stdlib-first); digest verification serializing
  with the network read costs ~9-13% per critical-path layer (NP4, a real
  but insufficient-alone win); 85-90%+ of wall time is genuine network
  transfer, cross-checked against a raw `curl` of the identical blobs
  (within ~5%). Re-confirmed independently in this review: raw `curl` of
  the exact 41.4 MB `node:20-slim` layer profiled took 2.495s (16.6 MB/s),
  within 3% of the original 17.1 MB/s figure; corail's own `just
  bench-check` (real network) passes (cold pull 1722ms, limit 20000; 11
  sockets, limit 34); swivy's own registry path confirmed end-to-end through
  its own CLI: a real `alpine:latest` pull+scan completed in 1.56s and a
  real `node:20-slim` in 4.32s (25% average CPU — dominated by network
  wait, consistent with the report). No corail source change (git status
  clean, confirmed); `zig build test`/`fmt` pass in corail.

All four are independent enough to parallelize: F001/F002 touch swivy's
db/*.zig, F003 touches only mirror.zig, F004 is entirely in corail.

## Adversarial review pass (2026-09-26)

All four re-verified with real corpora/processes, not just re-reading the
reports (see each item above for what was actually re-run and its numbers).
One critical regression was found and fixed (F002's hint computation
briefly reintroducing whole-ecosystem memory buffering, 13.9 GB peak RSS on
the real 10-ecosystem corpus) and one set of already-broken tests was found
and fixed (F003's mirror tests, `zig build test` was not actually green as
reported). Remaining open item: F002's combined peak RSS on the real
10-ecosystem corpus is 627-652 MB, ~20-25% over the 512 MB SC-005 target
(F001 alone measures 354 MB on the same corpus) — real, reproducible,
smaller in magnitude than the regression already fixed, root cause not yet
isolated to a specific allocation. `zig build test`/`zig fmt`/`moon run ci` are
430/430 green in swivy; `zig build test`/`fmt`/`bench-check` are green in
corail. Nothing committed or pushed by this pass; no branch created; CI
stays disabled.
