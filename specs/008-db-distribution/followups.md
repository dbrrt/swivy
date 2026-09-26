# Wave 8 follow-ups (2026-09-26)

Four items the wave 8 verify pass measured and left open, each independently
scoped and mostly file-disjoint.

- [ ] F001 **Real-corpus SC-005** (`src/db/shard_writer.zig`): a hot-bucket
  shard-build task (Ubuntu's, ~700 MB) holds its source packs, decoded
  records, a build map and the output body simultaneously. Stream instead:
  write sections directly from decoded records without a full in-memory
  build map, or split an oversized sub-bucket across more than one shard.
  Target: real 10-ecosystem OSV corpus peak RSS under 512 MB at
  `--parallel 8`, measured with `/usr/bin/time -v`, not just the synthetic
  benchmark.
- [ ] F002 **Incremental update CPU (<5%)** (`src/db/update.zig`,
  `src/db/zent.zig`): rows currently rebuild at shard (sub-bucket-range)
  granularity, so a handful of changed advisories touching several
  sub-buckets can still cost 10+ of 30 shards. Either shard sizing needs
  more, smaller shards for large ecosystems, or the incremental path needs
  to patch a shard's rows in place (still content-addressed by resulting
  body hash) instead of always rebuilding whole shards it touches. Measure
  against the same real Debian remove/change/add scenario wave 8 used.
- [ ] F003 **Mirror index signing** (`src/db/mirror.zig`): `index.json` is
  unsigned, so a compromised or stale mirror could serve an older validly-
  signed generation, or claim a hash that makes install a silent no-op.
  Sign the index too (or fold a monotonic sequence + signature into it);
  `db update --mirror` refuses to install a generation whose sequence is
  lower than the last one it installed from that mirror (persisted
  per-mirror in the local db state).
- [ ] F004 **Live registry speed** (zocker, `src/image/registry.zig` /
  `pull_stream.zig`): the registry path is 1.3-1.4x versus Trivy/docker on
  a cold cache, not the 3-5x targets. Profile actual bottleneck (connection
  reuse across layers already exists per wave 3; check TLS session resumption,
  HTTP/2 multiplexing instead of one connection per layer, larger transfer
  buffers, and whether digest verification serializes with the network read).
  Target: at least 2x improvement in bytes/sec on the existing live bench
  fixture set, reported honestly if the ceiling is elsewhere (e.g. this
  network's actual throughput).

All four are independent enough to parallelize: F001/F002 touch z2's
db/*.zig, F003 touches only mirror.zig, F004 is entirely in zocker.
