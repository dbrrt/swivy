# Design: Strata — the swivy local vulnerability database

**Feature**: `004-local-vuln-db` | **Spec**: [spec.md](./spec.md) | **Date**: 2026-09-24 | **Status**: Proposed (chief-architect synthesis of three proposals and their critiques)

Strata is an immutable, memory-mapped, ecosystem-major search index over the
OSV.dev corpus, published as whole generations and pinned by readers with
nothing but open mappings. It is not a database engine: there is no page
cache of its own, no write-ahead log, no transactions, no locks on the read
path, and no shared mutable word anywhere a scan task can reach.

This document takes the mmap-columnar proposal as the skeleton and grafts in
the strongest ideas of the generational-segment proposal (a fixed 64-bit
routing hash with per-shard bucket ranges so that shard count is a property
of a build, central-directory diffing for incremental updates, hot-index-first
section layout, per-task spill packs) and of the per-core proposal
(counting-sort partition of the inventory into contiguous per-task ranges, an
open-addressed fingerprint name table, a build-time encoder/comparator
consistency check, precomputed reporting data, `CURRENT` resolved once into a
directory fd). Every fatal flaw the critics found in the three proposals is
addressed where it arises; §12 records what was rejected and why, §13 lists
the questions the product owner must answer, and §14 lists the spec
amendments the design needs.

---

## 1 Goals and non-goals

### 1.1 Goals

- **G1 Zero locks, zero atomics, zero allocation on the match path.** A
  lookup reads only bytes inside read-only mappings of files that no process
  can ever modify, plus the task's own stack and slot. This holds for
  hundreds of `std.Io.Group` tasks inside one process and for any number of
  swivy processes on one host, including while another process publishes a new
  generation.
- **G2 Snapshot isolation without reader-side state.** A reader observes
  exactly one complete generation. Publication is one `rename(2)`; readers
  pin a generation by holding mappings (POSIX unlink semantics); old
  generations are reclaimed with a rule that is correct in every interleaving
  on a local POSIX filesystem, with no pin files, refcounts or shared memory.
- **G3 OSV parity.** For a given `(ecosystem, name, version)` query the local
  result set equals what OSV.dev `querybatch` returns at the same corpus
  generation (SC-004), including the ecosystem-suffix semantics of OSV's
  server, `versions[]` enumeration lists, `last_affected`, withdrawn
  exclusion and the eight native version orderings (FR-007).
- **G4 Fully parallel build.** Download, partition/parse, index/write and
  publish are sharded so that every task owns its output exclusively and
  allocates from its own arena (Constitution II, FR-003); updates are
  incremental at ecosystem granularity in the MVP and at advisory granularity
  in phase B; an update can be killed at any instant without harming the
  published generation (FR-008).
- **G5 Scale.** The whole OSV corpus today (a few hundred thousand
  advisories, millions of affected ranges, ~40 ecosystems) with 10x headroom:
  no fixed-width field, section or table caps out below 10x; read cost is
  proportional to the inventory, not to the corpus; build memory is
  independent of corpus size (SC-005).
- **G6 Targets.** 10 000-package inventory matched in < 50 ms on 8 cores with
  a warm page cache (SC-003); the CPU phases of a full update (parse + index
  + write) in < 30 s on 8 cores with >= 5x speed-up from 1 to 8 cores
  (SC-002); peak update RSS < 512 MB (SC-005). See §10 and §14 for the
  network-bound part of SC-001.
- **G7 Silent corruption is detected on the scan path.** Every page a scan
  touches is checksummed before its bytes influence a result (page-granular
  CRC, §3.7), so a flipped bit produces `error.CorruptShard` and the online
  fallback, never a wrong finding (Constitution III: accuracy is never traded
  for speed).

### 1.2 Non-goals

- Not a general query engine: lookups are by `(ecosystem, package name,
  installed version)` only. No CVE-id reverse index, no prefix or wildcard
  name search, no partial reload (`swivy db status` reads the manifest only).
- No compatibility promise across format majors: a mismatch means "no
  database" plus an automatic rebuild (spec assumption). Rebuilds do not
  require a re-download when the source zips are still cached (§8.7).
- Windows and network filesystems (NFS/SMB/FUSE) are not supported as the
  database directory: rename atomicity, unlink-while-mapped and mmap
  coherence are weaker there (§9.2). `db update` warns on such filesystems.
- Not a daemon: every swivy process opens the database once per scan. A future
  long-running mode re-runs the open step between scans; nothing in the
  format precludes it.
- Correct source-package naming for Debian/Ubuntu (`Source:`), Alpine (`o:`
  origin) and rpm (`SOURCERPM`) is an inventory-side contract (§4.4, §13
  Q2). The database can be probed with any name; the scanner must pass the
  name OSV keys on.

---

## 2 Architecture overview

Two independent halves share one on-disk format:

- the **reader** (`src/db/reader.zig`, `src/db/match.zig`): open, route,
  probe, collect — used by `swivy scan`;
- the **builder** (`src/db/update.zig` and friends): fetch, partition, build,
  publish, reclaim — used by `swivy db update|gc|verify|status|rollback`.

They never share code paths that touch shared mutable state. The only lock
in the whole system is the writers' `flock` on `UPDATE.lock`, which no
reader ever opens.

### 2.1 Read path

```
 inventory (packages, os_release)                        $XDG_CACHE_HOME/swivy/db/
      │                                                  ┌──────────────────────────┐
      ▼                                                  │ CURRENT  (64 B, rename)  │
 ┌──────────────────────────────┐   pread(CURRENT)       │ gen-…42/MANIFEST.swivym     │
 │ parent (serial, ~1 ms)       │ ─────────────────────► │ gen-…42/Debian/s000.swivys  │
 │  1. Db.open: pin generation  │   openat(gen_fd, …)    │ gen-…42/Debian/s001.swivys  │
 │     mmap needed shards       │   mmap PROT_READ       │ gen-…42/Alpine/s000.swivys  │
 │     verify headers, tables   │ ◄───────────────────── │ …  (immutable; one copy  │
 │     of page CRCs             │                        │     in the page cache    │
 └──────────────┬───────────────┘                        │     shared by every swivy   │
                │ spawn T route tasks (T ≈ cores)        │     process on the host) │
      ┌─────────┼─────────┐                              └──────────────────────────┘
      ▼         ▼         ▼      each task: resolve ecosystem, normalise name, hash, route
 ┌─────────┐ ┌─────────┐ ┌─────────┐   → writes q[i] for its own index range only
 └────┬────┘ └────┬────┘ └────┬────┘
      └───────────┴───────────┘  group.await
                │
 ┌──────────────▼───────────────┐
 │ parent (serial, O(n), ~0.3ms)│  counting-sort the inventory by (shard, bucket slot);
 │ cut into T contiguous ranges │  cut where the running package count crosses i·n/T
 └──────────────┬───────────────┘
                │ spawn(&group, io, matchTask, .{ db, range, slot })   (T tasks)
      ┌─────────┼───────────┬────────────── … ──────────┐
      ▼         ▼           ▼                           ▼
 ┌─────────┐ ┌─────────┐ ┌─────────┐               ┌─────────┐   each task:
 │ task 0  │ │ task 1  │ │ task 2  │               │ task T-1│   • reads *const Db (mmaps)
 │ slot 0  │ │ slot 1  │ │ slot 2  │               │ slot T-1│   • bucket → pkg row → runs →
 └────┬────┘ └────┬────┘ └────┬────┘               └────┬────┘     range rows → memcmp of
      │           │           │                         │           precomputed version keys
      │  per package: 0 locks, 0 atomics, 0 allocations │         • CRC-checks each page on
      └───────────┴───────────┴────────── … ────────────┘           its own first touch
                │ group.await(io)                                 • appends hits to its slot
                ▼
 ┌──────────────────────────────┐
 │ parent: merge slots serially │  → []types.Finding in the caller's arena
 │ (ids/modified copied; wave 6 │    (Db closed afterwards; nothing points into a mapping)
 │  reads severity/aliases/fix) │
 └──────────────────────────────┘
```

### 2.2 Build and publish path

```
  swivy db update                     (one writer per db directory: flock UPDATE.lock)
  ─────────────
  S0 plan      read CURRENT + previous manifest; mkdir gen-<seq+1> (atomic claim);
               create + flock gen-X/.building (liveness signal, kernel-released on death)
  S1 fetch     one task per base ecosystem, statically dealt onto D download lanes
               ┌────────────┐ If-None-Match ┌──────────────┐        ┌────────────────────────┐
               │ Debian     │──────────────►│ 304: carry   │        │ cache/Debian.<etag>.zip│
               │ Alpine     │  200: stream  │ forward,     │        │ (retained: rebuilds    │
               │ PyPI  …    │──────────────►│ hard-link    │        │  and phase-B diffs)    │
               └────────────┘  + BLAKE3     └──────────────┘        └────────────────────────┘
  S2 partition per changed ecosystem: K = cores tasks over disjoint central-directory slices
               ┌──────────┐ inflate + parse one advisory at a time, arena.reset per advisory
               │ task k   │ normalise name, hash, encode version keys, check encoder vs comparator
               │          │ append record → 16 MiB pack buffer → counting-sort by sub-bucket
               └──────────┘ → tmp/<gen>/Debian/p<k>-<n>.pack  (1025-entry offset directory)
  S3 shard plan parent: sum pack bytes per sub-bucket → coalesce contiguous sub-buckets into
               shards of <= 16 MiB records (>= cores shards for big ecosystems) → [lo, hi] each
  S4 build     one task per shard (memory-budgeted waves), private arena, exclusive output file
               ┌──────────┐ pread its sub-bucket ranges from every pack (+ previous shard rows in
               │ shard j  │ phase B), dedupe, sort, lay out sections, stream-write while hashing,
               │          │ fsync, rename .tmp → sNNN.swivys ; byte-identical → hard-link previous
               └──────────┘
  S5 publish   MANIFEST.swivym (tmp + rename + fsync dir) → CURRENT (tmp + rename + fsync dir)
  S6 reclaim   delete generations ∉ {CURRENT, previous} superseded > GRACE ago; prune tmp/, cache/
```

### 2.3 Module layout

```text
src/db/
├── format.zig        extern row structs, section table, magic/CRC/BLAKE3, bounds-checked accessors
├── current.zig       CURRENT record read/write, generation directory naming
├── manifest.zig      manifest read/validate/write, ecosystem and shard tables
├── reader.zig        Db.open (pin, mmap, validate, routing tables), Db.close
├── match.zig         route tasks, counting sort, task ranges, probe loop, page-CRC bitmaps, merge
├── names.zig         per-ecosystem name normalisation (shared by builder and reader)
├── version/
│   ├── scheme.zig    Scheme enum, encode/compare dispatch, raw fallback
│   ├── dpkg.zig  rpm.zig  apk.zig  semver.zig  pep440.zig  maven.zig  gem.zig  gomod.zig
│   └── vectors/      vendored reference test vectors (data files)
├── cvss.zig          CVSS 3.x / 4.0 base-score calculators (build time only)
├── fetch.zig         conditional GET, streaming download with resume, ETag/hash bookkeeping
├── zipcd.zig         central-directory listing/slicing over std.zip, entry inflate + CRC check
├── partition.zig     OSV JSON → records → sorted packs
├── shard_writer.zig  pack merge, layout, streaming write + hash, rename
├── publish.zig       mkdir claim, manifest, CURRENT flip, GC, rollback
├── update.zig        stage orchestration, waves, memory budget, --timings
└── cli.zig           swivy db update|status|verify|gc|rollback
src/scanner.zig       Stage 3 uses match.zig when a database is present (FR-010)
src/types.zig         Package gains source_name/source_version (inventory contract, §4.4)
testdata/osv-corpus/  OSV JSON excerpts per ecosystem; the miniature database is built from them
```

### 2.4 Size and risk

Roughly 8–9 k lines of Zig including tests: `format` + `current` +
`manifest` ~800; `reader` + `match` ~900; `names` ~150; `version/*` ~2 500
(eight encoders, eight native comparator ports, vendored vectors, property
tests — the largest and riskiest body of code); `cvss` ~250; `fetch` +
`zipcd` + `partition` ~1 100; `shard_writer` ~600; `publish` + `update`
~900; `cli` + scanner integration ~450; fixtures and tests ~1 200. Risk hot
spots in order: (1) order-preserving encoders for Maven, PEP 440, rpm and
apk — a wrong byte order is a silent matching error, mitigated by the gates
in §6.4; (2) OSV ecosystem-string and source-name semantics (§4.3, §4.4);
(3) the publish/GC ordering and the reader retry loop — proved by crash
injection and multi-process tests, not by reasoning (§11); (4) Zig 0.16
`std.Io` surface: `File.createMemoryMap`, `File.tryLock`, `File.sync`,
`Dir.createFileAtomic`, `Dir.rename`, `Dir.hardLink` exist; `madvise` and
directory `fsync` go through `std.posix` (Complexity Tracking entries);
(5) cold page-cache behaviour against the 50 ms budget, measured by the
wave-2 harness before the budget is frozen.

---

## 3 On-disk format

### 3.1 Directory layout

```
$XDG_CACHE_HOME/swivy/db/               (--db-dir overrides; must be a local filesystem)
  CURRENT                            64-byte pointer record; only ever replaced by rename(2)
  UPDATE.lock                        0-byte writer-only flock target; readers never open it
  gen-0000000000000042/              one immutable generation; name = zero-padded hex u64 sequence
    MANIFEST.swivym                     written last (tmp + rename); presence = generation complete
    Debian/                          one directory per base ecosystem (slug: ' ', ':', '/' → '_')
      s000.swivys … s0NN.swivys            shard files; bucket ranges live in the manifest and the shard header
      .s003.swivys.tmp                  writer-private in-progress shard (renamed on completion)
    Alpine/  PyPI/  Red_Hat/  …
    .building                        exists while an updater owns this directory; the updater holds
                                     an exclusive flock on it for the whole run (liveness signal)
  gen-0000000000000041/              previous complete generation (always retained: rollback + GC grace)
  cache/
    Debian.5f3a9c…c1.zip             upstream all.zip, named by BLAKE3-128 of its ETag (or URL when none)
    Debian.5f3a9c…c1.zip.part        resumable in-progress download
  tmp/
    0000000000000042/                writer-private packs for the generation being built
      Debian/p03-0007.pack
```

Rules that everything else depends on:

1. Nothing inside `gen-*/` is modified after `MANIFEST.swivym` exists. Files are
   created under a temporary name in their final directory and renamed
   exactly once. A file that is mapped by any reader is never truncated or
   rewritten in place, so a mapping can never fault on a change (there is
   none) and can only be *unlinked*, which POSIX makes invisible to holders
   of the inode.
2. `CURRENT` is the only file ever replaced. It is exactly 64 bytes so one
   `pread` returns the whole old or the whole new record, never a mix; the
   record is bound to a specific manifest by its BLAKE3-256, and every
   manifest is bound to its shards by (length, body BLAKE3, built generation).
3. Generation directories are claimed with `mkdir` (atomic, `EEXIST` on
   collision), so two writers can never share a directory name even if the
   flock is ineffective on an exotic filesystem.
4. Readers open only `CURRENT` and the files a manifest names; they never
   list directories, never touch `UPDATE.lock`, `cache/`, `tmp/` or
   `.building`. The database directory can be a read-only bind mount.

### 3.2 Conventions

- All integers little-endian. swivy targets (Linux x86_64/aarch64, macOS) are
  all little-endian; a big-endian host refuses the files (header byte-order
  marker `0x0102`) rather than byte-swapping.
- Every header carries a CRC-32C (`std.hash.crc.Crc32Iscsi`) verified on
  every open (O(1)); every shard body carries a BLAKE3-256
  (`std.crypto.hash.Blake3`) verified by `db verify`, `--verify-db` and the
  builder; every shard additionally carries a **page CRC table** (one
  CRC-32C per 4 KiB body page) that the reader verifies lazily, page by page,
  on each task's first touch (§5.2, §3.7).
- Section starts are 64-byte aligned; row sizes are multiples of 8; the mmap
  base is page-aligned, so every table can be viewed as `[]const extern
  struct` without copying. Offsets inside a shard are `u32` file-relative
  (a shard is <= 4 GiB by construction: shards hold <= 16 MiB of records by
  default and <= 64 MiB with `--shard-bytes`, §4.2); offsets inside the
  manifest are `u64`. Strings are length-prefixed (`u16` for STRINGS/NAMES,
  `u8` for KEYS) so a row stores one offset, never (offset, length).
  `0xFFFF_FFFF` means "absent" for every optional offset.
- Every accessor is bounds-checked against its section (`offset + len <=
  section.len`) and alignment-checked before `@alignCast`; a violation
  yields `error.CorruptShard`, never a fault. The checks are predictable
  branches on the hot path.
- Format identity lives in three numbers stored in **every** file: the
  format major (magic byte 3), `format_minor` (additive changes only), and
  the encoding identity triple `(hash_algo, name_norm_version,
  encoders_version)`. The manifest and every shard header carry the triple;
  a shard is only ever attached to a manifest whose triple equals its own
  (§7.2). This closes the mixed-encoder hole the critics found in the
  skeleton (carry-forward and resume splicing old-encoder shards under a
  manifest that claims the new encoder).

### 3.3 `CURRENT` (64 bytes)

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 4 | magic `"Z2C"` + format_major (`0x01`) | major mismatch → "no database" + rebuild hint |
| 4 | 8 | `generation` u64 | sequence; directory is `gen-%016x` |
| 12 | 4 | reserved | zero |
| 16 | 32 | `manifest_blake3` | BLAKE3-256 of the whole `MANIFEST.swivym` |
| 48 | 8 | `manifest_len` u64 | cross-checked with `fstat` |
| 56 | 4 | reserved | zero |
| 60 | 4 | `crc32c` | over bytes [0, 60) |

### 3.4 `MANIFEST.swivym`

Header (192 bytes):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 4 | magic `"Z2M"` + format_major | |
| 4 | 2 | `format_minor` | |
| 6 | 2 | `header_len` = 192 | |
| 8 | 8 | `generation` | must equal `CURRENT.generation` |
| 16 | 8 | `previous_generation` | 0 on first build; drives GC and `db rollback` |
| 24 | 8 | `built_unix_ns` | publish time; also the supersession time of `previous_generation` |
| 32 | 4 | `hash_algo` | 1 = XxHash3-64, seed `0x5A32_0001` (`std.hash.XxHash3.hash(seed, name)`) |
| 36 | 4 | `name_norm_version` | bump when `names.zig` changes any rule |
| 40 | 4 | `encoders_version` | bump when any scheme encoder's ordering changes |
| 44 | 4 | `swivy_version` | packed semver of the builder, informational |
| 48 | 2 | `base_eco_count` | |
| 50 | 2 | `eco_count` | exact ecosystem strings |
| 52 | 4 | `shard_count` | |
| 56 | 8 | `base_eco_table_off` | |
| 64 | 8 | `eco_table_off` | |
| 72 | 8 | `shard_table_off` | |
| 80 | 8 | `string_blob_off` | |
| 88 | 8 | `string_blob_len` | |
| 96 | 8 | `total_advisories` | |
| 104 | 8 | `total_packages` | |
| 112 | 8 | `total_ranges` | |
| 120 | 2 | `byte_order` = `0x0102` | |
| 122 | 2 | `sub_bucket_bits` = 10 | 1024 sub-buckets per base ecosystem |
| 124 | 4 | `header_crc32c` | over [0, 124) |
| 128 | 64 | reserved | zero |

BASE_ECO table, `base_eco_count` × 128 bytes, sorted by `base_eco_id` (= row
index). One row per upstream download unit (`<Base>/all.zip`), e.g.
`Debian`, `Alpine`, `Red Hat`, `PyPI`:

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 2 | `base_eco_id` | |
| 2 | 1 | `default_scheme` | native scheme for `ECOSYSTEM`-typed ranges (§6.1) |
| 3 | 1 | `name_norm` | bit0 casefold, bit1 PEP 503 collapse `[-_.]+`→`-`, bit2 `_`→`-` |
| 4 | 1 | `status` | 0 fresh, 1 carried forward (unchanged upstream), 2 carried forward after failure |
| 5 | 3 | reserved | |
| 8 | 8 | `upstream_last_modified_unix` | |
| 16 | 8 | `upstream_zip_len` | |
| 24 | 8 | `built_generation` | generation that built these shards (differs from `generation` when carried forward) |
| 32 | 8 | `built_unix_ns` | |
| 40 | 32 | `upstream_zip_blake3` | incremental-skip key when the ETag is weak or missing |
| 72 | 4 | `name_off` | STRINGS: `"Debian"` |
| 76 | 4 | `shard_first` | index into SHARD table; a base ecosystem's shards are contiguous |
| 80 | 4 | `shard_count` | |
| 84 | 4 | `eco_first` | index into ECO table; contiguous |
| 88 | 4 | `eco_count` | |
| 92 | 4 | `upstream_url_off` | STRINGS |
| 96 | 4 | `upstream_etag_off` | STRINGS or absent |
| 100 | 4 | `zip_entry_count` | |
| 104 | 4 | `advisory_count` | |
| 108 | 4 | `package_count` | |
| 112 | 4 | `range_count` | |
| 116 | 4 | `dropped_git_ranges` | data-quality counters for `db status` |
| 120 | 4 | `raw_fallback_rows` | |
| 124 | 4 | reserved | |

ECO table, `eco_count` × 16 bytes, sorted by `(base_eco_id, name bytes)`. One
row per distinct `affected[].package.ecosystem` string seen in the corpus
(`"Debian:12"`, `"Alpine:v3.20"`, `"Ubuntu:22.04:LTS"`,
`"Red Hat:rhel_eus:9.4::appstream"`, `"PyPI"`):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 2 | `eco_id` | global, dense |
| 2 | 2 | `base_eco_id` | text before the first `:` (OSV's own rule, §4.3) |
| 4 | 1 | `scheme` | native scheme; equals the base default unless overridden by data |
| 5 | 3 | reserved | |
| 8 | 4 | `name_off` | STRINGS: the full string |
| 12 | 4 | `advisory_count` | |

SHARD table, `shard_count` × 80 bytes, sorted by `(base_eco_id, bucket_lo)`:

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 2 | `base_eco_id` | |
| 2 | 2 | `shard_index` | file name `s%03d.swivys` |
| 4 | 2 | `bucket_lo` | inclusive sub-bucket range this shard owns |
| 6 | 2 | `bucket_hi` | inclusive |
| 8 | 8 | `file_len` | must equal `st_size` |
| 16 | 8 | `built_generation` | must equal the shard header's |
| 24 | 32 | `body_blake3` | must equal the shard header's (32-byte compare at open, no rehash) |
| 56 | 4 | `package_count` | |
| 60 | 4 | `range_count` | |
| 64 | 4 | `advisory_count` | |
| 68 | 4 | `hot_len` | bytes of the hot index (sections 0–2) for prefetch sizing |
| 72 | 4 | `page_crc_crc32c` | must equal the shard header's |
| 76 | 4 | reserved | |

STRINGS: `u16`-length-prefixed UTF-8. Trailer: 32-byte BLAKE3-256 over
`[0, len-32)`; `CURRENT.manifest_blake3` is the BLAKE3 of the whole file
including the trailer. The manifest is tens of KB; hashing it at open costs
microseconds.

### 3.5 Shard file `sNNN.swivys`

The first page (4096 bytes) holds the header (256 bytes) and the 16-entry
section table (256 bytes); the body starts at 4096, so body page `k` is the
file range `[4096 + 4096k, 4096 + 4096(k+1))`.

Header (256 bytes):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 4 | magic `"Z2S"` + format_major | |
| 4 | 2 | `format_minor` | |
| 6 | 2 | `header_len` = 256 | |
| 8 | 2 | `base_eco_id` | |
| 10 | 2 | `shard_index` | |
| 12 | 2 | `bucket_lo` | |
| 14 | 2 | `bucket_hi` | |
| 16 | 4 | `hash_algo` | encoding identity triple: must equal the manifest's |
| 20 | 4 | `name_norm_version` | " |
| 24 | 4 | `encoders_version` | " |
| 28 | 1 | `default_scheme` | |
| 29 | 1 | `name_norm` | bits as in BASE_ECO |
| 30 | 1 | `flags` | bit0 has raw-fallback rows, bit1 has exact-version lists |
| 31 | 1 | reserved | |
| 32 | 2 | `byte_order` = `0x0102` | |
| 34 | 2 | `sub_bucket_bits` | |
| 36 | 4 | `package_count` n | |
| 40 | 4 | `bucket_count` m | power of two, `m >= 2n` (load <= 0.5) |
| 44 | 4 | `run_count` | |
| 48 | 4 | `range_count` | |
| 52 | 4 | `advisory_count` | |
| 56 | 4 | `list_count` | exact-version lists |
| 60 | 4 | `page_count` | body pages covered by PAGE_CRC |
| 64 | 8 | `file_len` | |
| 72 | 8 | `built_generation` | |
| 80 | 8 | `built_unix_ns` | |
| 88 | 32 | `upstream_zip_blake3` | the input this shard was built from (resume/reuse key) |
| 120 | 32 | `body_blake3` | over `[4096, file_len)` |
| 152 | 4 | `hot_len` | bytes of sections 0–2 |
| 156 | 4 | `page_crc_crc32c` | CRC-32C over the PAGE_CRC section |
| 160 | 4 | `header_crc32c` | over `[0, 160)` |
| 164 | 92 | reserved | zero |

Section table at 256: 16 × `{ off: u64, len: u64 }`. Sections in file order:

| # | section | row / encoding | notes |
|--:|---------|----------------|-------|
| 0 | BUCKETS | `m` × 8 B `{ fp: u32, pkg_idx: u32 }` | open addressing, linear probing; `pkg_idx = 0xFFFF_FFFF` = empty. **hot** |
| 1 | PKG | `n` × 32 B (below) | in bucket-index order `(h & (m-1), h)`, so a slice of the inventory sorted the same way walks PKG sequentially. **hot** |
| 2 | NAMES | `u16`-prefixed normalised names | PKG order, so a probe's name compare is one sequential read. **hot** |
| 3 | RUNS | `run_count` × 16 B | one run per (package, exact ecosystem); runs of a package are contiguous, sorted by `eco_id` |
| 4 | RANGES | `range_count` × 16 B | rows of a run are contiguous, sorted by `(advisory_idx, lo_key bytes)` |
| 5 | KEYS | `u8`-prefixed version keys | deduplicated per shard; laid out in first-use order so a run's keys stream |
| 6 | LISTS | `{ count: u32, key_off: [count]u32 }` | exact-version lists sorted by key bytes (binary search) |
| 7 | ADVISORY | `advisory_count` × 32 B | sorted by id bytes; deduplicated per shard |
| 8 | ALIASES | `u32` STRINGS offsets | contiguous per advisory |
| 9 | STRINGS | `u16`-prefixed UTF-8 | ids, aliases, raw version strings, CVSS vectors, `modified` text, summaries (<= 512 B) |
| 10 | RANGE_RAW | `range_count` × 8 B `{ lo_str: u32, hi_str: u32 }` | raw bound strings for reporting, raw-compare fallback and re-encoding |
| 11 | PAGE_CRC | `page_count` × `u32` | CRC-32C of every body page of sections 0–10; page-aligned start; itself covered by `page_crc_crc32c` |
| 12–15 | reserved | | future: sorted-name array for prefix scans, per-eco statistics |

PKG row (32 B):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 8 | `name_hash` | full 64-bit hash of the normalised name; compared before the byte compare |
| 8 | 4 | `name_off` | NAMES |
| 12 | 2 | `name_len` | lets the compare skip the prefix load |
| 14 | 2 | `run_count` | |
| 16 | 4 | `run_first` | RUNS index |
| 20 | 4 | `range_total` | for `db status` |
| 24 | 1 | `schemes_mask` | bitset of schemes appearing in this package's rows (usually one bit) |
| 25 | 7 | reserved | |

BUCKET entry (8 B): `fp = @truncate(u32, h >> 22)` (hash bits 22–53) and
`pkg_idx`. The table index uses hash bits 0–21 (`h & (m-1)`, `m <= 2^22`)
and the sub-bucket uses bits 54–63, so the three bit fields are disjoint:
a fingerprint keeps its full 32 bits of entropy inside a shard (the
skeleton's CHD used the same bits for routing and bucketing, which the
critics flagged).

RUN row (16 B): `eco_id: u16`, `scheme: u8` (native scheme for this run's
`ECOSYSTEM` rows), `flags: u8`, `range_first: u32`, `range_count: u32`,
`reserved: u32`.

RANGE row (16 B):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 4 | `advisory_idx` | ADVISORY index |
| 4 | 4 | `lo_key` | KEYS offset of the `introduced` key; absent = unbounded below (`introduced: "0"`) |
| 8 | 4 | `hi_key` | KEYS offset of the upper bound; for `kind = 4` the LISTS offset |
| 12 | 1 | `kind` | 0 open above, 1 `fixed` (exclusive), 2 `last_affected` (inclusive), 3 `limit` (exclusive), 4 exact-version list |
| 13 | 1 | `scheme` | 1 semver for `SEMVER`-typed ranges, else the run's native scheme (§6.1) |
| 14 | 1 | `flags` | bit0 `lo_key` is a STRINGS offset of a raw string (native comparator), bit1 same for `hi_key` |
| 15 | 1 | reserved | |

ADVISORY row (32 B):

| off | size | field | notes |
|----:|-----:|-------|-------|
| 0 | 4 | `id_off` | STRINGS (`CVE-…`, `GHSA-…`, `DSA-…`, `PYSEC-…`) |
| 4 | 4 | `alias_first` | ALIASES index |
| 8 | 4 | `modified_str_off` | STRINGS, RFC 3339 as OSV sends it (`types.Vulnerability.modified` is a copy of it) |
| 12 | 4 | `summary_off` | STRINGS or absent |
| 16 | 4 | `cvss_vector_off` | STRINGS or absent |
| 20 | 4 | `published_unix` | seconds |
| 24 | 2 | `cvss_x10` | score × 10, 0 = none (computed from the vector at build time; CVSS 3.x/4.0) |
| 26 | 2 | `alias_count` | |
| 28 | 1 | `severity_class` | 0 unknown, 1 low, 2 medium, 3 high, 4 critical |
| 29 | 1 | `severity_source` | 0 none, 1 cvss_v3, 2 cvss_v4, 3 database_specific |
| 30 | 1 | `flags` | reserved (withdrawn advisories are never written) |
| 31 | 1 | reserved | |

### 3.6 Pack file (builder-private, `tmp/<gen>/<Eco>/pKK-NNNN.pack`)

Never read by scanners; deleted after the generation is published. Header:
magic `"Z2PK"`, `format_major`, encoding identity triple, `sub_bucket_bits`,
`record_count`, then a 1025-entry `u64` offset directory (records of
sub-bucket `b` occupy `[dir[b], dir[b+1])`), then the records sorted by
sub-bucket. One record per `(advisory, affected entry)`: the full 64-bit
name hash, exact `eco_id`, normalised name, advisory metadata (id, aliases,
modified, published, severity, summary), and the flattened rows (kind,
scheme, encoded lo/hi keys or raw strings, raw text). Everything a shard
needs and nothing else, so shard building never touches JSON. Records carry
the full hash, not a sub-bucket number, so a pack survives a change of
`sub_bucket_bits` or shard plan (the per-core proposal's packs did not).

### 3.7 Checksum and version summary

| what | verified when | cost |
|------|---------------|------|
| `CURRENT` crc32c | every open | ns |
| manifest header crc + whole-file BLAKE3 vs `CURRENT` | every open | µs |
| shard header crc, `file_len == st_size`, encoding triple, generation and BLAKE3 equality with the manifest row, section bounds vs counts | every open | ns per shard |
| shard PAGE_CRC table vs `page_crc_crc32c` | every open | ~50 µs per 64 MiB shard (64 KiB table) |
| body page CRC-32C | lazily, on a task's first touch of that page | ~2 µs per 4 KiB page; cost ∝ pages touched, never ∝ corpus |
| shard body BLAKE3 | `db verify`, `--verify-db`, builder after write | ~0.3 s per GB per core |

Page-granular verification is what makes US4.2 true on the scan path: a
corrupt byte in a key, a row or a name cannot influence a result, because
the page it lives in is checked before its first use by each task
(`error.CorruptShard` for that base ecosystem, online fallback unless
`--db-only`). It costs ~5–10 % of probe time on a warm cache (§10.1) and
nothing per probe once a page has been seen by that task.

Format evolution: a `format_major` bump makes every reader treat the
database as absent (online fallback + hint) and every builder do a full
rebuild from cached zips; `format_minor` bumps may only add sections or use
reserved fields. Bumping `encoders_version` or `name_norm_version` forces a
full rebuild of every base ecosystem; bumping `hash_algo` likewise. All
three are compared shard-by-shard at open and at carry-forward time (§7.2).

---

## 4 Sharding and query routing

### 4.1 Keys

Three keys, deliberately decoupled:

1. **Base ecosystem** (`"Debian"`, `"Alpine"`, `"Red Hat"`, `"PyPI"`) — the
   text before the first `:` of `affected[].package.ecosystem`. It is the
   upstream download unit (`<Base>/all.zip` is the union of all release
   variants), the carry-forward unit (FR-008), the shard directory, and the
   default version scheme selector. One `BASE_ECO` row each.
2. **Name hash** — `h = XxHash3_64(seed = 0x5A32_0001, normalise(base, name))`.
   The top `sub_bucket_bits = 10` bits select one of 1024 *sub-buckets*; a
   shard owns a contiguous, non-overlapping range `[bucket_lo, bucket_hi]`
   of them; bits 0–21 index the shard's open-addressed name table; bits
   22–53 are the fingerprint stored beside each table entry. The mapping
   name → sub-bucket is fixed for the life of the format, so neither the
   core count of the build machine nor the core count of the reader nor the
   number of shards a generation happens to have ever remaps a key (graft
   from the generational-segment proposal). What varies per generation is
   only how sub-buckets are grouped into files, and the manifest records
   that grouping.
3. **Exact ecosystem** (`"Debian:12"`, `"Alpine:v3.20"`) — stored on each
   package's *runs* inside the shard (graft from the per-core proposal), so
   one probe serves both OSV query semantics (§4.3) without duplicating rows
   under two ecosystems.

An advisory that affects packages in several base ecosystems is written
into each base ecosystem's shards; one that affects several packages in one
ecosystem is written into every shard those packages route to (spec edge
case). Advisory metadata is small (32 bytes plus strings), and
self-contained shards mean a probe never follows a pointer out of its file.

### 4.2 Shard sizing (build time, §8.4)

The partition stage measures exactly how many bytes of records landed in
each of the 1024 sub-buckets (every pack carries a per-sub-bucket offset
directory). The shard planner then walks sub-buckets in order and closes a
shard whenever adding the next sub-bucket would exceed `shard_bytes`
(default 16 MiB of records) — subject to a minimum count for big
ecosystems so that the build (one task per shard) can use every core:

```
S_min  = if (total_bytes > 4 MiB) min(cpu_count, 1024) else 1
target = clamp(max(ceil(total_bytes / shard_bytes), S_min), 1, 1024)
```

`--shards N` overrides the target and `--shard-bytes` (<= 64 MiB) the
size. Tiny ecosystems (most of OSV's ~40) become one shard; Debian, Ubuntu,
Red Hat, PyPI, npm, Maven, Go become `cpu_count` or more. Because sizing is
driven by *measured* record bytes rather than an estimate from the previous
manifest or from the zip entry count, the first build on a fresh machine is
sized exactly like every later one (this retires the skeleton's
"first-build oversized shard" flaw), and the memory of a shard build task
is bounded by `≈ 3 × shard_bytes` regardless of corpus size (§8.9). At 10x
corpus the same rule yields more shards, never bigger ones, up to 1024 ×
16 MiB per base ecosystem. A single sub-bucket is at most ~1/1024 of an
ecosystem (a few MB at 10x), so no sub-bucket can exceed a shard.

### 4.3 Ecosystem resolution — OSV's semantics, reproduced

OSV.dev indexes every affected entry under its full ecosystem string *and*
under the base (text before the first `:`). A query with a release-qualified
ecosystem (`"Debian:12"`) matches only entries carrying exactly that string;
a query with the bare base (`"Debian"`) matches every variant. Strata
reproduces this exactly:

- `Db.open` builds a small sorted table `eco_string → (base_eco_id, eco_id)`
  from the manifest's ECO table plus `base_string → base_eco_id`.
- A query ecosystem containing `:` resolves to `(base_eco_id, eco_id)` and
  the probe selects the single run with that `eco_id`; a query without `:`
  resolves to `(base_eco_id, all)` and the probe scans every run of the
  package.
- A query ecosystem that resolves to nothing (`"Ubuntu:22.04"` when the
  corpus only has `"Ubuntu:22.04:LTS"`; `"Red Hat:9"` versus Red Hat's
  CPE-like strings — both are what `osrelease.zig` emits today) is **not** a
  silent miss: the package is counted under
  `ScanResult.unresolved_ecosystems`, logged once per distinct string, and
  reported by `--timings` and the JSON report. This keeps SC-004 parity (OSV
  returns nothing for those strings either) while making the gap visible.
- The manifest's ECO table is the ground truth of which strings exist; `swivy
  db status --ecosystems` prints them. Whether the scanner should *expand* a
  swivy-produced string to the OSV spellings (`"Ubuntu:22.04"` →
  `"Ubuntu:22.04:LTS"`, `"Red Hat:9"` → every `"Red Hat:…:9.*"` string) is a
  query-side policy decided by fixtures against Trivy and OSV (§13, Q1);
  the reader exposes `Db.expandEcosystem(prefix)` (all ECO rows whose string
  starts with `prefix ++ ":"`) so that policy needs no format change.

### 4.4 Name normalisation and the inventory contract

`names.normalise(base_eco, name, &buf)` is one pure function used by builder
and reader, selected by the `BASE_ECO.name_norm` bits and versioned by
`name_norm_version`:

| base ecosystem | rule |
|----------------|------|
| PyPI | PEP 503: casefold, collapse runs of `-`, `_`, `.` to `-` |
| NuGet, Packagist | casefold |
| crates.io | `-` and `_` are equivalent: map `_` → `-` |
| npm, Go, Maven (`group:artifact`), RubyGems, Hex, Pub | as-is (case-sensitive registries) |
| Alpine, Debian, Ubuntu, rpm family (Red Hat, Rocky Linux, AlmaLinux, openSUSE, SUSE, Mageia, Photon OS, Amazon Linux, Fedora) | as-is |

The bits are fixed per base ecosystem in `names.zig`, not inferred from
data, so a name can never hash differently in two generations (the
skeleton's "casefold by observation" would have let that happen). Names
longer than 512 bytes are an error (`error.NameTooLong`), never truncated
(truncation would hash to a different name). The buffer is on the stack.

**Inventory contract (what the scanner must pass).** OSV keys OS advisories
on *source* packages: Debian/Ubuntu on the dpkg `Source:` name (and, when
`Source: name (version)` carries one, the source version), Alpine on the
`o:` origin package of the installed db, and rpm-based feeds on the
`SOURCERPM`-derived name for some distros. `pkgdb.zig` extracts none of
these today. `types.Package` gains `source_name: ?[]const u8` and
`source_version: ?[]const u8`, filled by `pkgdb.zig` in this wave; the
matcher queries `(source_name orelse name, source_version orelse version)`
for dpkg and apk ecosystems. The rpm policy (binary vs source name) is
decided by the parity fixtures (§13, Q2). This is the single largest known
parity risk and it lives outside the database; the database merely makes
both names cheap to try.

### 4.5 Routing the inventory

Routing has a parallel phase and a serial phase so that its serial part is
O(n) with a tiny constant (US3's 5x at 50 000 packages depends on it):

```zig
// phase 1, T route tasks, each owning q[lo..hi] exclusively (no shared writes)
for (pkgs[lo..hi], q[lo..hi]) |pkg, *out| {
    const eco = db.resolveEcosystem(ecoString(pkg, os_release)) orelse { out.* = .unresolved; continue; };
    const name = names.normalise(eco.base, pkg.source_name orelse pkg.name, &buf) catch { out.* = .bad_name; continue; };
    const h = std.hash.XxHash3.hash(seed, name);
    const shard = db.route[eco.base].shard_of[h >> 54];          // 1024-entry u16 table per base ecosystem
    out.* = .{ .h = h, .shard = shard, .slot = bucketSlot(db, shard, h), .eco = eco, .pkg = i };
}
// phase 2, parent, serial: one counting-sort pass by key (shard, slot) into order[], then
// cut order[] into T contiguous ranges at the points where the running count crosses i·n/T
```

`slot` is the top 6 bits of the package's bucket index in its shard, so a
task's slice walks the BUCKETS, PKG and NAMES sections of one shard in
increasing address order; consecutive lookups hit adjacent cache lines and
pages, and the union of all tasks' slices touches each hot page about once.
Each task owns a disjoint slice of the sorted inventory, so there is no
queue, no atomic counter and no work stealing. Balancing is by package
count, so a Debian-only image is spread over `T` tasks even though it uses
one ecosystem (this is why the per-core proposal's "mix all ecosystems into
every shard" was unnecessary, §12). `T = clamp(ceil(n / 64), 1,
options.parallel)` where `options.parallel` defaults to the CPU count
(§5.4).

The spec's "more cores than shards" edge case disappears: tasks are ranges
over the inventory, not shards, so a 64-core reader against a 1-shard
Alpine database still runs 64 ways (§14, FR-005/FR-011).

---

## 5 Read path

### 5.1 `Db.open(io, gpa, db_dir, needed_base_ecosystems)` — once per scan

Called by `scanImageTar` after the inventory stage, when the set of base
ecosystems present in the image is known (1–3 for OS images, more after
wave 5), so only their shards are opened.

1. `openat(db_dir, "CURRENT")`, `readPositionalAll` of 64 bytes, verify
   magic/major/crc. `ENOENT` → `error.NoDatabase` (online fallback + hint,
   or fatal under `--db-only`).
2. `Dir.openDir(db_dir, "gen-%016x")` → `gen_dir`. From here on every open is
   relative to `gen_dir`, so this reader can only ever see files of one
   generation, whatever the writer does meanwhile.
3. Open `MANIFEST.swivym`, `stat` (`size == manifest_len`), map it read-only,
   verify header crc and BLAKE3 == `CURRENT.manifest_blake3`; parse tables
   into the scan arena (ecosystem lookup table, per-base 1024-entry
   `shard_of` routing tables). Freshness: if `built_unix_ns` is older than
   `--db-max-age` (default 7 days) the scan warns and, per FR-010, falls
   back online unless `--db-only` (§13, Q6).
4. For each needed base ecosystem and each of its shards: open, `stat`
   (`size == file_len`), `File.createMemoryMap(io, .{ .len = file_len,
   .protection = .{ .read = true, .write = false }, .populate = false })`
   — a `MAP_SHARED` read-only mapping (`SHARED_VALIDATE` on Linux) that
   shares page-cache pages with every other process, no copy — then verify
   header crc, encoding triple, `built_generation`, `body_blake3` and
   `page_crc_crc32c` against the manifest row, verify that every section
   lies inside the file and every row table matches its count, and CRC the
   PAGE_CRC section (64 KiB per 64 MiB shard). Close the fd: the mapping
   keeps the inode alive.
5. Prefetch policy: the parent knows how many packages route to each shard
   (§4.5). Shards with >= 32 routed packages get
   `std.posix.madvise(MADV_WILLNEED)` on `[4096, 4096 + hot_len)` (bucket
   table + package rows + names, ~64 B per package, so ~1.3 MB for a
   20 000-package shard); everything else faults lazily, about 2–4 pages per
   hit. Nothing ever prefetches cold sections wholesale, so cold-start I/O
   scales with the inventory, not with the corpus (this retires the
   per-core proposal's "WILLNEED the whole database" flaw).
6. Any `ENOENT` at steps 2–4, or a generation mismatch, means the writer
   flipped `CURRENT` and reclaimed the generation we were opening (§7.4).
   Unmap everything, close `gen_dir`, and restart at step 1; give up after
   8 rounds with `error.DbUnavailable`. `CURRENT` unchanged but a file
   missing or a checksum wrong → `error.CorruptDb` (→ online fallback unless
   `--db-only`, US4).

Opening ~30–60 files costs ~1–2 ms. The resulting `Db` is an immutable
struct of `ShardView { base: [*]align(4096) const u8, sections: [16][]const
u8, hdr: *const ShardHeader, buckets: []const Bucket, pkgs: []const PkgRow,
runs: []const RunRow, ranges: []const RangeRow, page_crc: []const u32, … }`
plus the routing tables. After `open` returns nothing in `Db` is written
again; tasks receive `*const Db`. `std.posix.madvise` and the directory
`fsync` on the write side are the only calls outside `std.Io` (Complexity
Tracking entries).

### 5.2 Per-package probe (inside a task)

```
lookup(db, q) — zero locks, zero heap allocation, stack buffers only
  a. shard = db.shards[q.shard]; if q.shard changed since the previous package: (re)load
     the shard view into locals and select this task's page bitmap for the shard (§5.3).
  b. key encoding is lazy per (package, scheme): `keys: [2]?[256]u8` on the stack, filled
     the first time a run/row of that scheme is met (schemes_mask says which, usually one).
  c. i = h & (m-1); fp = @truncate(h >> 22)
     loop:  e = shard.buckets[i]                                ── 1 cache line (page-checked)
            if e.pkg_idx == EMPTY → miss (definite)
            if e.fp == fp:
                p = shard.pkgs[e.pkg_idx]                       ── 1 cache line
                if p.name_hash == h and
                   eql(names[p.name_off..][0..p.name_len], q.name) → found   ── 1 cache line
            i = (i+1) & (m-1)
     Load <= 0.5 ⇒ expected probes ≈ 1.5; a false fp match (p ≈ 2⁻³²) costs one extra row read.
  d. runs = shard.runs[p.run_first..][0..p.run_count]           ── 1 cache line (<= a few dozen)
     for each run: skip unless q.eco is `all` or run.eco_id == q.eco.id
       for each row in shard.ranges[run.range_first..][0..run.range_count]: ── 4 rows per line
         key = keys.get(row.scheme) orelse encodeNow(...) orelse { unencodable installed
               version: only raw rows and exact lists can still match; count it }
         lo_ok = row.lo_key == ABSENT or cmp(key, row.lo) >= 0
         hi_ok = switch (row.kind) { .open => true, .fixed, .limit => cmp(key, row.hi) < 0,
                                     .last_affected => cmp(key, row.hi) <= 0,
                                     .exact_list => binarySearch(lists[row.hi], key) }
         cmp = memcmp of the u8-prefixed key bytes, or, when the row's raw flag is set,
               the native comparator on the raw string (rare, counted)
         if lo_ok and hi_ok and row.advisory_idx != last_hit_adv:   // rows sorted by advisory
             hits.push(.{ .pkg = q.pkg, .shard = q.shard, .adv = row.advisory_idx, .row = idx })
             last_hit_adv = row.advisory_idx
```

A miss costs one dependent cache line (bucket) and, for the ~40 % of
probes whose bucket is occupied by a different key, the same line decides
(fingerprint mismatch) — no row read unless the 32-bit fingerprint
collides. A hit costs about 6–12 lines: bucket, row, name, runs, one to
three lines of range rows (5–50 rows × 16 B, sequential, prefetcher-
friendly) and one to four key lines (a run's keys are laid out
contiguously). `hits` is an inline `[256]Hit` on the task's slot with spill
to the task arena (pre-sized with one 128 KiB chunk by the parent, so even
the spill does not reach the backing allocator in the common case).

### 5.3 Page-granular integrity on the hot path

Every accessor that dereferences a body offset first computes the body
page `k = (off - 4096) >> 12` and tests bit `k` of this task's bitmap for
the shard. A clear bit means this task has not yet verified that page: it
CRC-32Cs the 4 KiB page, compares with `PAGE_CRC[k]`, sets the bit on
success or records `error.CorruptShard` in its slot and returns on failure.
Sequential scans (range rows, keys of a run) test once per page transition,
not per row. Bitmaps live in the task arena, allocated once per (task,
shard) on first touch (2 KiB for a 64 MiB shard) from the pre-sized chunk;
they are the only allocation the probe loop can perform and it happens at
most once per shard per task. Tasks never share bitmaps, so verification
state needs no synchronisation; a page touched by several tasks is checked
once per task, which the sorted, contiguous partition makes rare (§4.5).

### 5.4 Why the match path has zero locks and zero allocation

- **Everything read is immutable.** Every dereference is into a read-only
  mapping of an inode that no process will ever write again (files are
  written under a temporary name, renamed once, never reopened for writing)
  or into the `Db` struct, which the parent finishes building before the
  first `spawn` and only reads afterwards. There is no cache, no lazy
  initialisation, no reference count, no atomic, no `std.log` call and no
  `Io` call inside the probe loop. The compiler may hoist any load.
- **Everything written is private.** A task writes only to its own
  `MatchSlot { hits: [256]Hit, spill: ArrayList(Hit), arena, bitmaps,
  counters, err }` (Constitution II). Slots are allocated with
  `align(std.atomic.cache_line)` so no two tasks share a cache line (the
  critics' false-sharing point applies to today's `OsvSlot` too and is
  fixed in passing).
- **No allocation on a miss, none on the first 256 hits per task, and one
  bounded bitmap allocation per shard per task.** Version keys and
  normalised names live in stack buffers. Spill, bitmaps and
  materialisation go to the task arena, backed by `std.heap.smp_allocator`,
  whose fast path is a per-thread slab guarded by an uncontended `tryLock`;
  because arenas are pre-sized, the hot loop never reaches it.
- **Task shape matches the runtime.** `Io.Threaded.groupConcurrent` takes
  `Threaded.mutex` on every spawn and spawns a new OS thread when no worker
  is idle (`lib/std/Io/Threaded.zig`, `groupConcurrent`; the pool's
  `async_limit` defaults to `cpu_count - 1`); `spawn` falls back to
  `group.async`, which may run the task inline. Spawning one task per 256
  packages, as the skeleton proposed, would either oversubscribe an 8-core
  box with 40 threads or degrade to inline serial execution. Strata spawns
  `T ≈ cores` tasks per phase (~16 mutex acquisitions per scan, one worker
  per core), and stays correct for any `T` (any partition of the inventory
  works) and any number of processes, which is what "many consumers in
  parallel" requires. The `async` fallback (single-threaded `Io`) runs the
  same ranges serially and produces identical results.
- **Across processes there is no reader-side state at all.** Readers never
  create, write, lock or delete anything; N processes map the same inodes
  and the kernel keeps one physical copy in the page cache. The only shared
  mutable structure is the page cache itself, serialised by the kernel
  (§5.6). An updater running at the same time only ever adds new names and
  renames `CURRENT`; a reader that has finished `open` cannot observe it.

### 5.5 Merge and result lifetime

After `group.await(io)` the parent walks the slots in order, groups hits by
package (they arrive grouped because the inventory was sorted and each task
processed its slice in order), and materialises `types.Finding { package,
vulns: []Vulnerability { id, modified } }` into the caller's arena, copying
the id and `modified` bytes out of the mapping exactly as Stage 3 copies
querybatch results today. Wave 6 enrichment (severity class, CVSS, aliases,
smallest fixed version above the installed one) is read in the same merge
step while the mappings are still alive and copied likewise, so `Db.close`
can run before the report stage and no result ever points into a mapping
(the per-core proposal's zero-copy result slices were a use-after-unmap
foot-gun for every future caller). `ScanResult` gains `db_generation:
?u64`, `unresolved_ecosystems: usize`, `unparseable_versions: usize` and
`db_fallback: []const []const u8` (base ecosystems that went online).

### 5.6 What the kernel still does, stated honestly

- First touch of a mapped page is a minor fault even with a warm page
  cache; a 10 000-package scan touches ~5–20 k pages. On Linux >= 6.4
  file-backed faults use per-VMA locks (one VMA per shard file) and do not
  contend on `mmap_lock`; on older kernels they take `mmap_lock` for read,
  which only conflicts with concurrent `mmap`/`munmap`/arena growth in the
  same process, none of which the match loop does (arenas are pre-sized;
  all mappings are created before the group starts). Huge pages are not
  assumed for file mappings.
- A cold page cache (fresh CI runner, first scan after boot) is disk-bound:
  ~2–4 random 4 KiB reads per hit. SC-003 is a warm-cache target (§10, §14).
- Page-cache pages are charged to the cgroup that faults them; a memory-
  limited container scanning a large corpus will reclaim and refault. The
  hot index of a typical scan is a few MB; cold rows are touched only for
  packages that have advisories.
- `Db.open` performs ~30–60 `open`+`mmap` calls (each takes `mmap_lock` for
  write for microseconds) before any task exists. One `Db` per scan; never
  one per task.
- During an update on the same host, the writer's 0.5–1 GB of new pages
  compete for disk bandwidth and page cache with running scans. That is
  interference, not blocking; §8.9 bounds it (`fadvise`-style drop of
  written pages is not available through `std.Io`, so the writer rate-limits
  by wave width instead).

---

## 6 Version matching

### 6.1 Storage: how OSV `affected[]` becomes rows

For every non-withdrawn advisory and every `affected[]` entry whose
`package.ecosystem` has a `BASE_ECO` row:

- Each `ranges[]` of type `ECOSYSTEM` or `SEMVER` is flattened into
  intervals. Events are first sorted by their encoded key (native comparator
  for unencodable strings; file order if incomparable — the OSV schema only
  says events *should* be sorted), then swept: `introduced` opens an
  interval (`"0"` = unbounded below → `lo_key` absent); the next `fixed`
  closes it exclusively (`kind = 1`), `last_affected` inclusively
  (`kind = 2`), `limit` exclusively (`kind = 3`); an `introduced` with no
  closer is open above (`kind = 0`). Several `introduced` before one closer
  each get that closer. One RANGE row per interval.
- `ranges[]` of type `GIT` are dropped and counted (`dropped_git_ranges`):
  commits cannot be matched against installed packages.
- `versions[]` is **always** stored, as one `kind = 4` row per affected
  entry pointing at a sorted exact-version list, whether or not ranges
  exist. OSV's matcher treats a version as affected if it is inside any
  range *or* listed in `versions`; storing both keeps parity when the two
  disagree (PyPI enumerations are the common case). Rows are OR-ed.
- Rows are grouped into one RUN per `(package, exact ecosystem)` and sorted
  by `(advisory_idx, lo_key bytes)`, so match-time deduplication is an
  adjacent compare and a package's probe streams sequentially.
- Withdrawn advisories (`withdrawn` set) are excluded at build time; there
  is no read-time check.

**Scheme selection** happens once per row at build time and is stored in
`RANGE.scheme`:

| OSV range type | scheme |
|----------------|--------|
| `SEMVER` | 1 semver, whatever the ecosystem |
| `ECOSYSTEM` | the base ecosystem's native scheme: Alpine, Wolfi, Chainguard → 4 apk; Debian, Ubuntu → 2 dpkg; Red Hat, CentOS, Fedora, Rocky Linux, AlmaLinux, Amazon Linux, openSUSE, SUSE, Mageia, Photon OS → 3 rpm; PyPI → 5 pep440; Maven → 6 maven; RubyGems → 7 gem; Go → 8 gomod; npm, crates.io, Hex, Pub → 1 semver; anything else → 0 none |

Scheme 0 (`none`) rows match only through exact-version lists or raw string
equality; `db status` lists ecosystems stored with scheme 0 so wave 5 can
add comparators (NuGet's 4-part case-insensitive versions and Composer's
`dev-` branches are known divergences and are *not* mapped to semver).
At query time the task reads `run.scheme`/`row.scheme` and encodes the
installed version once per distinct scheme it meets for that package
(usually one, occasionally two: native + semver) into stack buffers. rpm
inventories pass `epoch:version-release` (as `pkgdb.zig` already folds
it), dpkg passes the `Version:` field, apk the `V:` field; a missing epoch
is normalised to `0` by the dpkg and rpm encoders on both sides.

### 6.2 The precomputation: order-preserving byte keys

Every stored bound is converted at build time into a byte string whose
unsigned lexicographic (`memcmp`) order equals the scheme's native order;
the installed version is encoded once per scheme at query time by the same
function; containment is then one or two `memcmp`s and the read path
contains no version-parsing logic. Building blocks shared by all encoders:

- `num(x)` = `[0x20][len: u8][decimal digits, leading zeros stripped]`;
  zero is `[0x20][0x00]`. Length-then-digits order is numeric order. More
  than 255 digits → the string is rejected.
- `alpha(s)` = `[type byte][ranked bytes…][0x00]`: a proper prefix sorts
  lower because `0x00` is below every ranked byte.
- Sentinels: `0x01` "sorts before end-of-component" (`~`), `0x02` END,
  `0x03` "after end, before any component" (rpm `^`), `0xF0` +∞. Type bytes
  are >= `0x04` so a sentinel never collides with a component.
- **Padding where the native order needs it.** `memcmp` makes a proper
  prefix sort *below* the longer key. Wherever a scheme says a missing
  component compares *above* something that can be present (RubyGems'
  string segments and Maven's qualifiers sort below "absent"), the key is
  padded to a fixed number of slots with an explicit absent byte, so no key
  is ever a prefix of another at a compared position.
- Keys are <= 255 bytes (`u8` length prefix). A string the encoder cannot
  represent — outside the scheme's grammar, too long, or (Maven) outside
  the proven subset — is **rejected**, never guessed: the row is written
  with the raw flag and the raw string, and the read path calls the native
  comparator for that row (`raw_fallback_rows` is a data-quality metric;
  target < 0.1 %).

Each scheme ships (a) a native comparator ported from the reference
implementation (needed anyway for raw rows and as the oracle) and (b) the
encoder. The two are held together by the gates in §6.4.

### 6.3 Per-scheme rules

The rules below are the ones the critics found wrong or missing in the three
proposals, restated from the reference implementations. Rank values are
illustrative; the vendored vectors, not this table, are the arbiter.

**dpkg** (`[epoch:]upstream[-revision]`, `dpkg/lib/dpkg/version.c`). Epoch
numeric (missing = 0). `upstream` and `revision` are each compared by
`verrevcmp`: alternating non-digit / digit runs, starting with a non-digit
run; non-digit characters order as `~` < end-of-run < letters (ASCII) <
everything else; digit runs compare numerically with an empty run = 0. A
missing revision is `""`, and `"" == "0"`, so `1.0` equals `1.0-0`. Key:
`num(epoch) ‖ pairs(upstream) ‖ END ‖ pairs(revision or "0") ‖ END`, each
pair `[ranked non-digit bytes: '~'→0x01, letters→0x10.., others→0x80+][END
0x02][num(digits, empty = 0)]`. The END after `pairs()` is the empty
non-digit run of a next pair the string does not have, which is what makes
`1.0~rc1 < 1.0 < 1.0a < 1.0.0`; `~` is the only byte below END, and it is
exactly the byte that must sort below end-of-string. Vectors: dpkg's
`t-version` suite.

**rpm** (`[epoch:]version[-release]`, `rpmvercmp`). Epoch numeric (missing =
0); version and release each by `rpmvercmp`; a missing release compares
below any present release (rpm's `compare_values`; OSV parity fixture, §13
Q3). `rpmvercmp` splits on every non-alphanumeric character except `~` and
`^` into segments that are entirely digits or entirely letters — segments
are **not** alternating, so `1.a.b` has three segments and the k-th segment
of each side is compared whatever its type, and separators do not count, so
`1.a == 1a` — and at each position orders `~` < end < `^` < alpha segment <
numeric segment ("numeric segments are always newer than alpha segments");
alpha segments compare by `strcmp`, numeric by value with leading zeros
stripped. Key: `num(epoch) ‖ segs(version) ‖ END ‖ segs(release) ‖ END` with
`~` → 0x01, END → 0x02, `^` → 0x03, alpha → `[0x10][bytes][0x00]`, numeric
→ `num`. This gives `1.0a < 1.0.1` (alpha 0x10 < numeric 0x20) and `1.0~rc1
< 1.0 < 1.0^git1 < 1.0.1`, which the skeleton's alternating-pair scheme got
wrong. Vectors: rpm's `rpmvercmp` test list (`tests/rpmvercmp.at`).

**apk** (`apk-tools src/version.c`). The comparator is token-driven:
numeric components, an optional single letter, pre-release suffixes
(`_alpha _beta _pre _rc`), post-release suffixes (`_cvs _svn _git _hg _p`),
suffix numbers and the `-r<n>` revision; anything else makes the version
invalid (rejected → raw). When both sides have the same token class the
values compare; when the classes differ, a pre-release suffix sorts below
everything including end-of-string, and otherwise the side whose next token
has the *higher* class in apk's fixed order is the *smaller* version (which
is how `1.0 < 1.0.1`, `1.0 < 1.0a` and `1.0 < 1.0_p1` all come out). Numeric
components with leading zeros are not numbers in apk: they tokenise as a
zero-count token followed by the remaining digits, so `1.01 != 1.1` and the
order among `1.0`, `1.01` and `1.001` is apk-specific. The encoder therefore
mirrors the port's token model one-to-one (`[class rank][value]` per token,
pre-release suffix ranks below END, the other classes above END in apk's
order, zero-count tokens as `[0xFF - count]`) rather than a hand-written
digit/letter table, and apk-tools' `test/version.data` (thousands of
`a < b` lines) is the mandatory gate, because inter-class order is exactly
what a hand-written table gets wrong.

**semver** (npm, crates.io, Hex, Pub, every `SEMVER`-typed range).
`num(major) num(minor) num(patch)`, then `0xFF` when there is no pre-release
(release > any pre-release) else `0x00` followed by the identifiers —
numeric `[0x10][num]`, alphanumeric `[0x20][bytes][0x00]` (spec §11.4.3:
numeric identifiers always have lower precedence) — terminated by END
`0x02` so a shorter identifier list sorts lower (§11.4.4). Build metadata is
dropped. Vectors: the semver.org §11 precedence chain
`1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta < 1.0.0-beta.2
< 1.0.0-beta.11 < 1.0.0-rc.1 < 1.0.0`, which the per-core proposal's shared
"alpha 0x10 < numeric 0x20" convention violates.

**gomod**. The semver encoder with the `v` prefix stripped (accepted with or
without it, since OSV's Go `stdlib` versions have none), missing minor/patch
implied as 0 (Go's shorthand), pseudo-versions (`v0.0.0-20200101000000-
abcdef`) as ordinary pre-releases, `+incompatible` ignored, `(devel)` and
anything else rejected. Vectors: `golang.org/x/mod/semver` tests.

**PEP 440** (`packaging.version._cmpkey`). The comparison key is the 6-tuple
`(epoch, release, pre, post, dev, local)` with sentinels, and a single
"phase byte" cannot express it (`1.0a1 < 1.0a1.post2.dev3 < 1.0a1.post2 <
1.0b1`). Key: `num(epoch) ‖ release segments as num with trailing zeros
stripped ‖ END ‖ pre ‖ post ‖ dev ‖ local` where `pre` = `0x00` (−∞) when
there is no pre-release, no post-release and a dev-release (`1.0.dev1` sorts
below every pre-release), `0xF0` (+∞) when there is no pre-release,
otherwise `[0x10 a | 0x20 b | 0x30 rc][num]`; `post` = `0x00` (−∞) if absent
else `[0x10][num]`; `dev` = `0xF0` (+∞) if absent else `[0x10][num]`;
`local` = `0x00` if absent else `[0x10]` followed by items — string items
`[0x10][casefolded bytes][0x00]` sort **below** integer items `[0x20][num]`
(`packaging` maps strings to `(-∞, s)` and ints to `(i, "")`) — and END.
The parser applies PEP 440 normalisation (`c`/`pre`/`preview` → `rc`,
`alpha`/`beta` → `a`/`b`, implicit post `1.0-1`, `rev`/`r`, leading `v`,
case, local separators `-_.` → `.`). Legacy versions that `packaging`
rejects are rejected here too (raw fallback; the native port reports them
incomparable). Vectors: `packaging`'s ordered `VERSIONS` list.

**RubyGems** (`Gem::Version#<=>`). Segments split on `.` and at
letter/digit boundaries, numeric or alphabetic; canonical segments compare
position-wise, with the shorter version padded with `0` and a string
segment sorting below any integer, so `1.0.a < 1.0 == 1.0.0 < 1.0.1` and
`3.0.0.rc1 < 3.0.0`. A padded zero cannot be expressed by "end of key" (a
prefix is always smaller under `memcmp`), so every key is padded to exactly
16 segment slots: string segment `[0x04][bytes][0x00]` < zero segment
`[0x08]` < positive segment `num`, with every numeric zero encoded as
`[0x08]`. Versions with more than 15 segments are rejected. Vectors:
RubyGems `test_gem_version.rb`.

**Maven** (`ComparableVersion`). Items are integers, qualifiers or
sub-lists (after `-`), split on `.`, `-` and digit/letter transitions;
trailing null items (`0`, `""`, `final`, `ga`, `release`) are trimmed;
qualifiers rank `alpha/a < beta/b < milestone/m < rc/cr < snapshot < ""
(release) < sp < unknown (lexical)`; comparison against a *missing* item
depends on the item's type (int `0` equals it, a qualifier compares by rank
against release, a list by its first item); a string always sorts below a
list and an integer always sorts above both. Taken together this is **not
a total order**: `1-alpha < 1 < 1.sp < 1-alpha`, and `1 < 1.0-1 <
1.0.0.alpha < 1`. No encoder can be order-preserving on the full grammar,
so the Maven encoder accepts only a *canonical subset* on which the order
is provably total — after parsing and trimming: a run of integers
(interior zeros allowed), optionally followed by one tail that is either a
qualifier item in `{alpha, beta, milestone, rc, snapshot}` with an optional
following integer, or one sub-list holding exactly that; at most 8
top-level items, nesting depth 1, no `sp`, no unknown qualifier, no
integer-first sub-list — and rejects everything else (raw fallback rows,
native port at match time). On the subset the order at every top-level
position is qualifier (by rank) < qualifier-first sub-list (by its items) <
absent = `0` < positive integer, and keys are **padded to 8 top-level
slots** (sub-lists to 2) with the absent byte so that `1.0.0.alpha1 < 1`
and `1.0.alpha < 1.0.alpha1` both hold under `memcmp`: qualifier
`[0x10..0x50]`, sub-list `[0x58][2 padded slots]`, absent / `0` = `0x60`,
positive integer `[0x80][num]`. The totality of the subset and the
correctness of the encoding are checked by an exhaustive enumeration test
over all versions of up to four items from a small alphabet (pairwise
native comparisons must be acyclic and equal to key order). Vectors:
Maven's `ComparableVersionTest` ordering lists, restricted to the subset
for the encoder and complete for the native port.

**Installed version not encodable** (`1.0+git20200101` in a semver run,
Packagist `dev-master`, garbage): every encoded row of that scheme is
skipped for that package, raw rows and exact lists are still evaluated,
and the package is counted in `ScanResult.unparseable_versions` and logged
once. Never a silent skip.

### 6.4 Correctness gates (Constitution III/IV)

1. **Reference vectors, vendored.** Each scheme's test file under
   `src/db/version/vectors/` holds the ecosystem's own ordering tests (listed
   above) plus the corner cases named in §6.3. The native port must pass
   them all.
2. **OSV parity vectors.** OSV.dev evaluates ranges with its own comparators
   (`osv/ecosystems/*` in the osv.dev repository); where those differ from
   the ecosystem reference (they do in corners), their test data is vendored
   too and parity with OSV wins, because SC-004 is parity with OSV.dev.
3. **Property test.** For every pair `(a, b)` from the vectors and from a
   deterministic fuzzer seeded with the vectors' alphabet: if both encode,
   `sign(memcmp(key(a), key(b))) == sign(native(a, b))`; if the native
   comparator says `a == b`, the keys are byte-identical. A failure is a
   build-breaking test, not a warning. For Maven the fuzzer is the
   exhaustive enumeration of §6.3.
4. **Build-time consistency check on real data** (per-core proposal). In
   every shard build task, for every run, the distinct version strings are
   sorted by key and adjacent pairs are compared with the native comparator;
   any disagreement fails that ecosystem's build (its previous shards are
   carried forward with `status = 2` and `db update` exits non-zero). Cost:
   a few million comparisons per full build, negligible. It cannot catch a
   rule both encoder and port got wrong — that is what gates 1–3 are for.
5. **Differential parity fixture.** Recorded `querybatch` responses for the
   packages of the committed image fixtures; the offline scan must produce
   the identical finding set (US1 scenario 1, SC-004).

### 6.5 Other precomputation

Keys are deduplicated per shard (thousands of rows share a `fixed`
version), so hot key lines stay cache-resident; `introduced: "0"` and open
upper bounds are absent offsets, so the common Debian/Alpine shape
"fixed only" costs one `memcmp`; rows sorted by advisory make deduplication
free; exact-version lists are sorted so membership is a binary search;
CVSS scores (3.x/4.0 calculators) and severity classes are computed at
build time; the `modified` RFC 3339 text and the raw `fixed` string are
stored so reporting does no formatting or decoding; `encoders_version`
guarantees a reader never mixes keys from two encoders (§7.2).

---

## 7 Generations: publish, pin, reclaim

### 7.1 Generation model

A generation is one directory `gen-%016x` (u64 sequence) whose contents
never change after `MANIFEST.swivym` appears. The sequence is claimed with
`mkdir(gen-<prev+1>)`; `EEXIST` means another writer (or a stale orphan)
holds that number, and the claimant retries with `+1` (bounded to 64
attempts). Immediately after `mkdir` the writer creates `.building` inside
it and takes an exclusive `flock` on it (`Io.File.lock(.exclusive)`) that it
holds until the generation is published or the process ends. The lock is
the liveness signal: a GC that wants to know whether an incomplete
directory is still being built calls `tryLock`; success means the owner is
dead (the kernel released the lock), failure means it is alive. This needs
no heartbeat thread (Constitution VI) and no pids (meaningless across
containers). A directory without `MANIFEST.swivym` is never named by
`CURRENT` and is invisible to readers.

### 7.2 Carry-forward and the encoding identity rule

Shards are copied between generations by `Dir.hardLink` (zero bytes, safe
because shards are immutable; copy fallback on `EXDEV`/`EPERM`) in three
cases: the base ecosystem's upstream is unchanged (`304`, or identical zip
BLAKE3 when the ETag is weak or missing); a rebuilt shard came out
byte-identical (body BLAKE3 equal to the previous row's); or the ecosystem
failed to download/parse and its previous shards are kept with
`status = 2` (US2 scenario 2). In **every** case the previous shard's
header is read and its `(format_major, format_minor, hash_algo,
name_norm_version, encoders_version)` must equal the running builder's;
otherwise carry-forward is refused and the ecosystem is rebuilt from the
cached zip (re-downloaded only if the cache is gone). The same rule gates
resume (§8.8). A manifest can therefore never claim an encoding its shards
do not have — the skeleton's mixed-encoder hole is closed at the only
place it could open.

### 7.3 Publish sequence (writer, holding `UPDATE.lock`)

```
P1  for each shard (inside its build task):
      Dir.createFileAtomic(gen-X/<Eco>/, "sNNN.swivys") → stream sections through a 1 MiB buffered
      writer feeding BLAKE3 + page CRCs; writePositional the 256-byte header at offset 0 last;
      file.sync; Atomic.link (rename into place; error.PathAlreadyExists is a bug)
    after an ecosystem's shards are complete: hard-link carried-forward shards; fsync(<Eco> dir)
P2  createFileAtomic(gen-X, "MANIFEST.swivym") → write, sync, link; fsync(gen-X dir)
P3  createFileAtomic(db, "CURRENT", .{ .replace = true }) → write 64 bytes, sync, Atomic.replace
    (rename over the old record); fsync(db dir)
P4  unlink gen-X/.building (releasing its lock); delete tmp/<X>/; run GC (§7.5); release UPDATE.lock
```

Directory `fsync` is `std.posix.fsync(dir.handle)` (Complexity Tracking
entry: `Io.Dir` has no sync). P3 is the single publication point. Before
it, no reader can find gen-X (readers never list directories); after it,
every new `Db.open` sees a manifest whose shards were all fsynced and
renamed into place before the manifest was, and whose manifest was durable
before `CURRENT` moved. Readers that opened before P3 keep using the old
generation, whose files are untouched. A crash before P3 leaves an orphan
gen-X (resumed or removed by the next `db update`); a crash *during* P3 is
impossible to observe because `rename` is atomic; a crash after P3 but
before the directory `fsync` can, on some filesystems, resurrect the old
`CURRENT` after a reboot — still a complete generation, because nothing of
the old generation had been deleted yet (GC runs after P3).

### 7.4 How readers pin a generation (no locks, no refcounts, no pin files)

The pin is the set of open mappings. `Db.open` reads `CURRENT`, opens the
generation directory, and maps the manifest and every needed shard before
any matching starts. From that moment POSIX guarantees that unlinking the
files or removing the directory neither invalidates the mappings nor frees
the pages: the inodes live until the last reference is dropped. A scan that
takes ten minutes on a generation that was superseded and reclaimed after
ten seconds still reads intact, consistent data.

The only window in which a reader can be hurt is between `pread(CURRENT)`
and its last `mmap`, a few milliseconds even on a cold cache. A GC that
removes that exact generation in that window can only be a GC of a
generation that is neither `CURRENT` nor its predecessor (§7.5), i.e. the
reader has already lost two publishes in a row; it observes `ENOENT` (or a
generation mismatch in a shard header) and restarts from `CURRENT`, at most
8 times. Readers write nothing, so a crashed reader leaks nothing, the
writer never waits for readers, and the directory may be mounted
read-only.

### 7.5 Garbage collection (only `db update` after P3, and `swivy db gc`)

```
retain   = { C = CURRENT.generation, P = manifest(C).previous_generation }
for each complete generation G ∉ retain:
    superseded_at(G) = built_unix_ns of the manifest whose previous_generation == G,
                       found by walking the chain C → P → … ; if the chain does not reach G
                       (orphan of a lost race, or a rollback), superseded_at(G) = manifest(G).built_unix_ns
    if now - superseded_at(G) > GRACE (default 10 min, --gc-grace):
        rename(gen-G → gen-G.trash-<pid>)      ← from this instant no reader can start pinning it
        unlink every entry; rmdir              ← readers already mapped keep their pages
for each incomplete gen-* (no MANIFEST) other than our own: tryLock(.building) succeeds → dead
    → delete; fails → a live builder owns it → leave it alone
for each tmp/<seq>/ whose gen-<seq> is absent or dead: delete
for each cache/*.zip(.part) not referenced by manifest(C) (by ETag hash or zip BLAKE3): delete
    unless --keep-cache; .part files older than 24 h: delete
for each *.trash-* leftover: finish deleting
```

Why this is safe without any reader-side state: a reader is in exactly one
of three states. (a) It has not yet read `CURRENT`: it will never see G. (b)
It has read `CURRENT` naming G but has not finished opening: because P is
always retained, this requires two publishes since it read `CURRENT`, and
because supersession time is taken from the *successor's* publish time —
not from G's own creation time, which the generational-segment proposal
used and which would reclaim yesterday's generation seconds after it
stopped being current — the reader additionally has to have been inside its
millisecond-scale open window for longer than GRACE; if it still happens,
its open fails and it restarts from `CURRENT`. (c) It has its mappings:
unlink cannot affect it. The rename-to-trash first turns the classic hazard
"half-deleted generation looks like a valid but incomplete one" into "a
trash directory nobody ever resolves to". Two GCs racing on the same
directory perform idempotent operations (`ENOENT` and `ENOTEMPTY` ignored).
`db status` and `db verify` never delete anything, so they are safe as
read-only cron jobs and on read-only mounts. GC never consults file mtimes
(clock skew and `cp -r` cannot confuse it).

`swivy db rollback` rewrites `CURRENT` to P with the P3 protocol; P is always
retained, so it always exists. After a rollback the abandoned generation
is an ordinary non-retained one and is reclaimed after GRACE; the new P is
the rolled-back generation's own predecessor.

### 7.6 Two concurrent updaters

`db update` opens `UPDATE.lock` (create if missing) and takes an exclusive
advisory lock with `Io.File.tryLock(io, .exclusive)` (`flock(2)` on Linux
and macOS, per open file description, released by the kernel on process
death, so there is no stale-lock handling). If busy it prints `another swivy
db update is running` and exits with status 75 (`EX_TEMPFAIL`);
`--wait[=<duration>]` polls `tryLock` every 500 ms so the wait stays
interruptible. After acquiring it, the updater re-reads `CURRENT`; if the
generation changed while it waited and every upstream ETag now matches, it
exits 0 with "already up to date" — the natural outcome of two CI runners
racing.

Correctness does not depend on the lock (spec edge case: "second one must
wait or abort cleanly", but a flock can be ineffective on exotic
filesystems). Without it, two writers claim distinct directories
(`mkdir`), build privately, and each performs an atomic `CURRENT` rename;
the last one wins with a complete generation, the loser's generation is an
ordinary old generation reclaimed later, both GCs are idempotent, and the
`.building` lock keeps either from deleting the other's in-progress
directory (it is only meaningful on filesystems where flock works — the
same ones where `UPDATE.lock` works; elsewhere the mkdir claim still keeps
the directories apart). Readers are unaffected in every interleaving
because no step ever performs a read-modify-write on a file any reader can
open.

### 7.7 Cross-process summary

| actors | interaction | mechanism |
|--------|-------------|-----------|
| readers ↔ readers | none | no reader-side state; page cache shares one physical copy |
| readers ↔ one writer | never block each other | write-once files, `CURRENT` rename, mmap pinning, bounded retry |
| writer ↔ writer | serialised, or safe anyway | flock; `mkdir` claim; last `CURRENT` wins; idempotent GC |
| crashed writer | invisible | only tmp-named files and an orphan dir whose `.building` lock is free |
| CI cache restore | must be atomic | restore into a temporary directory and rename it into place, then `swivy db verify` (§9.2) |

---

## 8 Build and update pipeline

`swivy db update` is a staged pipeline. Every stage is an `Io.Group` fan-out
in which each task owns a slot, an arena and its output files exclusively;
the parent sequences stages and merges after `await` (Constitution II).
`--parallel N` (default: CPU count) sets the task counts below;
`--timings` prints per-stage and per-task wall time from the slots (US2's
independent test, SC-002).

### 8.1 S0 — plan (parent)

Take the writer lock (§7.6). Read `CURRENT` and the previous manifest, if
any. Determine the base ecosystem list: the built-in default set (the
ecosystems swivy can inventory; `--ecosystems` adds or overrides, `all` takes
the bucket's `ecosystems.txt`, §13 Q4). If an orphan `gen-*` newer than
`CURRENT` has a free `.building` lock, adopt it for resume (§8.8);
otherwise claim a new directory. Lock `.building`.

### 8.2 S1 — fetch (one task per base ecosystem, D download lanes)

Ecosystems are sorted by last known zip size and dealt round-robin onto
`D = min(8, parallel)` static lists; one task per list runs its ecosystems
sequentially, so network concurrency is bounded without a shared queue.
Per ecosystem: `GET <base>/<Ecosystem>/all.zip` with `If-None-Match` and
`If-Modified-Since` from the previous manifest (`std.http.Client.request`
+ `receiveHead`, so `ETag`, `Last-Modified` and `Accept-Ranges` are readable
through `Response.head.iterateHeaders()`; `--osv-url` for mirrors). `304`
→ the slot records "unchanged" and S4 hard-links the previous shards. `200`
→ the body streams through a BLAKE3-hashing writer into
`cache/<slug>.<etag16>.zip.part` with a fixed 256 KiB buffer; a
pre-existing `.part` is resumed with `Range: bytes=<have>-` plus `If-Range:
<etag>` (a `200` instead of `206` restarts from zero); on completion
`sync` and rename to `.zip`. If the resulting BLAKE3 equals the previous
manifest's `upstream_zip_blake3`, the ecosystem is treated as unchanged
(covers weak and missing ETags). Retries reuse `osv.zig`'s backoff policy.
A failed download keeps the `.part`, marks the ecosystem `status = 2`, and
the run continues; the exit code becomes non-zero at the end (US2
scenario 2). Peak memory per lane: one buffer.

### 8.3 S2 — partition (per changed ecosystem, K parse tasks)

The parent lists the zip's central directory once (`std.zip.Iterator`
over a `File.Reader`) into an array of `(local header offset, sizes,
crc32, name)`; entry names are `<ID>.json`, so advisory ids are known
without inflating. It splits the array into `K = clamp(entries / 2000, 1,
parallel)` contiguous slices. Each task, on its own fd:

1. `readPositional` + `std.zip.Decompress` one entry at a time into a
   reusable buffer, verifying the CRC-32 against the central directory;
2. `std.json.parseFromSliceLeaky` into a minimal `Advisory` struct
   (`ignore_unknown_fields`: id, aliases, modified, published, withdrawn,
   summary, severity[], database_specific.severity, affected[]{package,
   ranges[]{type, events[]}, versions[]}) in a task arena that is
   `reset(.retain_capacity)` after every advisory;
3. drops withdrawn advisories; for every affected entry resolves the exact
   ecosystem string (strings first seen in this run get provisional ids the
   parent renumbers after `await`), normalises the name, hashes it,
   flattens ranges (§6.1), encodes keys and runs the encoder/comparator
   check (§6.4 gate 4), computes CVSS score and severity class, and appends
   one record to a 16 MiB pack buffer;
4. when the buffer is full or the slice ends: counting-sorts the record
   *index* (8-byte `(sub-bucket, offset)` entries, one pass, no second data
   buffer) and gather-writes the records grouped by sub-bucket with a
   1025-entry offset directory to `tmp/<gen>/<slug>/pKK-NNNN.pack`
   (`createFileAtomic` + `link`).

Memory per task: 16 MiB pack buffer + ~1 MiB index + one inflated advisory
(<= ~8 MB for the largest Ubuntu/kernel entries) + its JSON tree, so K = 8
tasks stay under ~250 MB. Small ecosystems are batched several per group so
a group always has ≈ `parallel` tasks.

### 8.4 S3 — shard plan (parent, serial, microseconds)

Sum the pack directories per sub-bucket, coalesce contiguous sub-buckets
into shards (§4.2), record the plan (bucket ranges, expected bytes) in
`.building` for resume, and schedule S4 in memory-budgeted waves: `W =
min(parallel, floor(mem_budget / (3 × shard_bytes)))` concurrent shard
tasks (`--mem-budget`, default 384 MB ⇒ W = 8 at 16 MiB shards).

### 8.5 S4 — shard build (one task per shard)

For its bucket range the task `readPositional`s the corresponding
contiguous byte runs from every pack (sequential I/O, into the task arena —
not mmap, so RSS accounting is honest), then: deduplicates packages by
(hash, name) and advisories by id with task-local hash maps; groups rows
into runs by exact `eco_id`; sorts rows by `(advisory_idx, lo key)`;
deduplicates keys and strings; builds the open-addressed bucket table (`m =
nextPow2(2n)`); orders PKG rows by `(h & (m-1), h)`; computes section
offsets; streams the file through a 1 MiB buffered writer feeding the body
BLAKE3 and the page CRC table; writes the PAGE_CRC section last, then the
header; `sync`; links into place. If the body BLAKE3 equals the previous
manifest's row for the same `(base_eco, bucket_lo, bucket_hi)`, the task
discards its output and hard-links the previous file instead (zero new
bytes, and the page cache keeps the old pages hot for concurrent readers).
The slot reports the SHARD row or an error. Peak memory ≈ 3 × shard bytes
(records + build structures + write buffer); with W = 8 and 16 MiB shards,
< 400 MB.

### 8.6 S5/S6 — publish and reclaim

The parent assembles BASE_ECO/ECO/SHARD tables from the slots (carried-
forward ecosystems copy their previous rows with `status` 1 or 2, keeping
their `built_generation`), runs the publish sequence (§7.3) and GC (§7.5),
and prints a summary: per ecosystem fresh/unchanged/failed, counts,
timings. Exit code 0 only if every ecosystem is fresh or unchanged; 1 when
any ecosystem was carried forward after a failure; 75 when the lock was
busy.

### 8.7 Incrementality, in three levels

1. **Ecosystem unchanged** (MVP): `304` or identical zip hash → nothing is
   downloaded, parsed or written; shards are hard-linked. Daily, most of the
   ~40 ecosystems fall here.
2. **Entry-level diff** (phase B, same format): for a changed ecosystem,
   Range-`GET` the zip's tail and central directory (with `If-Match` on the
   ETag so a mid-update regeneration cannot splice two objects), diff it
   against the cached previous zip's central directory by `(name, crc32,
   uncompressed size)`, and Range-`GET` only the changed entries' local
   byte runs (coalesced; typically 0.1–1 % of the zip) into a delta file
   kept next to the previous zip; each inflated entry is CRC-checked
   against the new central directory and any mismatch falls back to a full
   download, as does a `changed > 30 %` diff or a server without `Range`.
   S2 parses only changed entries. Each S4 task additionally reads the
   *previous* shard for its bucket range (mapped, decoded rows → records,
   no JSON), drops rows whose advisory id is in the parent's
   changed-or-removed set, merges in the new records, and rewrites the
   shard; a shard with no new record and no dropped advisory is
   hard-linked untouched. The previous zip plus the delta list is the whole
   incremental state; if the cache is gone (`--no-cache`), level 2 degrades
   to a full download and a full rebuild of that ecosystem.
3. **Re-encode without network** (phase C, optional): because every row
   stores its raw bound strings (RANGE_RAW), an `encoders_version` bump can
   rebuild every shard from the previous generation alone (`swivy db rebuild`).
   Until phase C lands, an encoder bump rebuilds from cached zips.

### 8.8 Interruptibility and resume (FR-008)

Every artefact is written through `createFileAtomic` and linked or renamed
into place on completion (`.zip.part` → `.zip`, packs, shards, `MANIFEST`,
`CURRENT`), and everything lives in a directory `CURRENT` does not name
until P3. `SIGINT`/`SIGKILL` at any instant therefore leaves the published
generation untouched (US2 scenario 3). On `SIGINT` the parent cancels the
running group (`Io.Group.cancel`) and exits non-zero. The next `db update`
finds the orphan directory with a free `.building` lock, reuses completed
shard files whose header `(upstream_zip_blake3, bucket range, encoding
triple, format)` matches the current plan and inputs, reuses finished
`.zip`s and resumes `.part`s, and discards everything else.

### 8.9 Memory bound (SC-005)

Stages do not overlap in memory: S1 holds one 256 KiB buffer per lane; S2
holds K × (16 MiB + ~10 MB); S4 holds W × 3 × 16 MiB. Peak anonymous RSS
≈ 250–400 MB on 8 cores regardless of corpus size, because the pack buffer,
the shard size and the wave width are fixed knobs, not functions of the
corpus. File-backed pages of previous shards read during a level-2 merge
are advised `MADV_DONTNEED` after each shard. With 64 cores the wave
scheduler caps W and K by the budget before it caps them by core count.
`--pack-buffer`, `--shard-bytes` and `--mem-budget` are the safety valves
for small machines. The wave width also bounds the write burst seen by
concurrent scanners on the same host (§5.6).

---

## 9 Failure modes and recovery

### 9.1 Catalogue

| # | situation | detection | behaviour |
|---|-----------|-----------|-----------|
| 1 | no database directory / no `CURRENT` | `ENOENT` | `error.NoDatabase`: online fallback with the `swivy db update` hint; fatal under `--db-only` (US1.2/1.3) |
| 2 | `format_major` newer or older than the binary | magic byte | treated as absent (as 1); `db update` rebuilds from cached zips (network only if the cache is gone) |
| 3 | `CURRENT`/manifest crc or BLAKE3 mismatch | at open | `error.CorruptDb`: online fallback unless `--db-only`; `swivy db verify` names the file |
| 4 | shard header, `st_size`, encoding triple, generation, BLAKE3-row, section bounds or PAGE_CRC-table mismatch | at open, per shard | `error.CorruptShard` for that base ecosystem only: its packages go online (unless `--db-only`), other ecosystems stay local; JSON report lists `db_fallback` (US4.2) |
| 5 | corruption inside a body page | page CRC on the task's first touch | `error.CorruptShard` via the task slot; the parent falls back as in 4; no result was computed from the bad page. `db verify` names the page |
| 6 | file truncated or overwritten *in place* by an outside tool while mapped | `SIGBUS` | swivy never does this; documented as unsupported (§9.2). Not detectable in-process |
| 7 | reader loses the open/GC race | `ENOENT` or generation mismatch during open | restart from `CURRENT`, <= 8 rounds, then `error.DbUnavailable` (online fallback / fatal under `--db-only`) |
| 8 | second `db update` while one runs | `tryLock` false | exit 75 with a message, or `--wait` (§7.6) |
| 9 | update killed at any point | orphan `gen-*` with a free `.building` lock | published generation untouched; next update resumes or discards (§8.8) |
| 10 | one ecosystem fails to download or parse, or fails the encoder consistency check | slot error | previous shards carried forward with `status = 2`, others installed, exit 1 (US2.2); `db status` shows per-ecosystem age and status |
| 11 | disk full during S4 | write error in a slot | run aborts, orphan directory reclaimed by the next run, `CURRENT` untouched; message suggests `swivy db gc` / `--no-cache` |
| 12 | `encoders_version`/`name_norm_version`/`hash_algo` bump | header compare at carry-forward and resume | full rebuild of every ecosystem from cached zips; no mixed generation possible (§7.2) |
| 13 | two swivy versions alternating on one host | manifest `swivy_version`, format triple | each builder rebuilds to its own encoding (ping-pong of full rebuilds); `db update` warns; an older builder refuses to publish a lower `format_major` over a newer `CURRENT` unless `--force-downgrade` |
| 14 | query ecosystem string not in the corpus, installed version unencodable | reader counters | counted and logged once per string; reported in JSON and `--timings`; never a silent miss (§4.3, §6.3) |
| 15 | database on NFS/SMB/FUSE | filesystem type at `db update` | warning: rename atomicity, unlink-while-mapped and mmap coherence are not guaranteed; readers may see stale `CURRENT` or `DbUnavailable` |
| 16 | clock skew / database copied with `cp -r` | — | GC uses manifest-recorded publish times and locks only, never file mtimes; copying preserves everything GC needs |
| 17 | memory-limited cgroup | — | page-cache refaulting slows scans, never corrupts; the hot index of a scan is a few MB |
| 18 | 10x corpus | — | `u32` in-shard offsets are bounded by the 16 MiB-records shard size; <= 1024 shards per ecosystem; all counts `u32`/`u64`; nothing is `u16` except ids and bucket numbers |
| 19 | stale database (older than `--db-max-age`) | manifest `built_unix_ns` | warning; online fallback per FR-010 unless `--db-only` (§13 Q6) |

### 9.2 Copying and restoring a database (CI runners)

A CI cache restore is the "many processes on one host" case with a
non-atomic writer. The supported procedure is: restore into a temporary
directory, `rename` it to the database directory (atomic), then `swivy db
verify` (parallel BLAKE3, ~0.3 s per GB per core). Restoring *into* a live
directory, `rsync --inplace`, or `cp` over existing files can truncate or
rewrite a file a running scan has mapped (`SIGBUS`, row 6) or expose a
half-restored generation (caught by `st_size`/hash checks, degrading to the
online fallback). Copying a database loses hard links unless the tool
preserves them (`cp -a`, `rsync -H`); the copy is still correct, just
larger.

---

## 10 Performance model

Back-of-envelope, 8 cores, NVMe, Linux >= 6.4, warm page cache unless
stated. All numbers are to be replaced by measurements from the wave-2
harness (Constitution I); they are here to show the targets are
reachable with margin and where the margin is thin.

### 10.1 Matching a 10 000-package inventory (SC-003: < 50 ms)

| step | cost | notes |
|------|-----:|-------|
| `pread(CURRENT)`, open + hash manifest | 0.2 ms | tens of KB |
| route phase 1 (8 tasks): resolve + normalise + hash + route | 0.3 ms | ~150 ns per package, parallel |
| route phase 2 (serial): counting sort + cuts | 0.2 ms | O(n), ~10 ns per package |
| open + `stat` + `mmap` + header/table checks, ~40 shards | 1 ms | ~20 µs per file, plus 64 KiB PAGE_CRC per shard |
| `WILLNEED` on the hot index of busy shards | 0.5 ms | issues readahead; the faults would happen during matching anyway |
| probes, 8 tasks | 1–2 ms wall | ~0.5 µs per miss, ~1.5 µs per hit, 6–12 cache lines per hit; ~6–8 ms of CPU |
| page CRC on first touch | 2–4 ms wall | ~13 MB of hot index for the whole corpus today + ~4 pages per hit ⇒ ~20–30 MB at 1–2 GB/s, spread over 8 tasks |
| first-touch minor faults | 1–3 ms wall | 5–20 k faults, per-VMA locks |
| merge into the caller arena | < 1 ms | copy of ids and `modified` |
| **total** | **~8–12 ms** | margin ≈ 4x |

Cold page cache: every touched page is a random 4 KiB read; 10 k packages
touch ~30–50 k pages ⇒ 100–400 ms on NVMe with 8 threads, seconds on HDD or
network disks. SC-003 is stated for a warm cache (§14). Alpine/Debian
images with 100–300 packages: ~2–4 ms warm.

Scaling: throughput is bound by memory latency and core count; there is no
shared writable memory, so 64 tasks on 64 cores see the same per-task cost;
32 processes on one host share one physical copy of the hot index through
the page cache. At 10x corpus a 10 000-package scan touches the same number
of pages (cost ∝ inventory), and only the table-check at open grows
(~0.6 MB of PAGE_CRC per 64 MiB shard).

### 10.2 `db update`

Corpus sizes (order of magnitude; the harness will pin them): the union of
`all.zip` for *all* OSV ecosystems is on the order of 0.7–1.2 GB
compressed, dominated by Red Hat, Ubuntu, Debian and SUSE, and several GB
of JSON expanded; the OS-only default set (§13 Q4) is a few hundred MB. At
100 Mbit (12.5 MB/s) the from-scratch download of the full set alone takes
60–100 s, so **SC-001 as written is unattainable from scratch by any
design**; all three critiques reached the same conclusion (§14 amends it).

CPU phases, 8 cores, full set: inflate ~3–5 GB at ~400 MB/s per core ≈ 10
core-s; `std.json` at ~100–150 MB/s per core ≈ 25–40 core-s; normalise/
encode/record ≈ 5 core-s; shard build (sort, dedupe, layout, write ~0.5 GB,
CRC + BLAKE3) ≈ 12 core-s; ≈ 55–70 core-s ⇒ 8–10 s wall on 8 cores, plus
~1–2 s of `fsync` for a few hundred shard files. S2 and S4 are
embarrassingly parallel; the serial parts (central-directory listing, shard
plan, manifest, publish) are < 1 s, so the 1→8 core speed-up on
parse-and-index is >= 6x (SC-002).

Incremental: level 1 (unchanged ecosystems skipped) costs one conditional
GET per ecosystem plus the changed ecosystems' downloads — a typical day is
a few hundred MB and 20–40 s at 100 Mbit — plus 2–5 s of CPU. Level 2
(entry diff) turns the download into a few MB and the CPU into < 2 s, so a
daily update completes in ~5 s.

Peak RSS: K × ~26 MB (S2) or W × 48 MB (S4) ⇒ ~250–400 MB with `--parallel
8` (SC-005); the budget scheduler enforces it on wider machines.

### 10.3 Footprint

| item | today | 10x |
|------|------:|----:|
| RANGES 16 B × ~3 M rows | ~50 MB | 0.5 GB |
| KEYS (deduplicated, ~20 B) | ~40 MB | 0.4 GB |
| RUNS + PKG + BUCKETS + NAMES | ~40 MB | 0.4 GB |
| ADVISORY copies (32 B × ~0.6 M) + ALIASES | ~30 MB | 0.3 GB |
| STRINGS (ids, aliases, raw bounds, `modified`, CVSS, summaries <= 512 B) | ~250 MB | 2.5 GB |
| LISTS (PyPI enumerations) | ~40 MB | 0.4 GB |
| PAGE_CRC (0.1 %) | ~0.5 MB | 5 MB |
| **one generation** | **~0.4–0.6 GB** | **~4–6 GB** |
| retained generations (current + previous, hard-linked) | +5–20 % | +5–20 % |
| `cache/` zips (`--no-cache` to disable) | ~1 GB | ~10 GB |

Only touched pages are ever resident; a scan's resident set is the hot
index of its shards plus a few pages per hit.

### 10.4 Benchmarks shipped with the wave (Constitution I)

- `bench` gains a `match` mode that links the library directly: synthetic
  inventories of 10 000 and 50 000 packages drawn from the fixture corpus'
  name space (hit ratio controllable), `--parallel 1|8`, warm and
  cold-in-process variants; reports `match_ns` and asserts SC-003 and US3's
  5x in `bench/budget.json`.
- `bench` measures `swivy db update --db-dir <tmp>` against the loopback
  fixture server for wall time, RSS (`max_rss_kb`) and `--timings`
  (SC-002/SC-005 on the fixture corpus; the real corpus behind the opt-in
  online step).
- The existing `ci` image set runs with `--db-only` against the miniature
  database so the end-to-end budget includes the local match stage.

---

## 11 Testing strategy

Everything below runs offline inside `zig build test` in well under a
minute, except the last item (Constitution IV).

1. **Format unit tests** (`format.zig`): `comptime` assertions that every
   row struct has the documented size and alignment; write → read
   round-trips of every table; the bounds-checked accessor layer operates on
   `[]const u8`, so tests need no mmap.
2. **Format fuzzing**: `std.testing.fuzz` over manifest and shard bytes —
   random bytes, bit flips, truncations and offset/count mutations of valid
   fixture files — asserting that `open`/`probe` either return an error or
   a result and never panic, read out of bounds or hang (every loop over a
   file-provided count is bounded by the section length), and that any
   single-bit flip inside a body page is reported by the page CRC before a
   result is produced.
3. **Version schemes** (`version/*.zig`): vendored reference vectors, OSV
   parity vectors, the `sign(memcmp) == sign(native)` property test with a
   seeded fuzzer, the Maven exhaustive enumeration, and explicit corner-case
   vectors from §6.3 (rpm `1.0a < 1.0.1`, `1.a.b`, `1.a == 1a`; apk
   `1.01 != 1.1`, `_rc < end < _p`; dpkg `1.0 == 1.0-0`, `1.0~rc1 < 1.0`;
   semver numeric < alphanumeric; RubyGems `1.0.a < 1.0`; PEP 440
   pre/post/dev/local; Maven `1.0.0.alpha1 < 1`, cycle members rejected
   into raw).
4. **Builder** (`partition`, `shard_writer`, `publish`): a committed
   miniature corpus under `testdata/osv-corpus/<Eco>/*.json` (readable
   sources) plus the `all.zip` built from them by a helper script, covering
   Alpine:v3.20, Debian:12, `Ubuntu:22.04:LTS`, Red Hat's CPE-like strings,
   PyPI with `versions[]`, npm `SEMVER` ranges, Maven, RubyGems, Go,
   withdrawn advisories, a multi-ecosystem advisory, `last_affected`,
   `limit`, unsorted events, `GIT` ranges, and garbage versions. The
   miniature database is built *by the real pipeline* at test time against
   a loopback `std.http.Server` (the `osv.zig` `TestServer` pattern) that
   serves the zips with ETags, `304`s, `Range`/`206`, `If-Range`, and
   scripted failures.
5. **Equivalence oracles**: full rebuild == carry-forward == resumed build
   == level-2 incremental (shard BLAKE3s identical, because layout is
   deterministic); `db verify` passes on every produced generation.
6. **Scanner integration**: the alpine/debian/ubuntu/ubi9 fixtures scanned
   with `--db-only` against the miniature database yield the expected
   finding sets (US1), and those equal the recorded `querybatch` responses
   for the same packages (SC-004 parity fixture, updated by the opt-in
   online step).
7. **Publish crash injection**: the writer accepts a test-only `FaultPoint`
   (after a shard link, before/after the manifest link, before/after the
   `CURRENT` replace, before GC). For each point: run to the fault, open a
   reader (must see the old generation and verify clean), run `db update`
   again (must resume or discard and publish), run GC, assert the directory
   invariants (no torn files, no orphan, retained set correct).
8. **Multi-process concurrency**: the test binary re-invokes itself as
   reader children (`std.process.Child`, 4 processes looping
   `open → match → close` for ~1 s) while the parent publishes ~20
   generations with `--gc-grace 0` and GCs after each; readers must never
   observe a checksum failure, a generation mismatch or a `SIGBUS`, and every
   successful open must report a generation whose fresh shards carry its
   own `built_generation`. Variants: a reader pinned on generation N keeps
   matching correctly after N is unlinked; a writer child `SIGKILL`ed at a
   random fault point (its `.building` lock must read as free afterwards);
   two updater children (one gets 75 / `--wait` waits).
9. **Memory and timings**: `--timings` output parsed in tests for task
   counts (US2.1: one task per shard and per ecosystem download); RSS
   asserted by the harness on the fixture corpus; a synthetic corpus
   generator (100 k advisories) for local SC-005 validation behind `bench`.
10. **Opt-in online verification** (`zig build verify-online`): a real `db
    update` against OSV.dev, `db verify`, and `--cross-check-online` on the
    reference images (local findings vs live `querybatch` at the same
    generation), which also refreshes the parity fixture of item 6.

---

## 12 Rejected alternatives

### 12.1 The generational segment store (proposal 2, "append-only LSM")

Content-addressed, write-once segments listed by a tiny manifest; daily
updates append level-0 delta segments per shard and a later compaction
folds them into level-1; lookups probe the base plus up to four deltas
newest-first, with a per-segment advisory hash index for supersession and
placement tombstones for advisories that dropped a package.

Rejected as the skeleton because its complexity buys nothing the match
path needs: read amplification of up to five segments plus a supersession
probe per hit, tombstone and compaction semantics that need their own
equivalence oracle, a `--compact=never` fleet that silently degrades, and
two publishes per update. Its critique also found the GC grace keyed on
manifest *creation* time (reclaiming yesterday's generation seconds after
it stopped being current), a name-hash index built from the same bits as
the bucket routing (chains S times longer than claimed), `Db.open` mapping
every segment of every ecosystem, `kill(pid, 0)` liveness that is wrong
across pid namespaces, and a mkdir-CAS rebase path for lost writer races
that is rarely exercised and leaves G4 unlink unprotected. Kept from it:
the fixed 64-bit routing hash with per-file bucket ranges (§4.1), the
central-directory diff against a cached zip for advisory-level
incrementality (§8.7 level 2), hot-index-first section layout, per-task
spill packs partitioned by sub-bucket, and "supersession time comes from
the successor" as the GC rule (§7.5).

### 12.2 Fixed virtual shards with all ecosystems mixed (proposal 3, "Comb")

1024 virtual shards keyed by a hash of (base ecosystem, name), packed into
64 segment files plus a shared bloom file; every region self-contained;
match tasks own contiguous vshard ranges; `CURRENT` as a symlink.

Rejected because mixing every ecosystem into every vshard forces a full
rewrite of every byte on every update (FR-008's "skip unchanged shards"
becomes impossible at the write level), duplicates advisories across
ecosystems, and produces an update-time I/O storm that evicts concurrent
readers' pages; the read-balance argument for mixing does not hold, since
balance comes from cutting the sorted inventory by package count (§4.5).
Its critique also found `madvise(WILLNEED)` over each task's whole range
(cold-start cost ∝ corpus, RSS inflated with file pages), a `u16`
advisory count that overflows at 10x, S tasks `pwrite`-ing one bloom file
(a shared inode lock in the build path), a pre-sized `.part` that breaks
size-based resume, packs keyed by vshard that die when `--vshards`
changes, and zero-copy result slices tied to the mapping lifetime. Kept
from it: counting-sort partition of the inventory into contiguous,
package-count-balanced ranges (§4.5), the open-addressed fingerprint name
table (§3.5), the build-time encoder/comparator consistency check (§6.4),
precomputed reporting data (§6.5), resolving `CURRENT` once into a
directory handle (§5.1), and the `.building` liveness idea, reworked from
mtime to a kernel-released lock (§7.1).

### 12.3 Parts of the skeleton (proposal 1) that were dropped

- **CHD minimal perfect hashing** for names: no update path, a
  seed-retry loop that hard-fails, a builder that must merge duplicate
  hashes first, and level-1 buckets fed by the same bits as shard routing.
  An open-addressed table at load <= 0.5 with a 32-bit fingerprint in the
  bucket entry costs the same ~1–1.5 cache lines per miss and needs no
  construction cleverness.
- **One match task per 256 packages**: collides with `Io.Threaded` (a
  mutex per spawn, a new OS thread per task when the pool is busy);
  replaced by `T ≈ cores` tasks over contiguous ranges.
- **Exact + base ecosystem probing**: backwards for suffixed queries;
  replaced by OSV's own rule (exact string, or all runs for a bare base)
  plus counted unresolved strings and a query-side expansion hook (§4.3).
- **First-build shard sizing from the zip entry count** (off by 1–2 orders
  of magnitude for Red Hat/Ubuntu): replaced by measured pack bytes per
  sub-bucket (§4.2).
- **Alternating-pair rpm/apk encodings** and **data-driven casefold**:
  replaced by the reference-derived rules of §6.3 and fixed per-ecosystem
  normalisation bits (§4.4).
- **Hot-index CRC at open only**: replaced by page-granular lazy CRC so
  cold sections are covered too and the cost stays proportional to the
  pages a scan touches (§5.3).

### 12.4 Other alternatives considered

- **SQLite / LMDB / RocksDB**: forbidden by Constitution V (C dependency),
  and each has a lock or a shared mutable header on the read path.
- **One monolithic database file**: no per-ecosystem carry-forward, no
  parallel build of independent files, and a single writer bottleneck.
- **Sorted name array + binary search** (the spec's FR-006 wording): O(log
  n) dependent cache misses per probe versus O(1) with fingerprints; kept
  as a reserved section for future prefix scans.
- **Bloom filters per shard** (proposal 3): redundant once the bucket entry
  carries a fingerprint — a miss is already decided on one cache line.
- **Compressed shards**: decompression on the hot path and no page-cache
  sharing across processes; disk is cheaper than latency here.
- **Reader-side pin files, refcounts or shared-memory segments**: violate
  the zero-write reader model and break on read-only mounts.
- **A resident daemon serving matches**: a background process outside
  `Io.Group` (Constitution VI) and an IPC hop on the hot path.
- **Symlink `CURRENT`** (proposal 3): works, but a 64-byte record can carry
  the manifest hash and length, binding the pointer to exact bytes, and
  needs no symlink support.
- **Native comparators at match time instead of keys**: 10–50x slower
  probes and version parsing of advisory data on every scan.
- **Advisory stored once with cross-shard references**: breaks
  self-contained shards and page locality for a few tens of MB of savings.
- **Range-GET entry diffing in the MVP**: depends on upstream `Range`
  behaviour and stable entry order; deferred to phase B behind full
  fallbacks.

---

## 13 Open questions for the product owner

1. **Ecosystem string expansion policy.** `osrelease.zig` emits
   `"Ubuntu:22.04"` and `"Red Hat:9"`; OSV's corpus carries
   `"Ubuntu:22.04:LTS"`/`"Ubuntu:Pro:22.04:LTS"` and CPE-like Red Hat
   strings. Should the scanner expand a swivy string to every OSV string with
   that prefix (superset of Trivy's behaviour, more findings), pick one
   canonical spelling per distro (parity with `querybatch`), or leave the
   choice to a fixture-driven table maintained per distro? The reader
   supports all three (§4.3).
2. **Source package names for rpm.** dpkg and apk get `source_name` in this
   wave; should rpm queries use the binary name (what Trivy's Red Hat
   matching does) or the `SOURCERPM`-derived name, and does the answer
   differ between Red Hat, Rocky/Alma, Amazon Linux and SUSE feeds?
3. **rpm missing-release semantics and OSV comparator parity.** rpm's
   `compare_values` orders a missing release below any present release;
   OSV's Red Hat comparator may differ. Which one is the parity bar when
   they disagree — OSV (SC-004) or rpm itself (Trivy parity, Constitution
   III)?
4. **Ecosystem scope of `db update` in wave 4.** Default to the OS
   ecosystems swivy can inventory today (a few hundred MB of dumps), with
   language ecosystems opt-in until wave 5, or fetch everything from day
   one? SC-001's timing and the disk budget depend on it.
5. **Disk and cache defaults.** Keep upstream zips in `cache/` by default
   (rebuilds without re-download, phase-B diffs; ~1 GB today, ~10 GB at 10x)
   or default to `--no-cache` on CI runners? Retain current + previous
   generation always, or offer `--keep-generations 1` for tight runners?
6. **Freshness threshold.** FR-010 says "present and fresh"; the design
   defaults `--db-max-age` to 7 days and falls back online with a warning
   when older. Is 7 days right, and should a stale database be *used* with
   a warning instead (offline-first) when the network is unavailable?
7. **`versions[]` semantics.** The design stores enumerated versions
   always and ORs them with ranges (OSV's behaviour as understood). Confirm
   against OSV's matcher before the parity fixture is frozen.
8. **macOS durability.** `fsync` on APFS does not flush the drive cache
   (`F_FULLFSYNC` does); the design accepts "resurrect the old CURRENT after
   power loss" as harmless. Is macOS best-effort acceptable here?
9. **Exit-code contract for partial updates.** Exit 1 when any ecosystem
   was carried forward after a failure, 75 when the lock is busy; should CI
   also be able to fail on "any ecosystem older than N days" via `db status
   --max-age`?
10. **Severity source precedence for wave 6.** `database_specific.severity`
    versus CVSS-derived class when both exist; the ADVISORY row stores both
    the class and its source so either precedence can be chosen later.

---

## 14 Proposed spec amendments

Amendments to [spec.md](./spec.md) that this design needs; spec.md itself is
not edited here.

- FR-002: Replace "a stable hash of the package name into a configurable
  number of shards" with "a fixed 64-bit hash of the normalised package
  name whose top 10 bits select one of 1024 sub-buckets; a shard is one
  immutable file owning a contiguous sub-bucket range recorded in the
  manifest and in the shard header, so the shard count of one generation
  never affects how a key routes".
- FR-003: Add "the only lock in the build path is the writer-only
  advisory lock on `UPDATE.lock`, plus a per-generation `.building` lock
  used solely as a liveness signal; no task holds either".
- FR-004: Add "`CURRENT` is a fixed 64-byte record bound to the manifest
  by its BLAKE3 and length; the manifest binds every shard by length, body
  BLAKE3, built generation and encoding identity; a reader resolves
  `CURRENT` once and opens every file relative to that generation's
  directory".
- FR-005: Replace "one task per non-empty shard" with "the inventory is
  routed, counting-sorted by (shard, bucket slot) and cut into
  approximately core-count contiguous ranges, one task per range, each
  reading only read-only mappings and writing only its own slot"; the
  "more cores than shards" edge case is withdrawn.
- FR-006: Replace "a sorted name index ... binary search" with "an
  open-addressed fingerprint hash table over normalised names (O(1)
  probes), per-package runs keyed by exact ecosystem string, and
  per-run affected-range rows with precomputed order-preserving version
  keys, so a lookup is a hash probe plus a linear `memcmp` scan with no
  JSON or version parsing at scan time".
- FR-007: Add "each scheme ships a native comparator ported from the
  reference implementation plus an order-preserving key encoder; encoders
  are gated by the reference vectors, OSV's own comparator vectors, a
  `sign(memcmp) == sign(native)` property test and a build-time
  consistency check; a bound the encoder cannot represent is stored raw
  and compared natively; Maven is encoded on a canonical subset only".
- FR-008: Add "incrementality is per base ecosystem (`304` or identical
  zip hash) in the MVP and per advisory (central-directory diff) in a later
  phase; upstream zips are cached so rebuilds need no download; an
  interrupted update is resumed by the next run; carry-forward and resume
  refuse shards whose encoding identity differs from the builder's".
- FR-009: Add "`swivy db verify` recomputes every body hash and page CRC;
  `swivy db status` reports per-ecosystem freshness, status and data-quality
  counters; `swivy db gc` and `swivy db rollback` are added".
- FR-010: Define "fresh" as "generation built within `--db-max-age`
  (default 7 days)"; add "a scan reports which base ecosystems fell back
  online and counts packages whose ecosystem string or installed version
  could not be resolved, never silently dropping them".
- FR-011: Replace with "shard count per base ecosystem is derived from
  measured record bytes (16 MiB per shard by default) with a minimum of the
  CPU count for ecosystems above 4 MiB and a floor of 1; `--shards` and
  `--shard-bytes` override".
- FR-012 (new): "The scanner queries OS ecosystems with OSV's source
  package name: dpkg `Source:` (with its version when present) and apk
  `o:` origin; `types.Package` carries `source_name` and
  `source_version`; the rpm policy is fixed by the parity fixtures."
- FR-013 (new): "Ecosystem strings are matched with OSV's semantics: a
  release-qualified query matches only its exact string, a bare base
  matches all releases; strings absent from the corpus are counted and
  reported; the expansion of swivy-produced strings to OSV spellings is a
  fixture-driven table."
- FR-014 (new): "Every scan verifies the CRC of every database page it
  reads before using its bytes; a mismatch reports the shard as corrupt and
  falls back online unless `--db-only`."
- FR-015 (new): "Old generations are reclaimed only by `db update` and
  `db gc`, keeping the current and previous generation and any generation
  superseded less than `--gc-grace` (10 min) ago; readers hold no locks,
  pin files or reference counts; the database directory must be on a local
  POSIX filesystem."
- FR-016 (new): "`swivy db update` exits 0 when every ecosystem is fresh or
  unchanged, 1 when any was carried forward after a failure, 75 when
  another update holds the lock (`--wait` blocks instead)."
- US3 acceptance 1: reword to match FR-005 (tasks are inventory ranges, not
  shards).
- SC-001: Replace with "the CPU phases of a full `db update` (parse, index,
  write) complete in under 30 s on 8 cores; an update with no upstream
  change completes in under 10 s; a from-scratch update completes in under
  60 s plus the time to download the dumps at the available bandwidth".
- SC-003: Add "with a warm page cache; a cold-cache scan on NVMe completes
  in under 500 ms".
- SC-005: Add "with `--parallel 8`; on wider machines the memory budget
  (`--mem-budget`, default 384 MB) caps concurrency before the core count
  does".
- Key Entities: DbManifest gains base-ecosystem rows (upstream ETag, zip
  hash, status, built generation) and exact-ecosystem rows; Shard gains
  sub-bucket range, encoding identity and page CRC table; AffectedRange
  gains kind (fixed/last_affected/limit/open/exact-list), scheme and raw
  fallback; MatchTask becomes "a contiguous range of the sorted inventory
  plus its slot".
- Assumptions: add "the database directory is a local filesystem on Linux
  or macOS; NFS/SMB/FUSE and Windows are unsupported", and "upstream zips
  are cached locally by default".
