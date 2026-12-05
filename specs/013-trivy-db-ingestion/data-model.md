# Phase 1 Data Model: trivy-db Ingestion

## BoltDB reader types (`src/db/trivydb/bolt.zig`)

### `BoltDb`
Opens a `trivy.db` file read-only and memory-maps it (`std.posix.mmap`,
`PROT.READ`, `MAP.PRIVATE` — never written).
- `page_size: u32` — from the valid meta page.
- `root_pgid: u64` — the top-level bucket's root page, from the valid
  meta page's chosen-by-checksum-and-txid `Bucket` header.
- `data: []align(std.mem.page_size) const u8` — the mmap'd file.

Methods:
- `open(path) !BoltDb` — mmap + validate + pick meta page. Returns an
  error (not a panic, not a silent partial state) on any checksum
  mismatch, unrecognized page flag, or page-size inconsistency — per
  spec.md's Edge Cases, an unrecognized layout MUST fail loudly.
- `close(self) void` — munmap.
- `topLevelBuckets(self, allocator) ![][]const u8` — enumerate names in
  the root bucket (leaf entries whose value is a nested-bucket header).
- `cursor(self, bucket_path: []const []const u8) !Cursor` — a cursor over
  one (possibly nested) bucket's leaf entries, given a path of bucket
  names (e.g. `&.{"debian 12", "389-ds-base"}`).

### `Cursor`
- `next(self) !?struct { key: []const u8, value: []const u8, is_bucket: bool }`
  — iterates one bucket's entries in key order (leaf pages are already
  key-sorted; branch pages are walked to find them). `is_bucket` is true
  when the value is itself a nested-bucket header rather than a value.

No write, delete, or transaction-mutation API exists — read-only by
construction (Constraints in plan.md).

## Ingestion types (`src/db/trivydb/ingest.zig`)

### `SharedAdvisory` (from the `vulnerability` bucket)
| Field | Type | Source |
|---|---|---|
| `id` | `[]const u8` | bucket key |
| `title` | `?[]const u8` | `.Title` |
| `description` | `?[]const u8` | `.Description` |
| `severity` | `?[]const u8` | `.Severity` (string enum) |
| `cvss` | `[]CvssEntry` | `.CVSS` map, one entry per vendor |
| `references` | `[][]const u8` | `.References` |

`CvssEntry`: `{ vendor: []const u8, v2_vector: ?[]const u8, v2_score: ?f32, v3_vector: ?[]const u8, v3_score: ?f32 }`.

Fed into `partition.zig`'s extracted `pickCvssCore(severity_str, v3_vector, v4_vector) -> CvssInfo`
(picking trivy-db's own CVSS v3 vector, if present, from its `CVSS` map
before calling) — the same precedence `pickCvss` already applies to
OSV.dev's `database_specific`/`severity` fields, factored out once a
second caller needs it (plan.md's Structure Decision).

### `DataSourceEntry` (from the `data-source` bucket)
`{ bucket_name: []const u8, source_id: []const u8, source_name: []const u8, url: ?[]const u8 }`
— carried into shard metadata as attribution (FR-006/US3), keyed by the
top-level bucket name it describes.

### `OsAdvisoryRecord` (one entry inside an OS-distro nested package bucket)
`{ package: []const u8, advisory_id: []const u8, fixed_version: ?[]const u8, severity_num: ?u8 }`
— `fixed_version` of `"0"` is normalized to `null` at parse time (per
spec.md's wolfi edge case). Combined with the matching `SharedAdvisory`
(by `advisory_id`, when present) and run through `nativeSchemeForBase`
for the bucket's resolved base ecosystem to produce the same
`AdvisoryRow` shape `partition.zig` emits for a single fixed version.

### `EcosystemAdvisoryRecord` (one entry inside a language-ecosystem nested package bucket)
`{ package: []const u8, advisory_id: []const u8, vendor_ids: [][]const u8, vulnerable_versions: [][]const u8 }`
— `vulnerable_versions` range strings are parsed and flattened through
the existing `sweepRange` interval-sweep for that ecosystem's scheme,
identically to an OSV.dev `affected[].ranges` entry; a range this wave's
parser cannot confidently encode raw-falls-back exactly as
`partition.zig` already does (counted in `Stats.raw_fallback_rows`).

## CLI surface changes

`swivy db update --source osv|trivy-db|both` (default `osv`):
| Value | Behavior |
|---|---|
| `osv` (default) | Unchanged: today's OSV.dev-only ingest. |
| `trivy-db` | Fetch + ingest `trivy-db:2` only. |
| `both` | Run both ingests into the same generation; shard-writer sees records from both, no cross-source dedup (spec.md US2). |

`swivy db status` gains, when the local database includes a trivy-db-built
generation: trivy-db's own `metadata.json` fields (`Version`,
`UpdatedAt`, `NextUpdate`) alongside swivy's existing generation metadata.

## Relationship to existing `AdvisoryRow` / shard format
No change to `format.zig`. Both `OsAdvisoryRecord` and
`EcosystemAdvisoryRecord`, once joined with their `SharedAdvisory` (when
present) and passed through the shared severity/CVSS and version-scheme
helpers, produce exactly the `AdvisoryRow` struct `partition.zig` already
emits, and flow into the exact same `shard_writer.zig` pack-file / shard
build path (design.md §3.6/§8.3, referenced from `partition.zig`'s own
doc comment). This is what makes FR-005 ("byte-for-byte the same shard
format") true by construction rather than by a separate equivalence
check.
