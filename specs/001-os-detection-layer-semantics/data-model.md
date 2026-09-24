# Phase 1 Data Model: OS Detection and Layer Semantics

Extends the existing entities in `src/types.zig` and `src/scanner.zig`.
Ownership follows the existing convention: everything below is allocated from
the arena of the task that produces it (`LayerSlot.arena` during extraction,
the scan-level `arena` after merge).

## OsRelease (new — `src/osrelease.zig`)

| Field | Type | Notes |
|-------|------|-------|
| `family` | `[]const u8` | raw `ID` value (e.g. `"alpine"`) |
| `version_id` | `[]const u8` | raw `VERSION_ID` value (e.g. `"3.20.3"`) |
| `pretty_name` | `[]const u8` | raw `PRETTY_NAME`, for report display only |

**Derived**: `osvEcosystem(self: OsRelease) []const u8` — implements the
mapping table from `research.md` §1, falling back to `ID_LIKE` then to the
existing generic `Ecosystem.osvName()`.

**Lifecycle**: parsed once per scan from the merged filesystem's
`etc/os-release` (or `usr/lib/os-release`), after layer merge — it is not
per-layer state, since only the final merged content matters (later layers'
os-release fully replaces earlier ones, no field-level merge).

## Ecosystem (extended — `src/types.zig`)

Existing `enum { alpine, debian, rpm }` gains no new variants in this wave
(rpm covers all three container formats); instead `Package.ecosystem` moves
from a fixed 3-way enum tag toward being informed by `OsRelease` at OSV-query
time. `Ecosystem.osvName()` remains the fallback used when no `OsRelease` was
detected. No breaking change to the type: `osvName()` keeps its current
signature; a new call site in `osv.zig` prefers `OsRelease.osvEcosystem()`
when available, falling back to `Ecosystem.osvName()`.

## RpmPackage (new concept, folded into `Package` — `src/types.zig`)

| Field | Type | Notes |
|-------|------|-------|
| `name` | `[]const u8` | existing `Package.name` |
| `version` | `[]const u8` | existing `Package.version`, now formatted as `[epoch:]version-release` per FR-005 |
| `ecosystem` | `Ecosystem` | existing, `.rpm` |
| `epoch` | `?u32` | NEW optional field on `Package`, `null` when absent (rpm epoch is commonly unset) |
| `arch` | `[]const u8` | NEW optional field on `Package`, empty string when unknown |

**Validation**: `name` and `version` are non-empty after parsing (as today);
packages missing a name are dropped with a warning, matching existing
apk/dpkg parser behavior for malformed records.

## LayerEntry (extended — `src/scanner.zig` internal `FoundDb`)

| Field | Type | Notes |
|-------|------|-------|
| `kind` | `pkgdb.DbKind` | existing |
| `path` | `[]const u8` | existing, whiteout-trimmed |
| `data` | `[]const u8` | existing |
| `layer_index` | `usize` | NEW — needed to apply whiteouts in manifest order during merge |

## WhiteoutMarker (new — recorded per layer, consumed at merge)

| Field | Type | Notes |
|-------|------|-------|
| `layer_index` | `usize` | which layer introduced the marker |
| `kind` | `enum { file, opaque }` | `.wh.<name>` vs `.wh..wh..opq` |
| `path` | `[]const u8` | for `.file`: the deleted path (whiteout prefix stripped); for `.opaque`: the directory whose lower-layer contents are all deleted |

**State transition**: during merge, markers are applied in ascending
`layer_index` order interleaved with `LayerEntry`s of the same order (i.e. a
single pass over all layers 0..N, each layer either contributing entries or
consuming markers against the accumulated map) — see `research.md` §2.

## Key Entities (from spec, mapped to code)

- **OsRelease** → `src/osrelease.zig` (new, above).
- **LayerEntry** → existing `FoundDb` in `scanner.zig`, extended with
  `layer_index`; whiteouts become a parallel `WhiteoutMarker` list on
  `LayerSlot`.
- **MergedFs** → the existing `merged: StringArrayHashMapUnmanaged(FoundDb)`
  in `scanImageTar`, now built by the whiteout-aware merge pass instead of
  unconditional highest-layer-wins.
- **RpmPackage** → folded into the existing `Package` struct via two new
  optional fields (`epoch`, `arch`); no new top-level type, per Principle VI
  (prefer extending an existing shape over a parallel one).

## Contracts (function-level, see `contracts/`)

- `osrelease.parse(data: []const u8) !OsRelease`
- `osrelease.OsRelease.osvEcosystem(self: OsRelease) []const u8`
- `pkgdb.parseRpmSqlite(gpa, data: []const u8) ![]types.Package`
- `pkgdb.parseRpmBdb(gpa, data: []const u8) ![]types.Package`
- `pkgdb.parseRpmNdb(gpa, data: []const u8) ![]types.Package`
- `pkgdb.parseHeaderBlob(gpa, blob: []const u8) !?types.Package` (shared)
- `image.classifyWhiteout(path: []const u8) ?WhiteoutMarker.Kind`
- `osv.queryBatch(arena, io, packages) ![]types.Finding` (signature
  unchanged; pagination/retry are internal)
