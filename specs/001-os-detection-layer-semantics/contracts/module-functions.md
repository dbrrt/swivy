# Contracts: New and Changed Functions

This is an internal Zig library, not a network or CLI-surface API, so
"contracts" are the function signatures and behavioral guarantees each new or
changed module boundary must uphold. Every function below is a pure
allocator-in-bytes-out function, consistent with Principle VI (explicit
resource ownership) — no function here spawns concurrency or touches shared
state directly; callers wire them into the existing `Io.Group` stages.

## `src/osrelease.zig` (new module)

```zig
pub const OsRelease = struct {
    family: []const u8,
    version_id: []const u8,
    pretty_name: []const u8,

    pub fn osvEcosystem(self: OsRelease) []const u8;
};

/// Parses KEY=VALUE os-release content. Returns error.InvalidOsRelease if
/// no ID field is present. Values are allocated from `gpa`.
pub fn parse(gpa: std.mem.Allocator, data: []const u8) !OsRelease;
```

- **Precondition**: `data` is the merged (post-whiteout) content of
  `etc/os-release` or `usr/lib/os-release`.
- **Postcondition**: `family` is lowercase, matching the raw `ID` value;
  unknown `ID`s do not error — `osvEcosystem()` falls back per research.md §1.
- **Test**: unit tests with real os-release excerpts from Alpine, Debian,
  Ubuntu, UBI9, Rocky, Amazon Linux 2023, openSUSE Leap.

## `src/pkgdb.zig` (extended)

```zig
pub const DbKind = enum { apk, dpkg, dpkg_status_d, rpm_sqlite, rpm_bdb, rpm_ndb };

pub fn classify(path: []const u8) ?DbKind; // extended match table

pub fn parse(gpa: std.mem.Allocator, kind: DbKind, data: []const u8) ![]types.Package;
// dispatches to the format-specific parser below; rpm_* all funnel through
// parseHeaderBlob.

fn parseHeaderBlob(gpa: std.mem.Allocator, blob: []const u8) !?types.Package;
fn parseRpmSqlite(gpa: std.mem.Allocator, data: []const u8) ![]types.Package;
fn parseRpmBdb(gpa: std.mem.Allocator, data: []const u8) ![]types.Package;
fn parseRpmNdb(gpa: std.mem.Allocator, data: []const u8) ![]types.Package;
fn parseDpkgStatusD(gpa: std.mem.Allocator, data: []const u8) !?types.Package; // single-package variant
```

- **Postcondition**: every returned `types.Package` for an rpm kind has
  non-empty `name` and `version` formatted as `[epoch:]version-release`; a
  malformed record (unparseable header, truncated blob) is skipped, not
  fatal, matching existing apk/dpkg error tolerance.
- **Error contract**: a *structurally* corrupt database (bad magic, page
  count that overruns the file) returns `error.CorruptDatabase` — this is
  fatal per spec User Story 3 Acceptance Scenario 4, distinct from a single
  skippable bad record.
- **Test**: fixtures under `testdata/rpm/` — one minimal real db per format
  (2-3 packages each), one corrupt fixture per format for the error path.

## `src/image.zig` (extended)

```zig
pub const WhiteoutKind = enum { file, opaque };

/// Returns the whiteout kind and the affected path (whiteout prefix
/// stripped) if `path` is a whiteout marker, else null.
pub fn classifyWhiteout(path: []const u8) ?struct { kind: WhiteoutKind, path: []const u8 };
```

- **Test**: table-driven unit test covering `.wh.<name>`, `.wh..wh..opq`, and
  non-whiteout paths (including a file that happens to start with `.wh` but
  isn't a marker, e.g. `.wheel-config`).

## `src/scanner.zig` (extended, internal only — no new public contract)

- `LayerSlot` gains a `whiteouts: std.ArrayList(WhiteoutMarker)` alongside
  the existing `dbs`.
- The merge step (today: unconditional "last write wins" over `merged`)
  becomes a single ordered pass over `layers` 0..N applying each layer's
  `dbs` entries and `whiteouts` in sequence, per `data-model.md`'s
  `WhiteoutMarker` state transition. This pass is still fully serial (it
  already ran after `group.await`) — Principle I is unaffected since no
  concurrent stage's shape changes.
- After merge, `scanImageTar` parses `etc/os-release` (if present in
  `merged`) via `osrelease.parse` and threads the resulting `OsRelease`
  through to the OSV stage.

## `src/osv.zig` (extended)

```zig
pub fn queryBatch(
    arena: std.mem.Allocator,
    io: Io,
    packages: []const types.Package,
    os_release: ?osrelease.OsRelease, // NEW param, null = use Package.ecosystem.osvName()
) ![]types.Finding;
```

- **Postcondition**: every query's `ecosystem` string is
  `os_release.?.osvEcosystem()` when non-null, else the existing
  `pkg.ecosystem.osvName()`. Pagination is followed to completion (no
  `next_page_token` left unresolved) before the function returns. Failed
  retries (429/5xx exhausted) return `error.OsvRequestFailed` for that
  subset — per FR-008 this is a fatal scan error, consistent with today's
  behavior of failing the whole scan on any OSV error.
- **Test**: fixture-driven — a recorded initial response with
  `next_page_token` plus a recorded follow-up response, served by a fake
  `std.http.Client`-compatible test transport or a loopback test server,
  asserting both pages' findings are merged and no network call reaches the
  real OSV.dev host during `zig build test`.

## `src/report.zig` (extended)

- `writeJson` gains an `os: ?struct { family: []const u8, version: []const u8 }`
  field in the `Doc` struct (FR-009), populated from the scan's `OsRelease`
  when present, `null` otherwise (e.g. distroless with no os-release).
