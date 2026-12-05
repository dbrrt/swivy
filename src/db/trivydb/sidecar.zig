//! Durable spec 013 US3 sidecar: trivy-db's own `data-source` bucket
//! attribution (`ingest.DataSourceEntry`, `drive.zig`'s `IngestResult.
//! data_sources`) and `metadata.json` freshness fields
//! (`trivydb/fetch.zig`'s `Metadata`), persisted into the generation
//! directory so `swivy db status` — a *separate* process invocation, after
//! `db update`'s own process has already exited — can still report them
//! (contracts/cli.md's `trivy_db` object).
//!
//! This follows `mirror.zig`'s own `SOURCE` sidecar precedent exactly: a
//! small file written into the generation directory via
//! `Io.Dir.createFileAtomic`/`.replace` (the same atomic-publish idiom
//! every other per-generation file in this project uses), read back with
//! a function that returns `null` when the sidecar doesn't exist. It is
//! its own module, not folded into `mirror.zig`, because it is trivy-db-
//! specific (plan.md's Structure Decision: new code lives under
//! `src/db/trivydb/`, isolated from the rest of `src/db/`) and because
//! `SOURCE`'s own record shape (a flat single record: which mirror, which
//! generation, when installed) doesn't fit this sidecar's shape (a list of
//! per-bucket attribution records plus a small freshness record) — hence
//! a small embedded JSON blob (`std.json.Stringify`/`parseFromSliceLeaky`,
//! the same idiom `mirror.zig`'s own `index.json`/`state.json` already
//! use) rather than `SOURCE`'s flat `key=value` lines.
//!
//! Written only when a run's `--source` is `trivy-db` or `both`
//! (`update.zig`'s `runUpdate`, right before `publish.publish`); absent
//! entirely for an `osv`-only generation, exactly like `SOURCE` is absent
//! for a locally-built one — `db status` omits the whole `trivy_db:` block
//! rather than printing a null/placeholder (contracts/cli.md).

const std = @import("std");
const Io = std.Io;
const ingest = @import("ingest.zig");
const fetch = @import("fetch.zig");

/// The sidecar's file name inside a generation directory, alongside
/// `MANIFEST.swivym` and (when present) `mirror.zig`'s own `SOURCE`.
pub const file_name = "TRIVYDB";

/// One `data-source` bucket entry, in the exact shape `ingest.
/// DataSourceEntry` already has (reused directly rather than duplicated —
/// both the write and read sides of this sidecar are this same type, so
/// there is exactly one definition of "what an attribution record is").
pub const DataSource = ingest.DataSourceEntry;

/// The sidecar's whole parsed content.
pub const Sidecar = struct {
    /// trivy-db's own `metadata.json` `Version` field.
    version: u32,
    /// trivy-db's own `metadata.json` `UpdatedAt` field (RFC 3339 text,
    /// passed through verbatim — `db status` prints it as-is, exactly like
    /// `manifest.zig`'s own timestamps are formatted at print time, not
    /// parse time).
    updated_at: []const u8,
    /// trivy-db's own `metadata.json` `NextUpdate` field.
    next_update: []const u8,
    /// Every top-level bucket's attribution from trivy-db's `data-source`
    /// bucket (`drive.zig`'s `IngestResult.data_sources`), unordered.
    data_sources: []const DataSource,
};

/// Writes `gen_dir`'s `TRIVYDB` sidecar. `metadata.downloaded_at` is
/// deliberately omitted: every real trivy-db artifact inspected this
/// session carries the sentinel `"0001-01-01T00:00:00Z"` in that field (it
/// is trivy-db's own bookkeeping timestamp for when *it* downloaded its
/// upstream feeds into its own build, not information about this fetch),
/// so it carries no information worth persisting.
pub fn write(arena: std.mem.Allocator, io: Io, gen_dir: Io.Dir, metadata: fetch.Metadata, data_sources: []const DataSource) !void {
    const sidecar: Sidecar = .{
        .version = metadata.version,
        .updated_at = metadata.updated_at,
        .next_update = metadata.next_update,
        .data_sources = data_sources,
    };
    const json = try std.json.Stringify.valueAlloc(arena, sidecar, .{ .whitespace = .indent_2 });
    const bytes = try std.fmt.allocPrint(arena, "{s}\n", .{json});

    var atomic = try gen_dir.createFileAtomic(io, file_name, .{ .replace = true });
    defer atomic.deinit(io);
    try atomic.file.writePositionalAll(io, bytes, 0);
    try atomic.file.sync(io);
    try atomic.replace(io);
}

/// Reads a generation directory's `TRIVYDB` sidecar; `null` when the
/// generation has no trivy-db-sourced data (an `osv`-only build, or a
/// pre-spec-013 generation) — mirrors `mirror.zig`'s own `readSource`
/// contract exactly. Strings are `arena`-owned.
pub fn read(arena: std.mem.Allocator, io: Io, gen_dir: Io.Dir) !?Sidecar {
    const bytes = gen_dir.readFileAlloc(io, file_name, arena, .limited(16 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    return try std.json.parseFromSliceLeaky(Sidecar, arena, bytes, .{ .ignore_unknown_fields = true });
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

const testing = std.testing;

test "write/read: round-trips metadata and data-source attribution" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const metadata: fetch.Metadata = .{
        .version = 2,
        .updated_at = "2026-09-26T19:03:57Z",
        .next_update = "2026-09-27T19:03:57Z",
        .downloaded_at = "0001-01-01T00:00:00Z",
    };
    const sources = [_]DataSource{
        .{ .bucket_name = "debian 12", .source_id = "debian", .source_name = "Debian Security Tracker", .url = "https://example.invalid/debian" },
        .{ .bucket_name = "wolfi", .source_id = "wolfi", .source_name = "Wolfi Secdb", .url = null },
    };

    try write(arena, io, tmp.dir, metadata, &sources);

    const got = (try read(arena, io, tmp.dir)).?;
    try testing.expectEqual(@as(u32, 2), got.version);
    try testing.expectEqualStrings("2026-09-26T19:03:57Z", got.updated_at);
    try testing.expectEqualStrings("2026-09-27T19:03:57Z", got.next_update);
    try testing.expectEqual(@as(usize, 2), got.data_sources.len);

    var by_bucket: std.StringHashMap(DataSource) = .init(testing.allocator);
    defer by_bucket.deinit();
    for (got.data_sources) |d| try by_bucket.put(d.bucket_name, d);
    try testing.expectEqualStrings("Debian Security Tracker", by_bucket.get("debian 12").?.source_name);
    try testing.expectEqualStrings("https://example.invalid/debian", by_bucket.get("debian 12").?.url.?);
    try testing.expectEqualStrings("Wolfi Secdb", by_bucket.get("wolfi").?.source_name);
    try testing.expect(by_bucket.get("wolfi").?.url == null);
}

test "read: null when the sidecar does not exist (osv-only generation)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    const got = try read(arena_state.allocator(), io, tmp.dir);
    try testing.expect(got == null);
}
