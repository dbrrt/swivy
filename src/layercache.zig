//! A versioned, digest-keyed on-disk cache of one layer's *extracted
//! metadata* (spec 003 US3, tasks T013/T014): the `metadatasink.FoundDb`,
//! `WhiteoutMarker` and os-release entries a `MetadataSink` collects while
//! walking a layer — never the layer's blob bytes themselves (spec 003's
//! Assumptions: "the cache stores only extracted metadata... so disk usage
//! stays in the low megabytes per image").
//!
//! ## Location
//!
//! `<layers_dir>/<algo>/<hex>` for a `<algo>:<hex>` digest (mirrors the
//! registry's own blob-store layout), where `layers_dir` is
//! `$XDG_CACHE_HOME/swivy/layers` when set, else `~/.cache/swivy/layers`
//! (`resolveLayersDir`).
//!
//! ## Format
//!
//! A small header, then one length-prefixed record per collected entry, all
//! little-endian:
//!
//! ```text
//! magic        [4]u8    "z2lc"
//! version      u16
//! digest_len   u16
//! digest       [digest_len]u8   the "<algo>:<hex>" string this entry was
//!                                written for (a defensive echo, checked on
//!                                read against the digest the caller asked
//!                                for — see below)
//! record_count u32
//! record*                        (record_count of these)
//! ```
//!
//! A record starts with a `tag` byte:
//!
//!   - `0` (FoundDb): `kind: u8` (a `pkgdb.DbKind`), `path` (u32 len +
//!     bytes), `data` (u32 len + bytes).
//!   - `1` (WhiteoutMarker): `kind: u8` (0 = `.file`, 1 = `.opaque_dir`),
//!     `path` (u32 len + bytes).
//!   - `2` (os-release): `data` (u32 len + bytes). At most one of these.
//!   - `3` (language-ecosystem `types.Package`, spec 005 T014): `name` (u32
//!     len + bytes), `version` (u32 len + bytes), `ecosystem: u8`
//!     (`@intFromEnum(types.Ecosystem)`), `has_epoch: u8` + `epoch: u32`
//!     (the u32 is present only when `has_epoch != 0`), `arch` (u32 len +
//!     bytes), `path` (u32 len + bytes). Without this, a cache-hit layer
//!     (`load` returning early with `slot.md = cached`) would silently drop
//!     every language package it had previously found — the live-extraction
//!     path (`scanner.zig`'s `MetadataSink.lang_dispatch`) and the cached
//!     path would disagree on the very same layer, which is exactly the
//!     kind of correctness gap Constitution III (Trivy-parity as the
//!     correctness bar) rules out.
//!
//! `FoundDb.layer_index`/`WhiteoutMarker.layer_index` are deliberately not
//! stored: they name a position in *this scan's* layer list, not a property
//! of the layer's content, so `load` fills them in from the `layer_index`
//! the caller (which already knows where this digest sits in the current
//! image) supplies.
//!
//! ## Corruption and version handling
//!
//! `load` never returns an error for a malformed or outdated file — every
//! failure mode (wrong magic, a `version` other than `format_version`, a
//! `digest` field that doesn't match what was asked for, a truncated or
//! otherwise unparsable record stream) is treated exactly like a cache miss
//! (`null`, logged at `.debug`): the caller falls back to the normal
//! extraction path and overwrites the entry, so a bad file self-heals on
//! the next write rather than failing a scan (spec 003 US3 AS3, T015).
//!
//! ## Atomicity
//!
//! `write` builds the full encoded record set in memory (a single layer's
//! worth of package-db/os-release/whiteout bytes — small, unlike the layer
//! blob itself), writes it to a temp file beside the final path, then
//! renames into place. A crash or a concurrent reader mid-write only ever
//! sees the old file (if any) or the new one in full, never a partial one —
//! the same pattern corail's own `pull_stream.TmpBlob` uses for blobs.

const std = @import("std");
const builtin = @import("builtin");

fn hostPid() i32 {
    if (comptime builtin.os.tag == .linux) return @intCast(std.os.linux.getpid());
    return std.c.getpid();
}
const Io = std.Io;
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");
const metadatasink = @import("metadatasink.zig");
const types = @import("types.zig");

/// Bumped whenever the record encoding below changes. A file whose header
/// carries any other value is treated as absent, not corrupt — see the
/// module doc comment.
pub const format_version: u16 = 1;

const magic = "z2lc";

/// Computes the on-disk cache key `load`/`write` should actually use for
/// one layer: `digest` (its real content digest) unchanged when
/// `scanners`/`skip_dirs`/`skip_files` are all at their default ("every
/// scanner enabled, nothing skipped") — keeping every entry cached before
/// spec 005 valid — otherwise `digest` plus a short hash of the language-
/// classification-affecting options in effect, so a different
/// `--scanners`/`--skip-dirs`/`--skip-files` combination gets its own entry
/// instead of colliding with one written under different options.
///
/// Without this, the cache (keyed purely by content digest, as it was
/// before spec 005 introduced `--scanners`/`--skip-dirs`/`--skip-files` —
/// options that change what a `MetadataSink` walking the *same* layer
/// bytes classifies) would let a hit written under one options combination
/// answer a lookup made under a different one: e.g. a plain `swivy scan`
/// caches every language package it finds, then a later `swivy scan
/// --scanners os` on the same image hits that same cache entry and returns
/// the full package set anyway, `--scanners os` never actually taking
/// effect; the reverse (a `--scanners os` scan run first) poisons the
/// default scan's cache entry the same way, in the opposite direction —
/// found during adversarial review of spec 005's integration wave by
/// re-running the same fixture image through the real CLI twice with
/// different flags and a warm cache, which every offline unit test (never
/// exercising a real `cache_dir`) had no way to catch. `cache_dir` is the
/// default (no flag needed) once `$HOME`/`$XDG_CACHE_HOME` resolves, so
/// this is not a corner case.
pub fn cacheKey(
    arena: std.mem.Allocator,
    digest: []const u8,
    scanners: metadatasink.Scanners,
    skip_dirs: []const []const u8,
    skip_files: []const []const u8,
) ![]const u8 {
    if (scanners.eql(metadatasink.Scanners.initFull()) and skip_dirs.len == 0 and skip_files.len == 0)
        return digest;

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(arena);
    var it = scanners.iterator();
    while (it.next()) |s| {
        try buf.appendSlice(arena, @tagName(s));
        try buf.append(arena, ',');
    }
    try buf.append(arena, '|');
    for (skip_dirs) |d| {
        try buf.appendSlice(arena, d);
        try buf.append(arena, ',');
    }
    try buf.append(arena, '|');
    for (skip_files) |f| {
        try buf.appendSlice(arena, f);
        try buf.append(arena, ',');
    }

    // Hashed (not embedded verbatim) so an arbitrary `--skip-dirs`/
    // `--skip-files` value — which may itself contain `/` — can never turn
    // into extra path components under `entryPath`'s single-filename
    // assumption.
    const hash = std.hash.Wyhash.hash(0, buf.items);
    return std.fmt.allocPrint(arena, "{s}-opts{x}", .{ digest, hash });
}

/// `$XDG_CACHE_HOME/swivy/layers`, or `~/.cache/swivy/layers` when
/// `XDG_CACHE_HOME` is unset or empty. Returns `error.NoHomeDir` only in
/// the fallback case when `HOME` is also unset — callers (`main.zig`) treat
/// that as "caching disabled", not a fatal error.
pub fn resolveLayersDir(arena: std.mem.Allocator, environ_map: *const std.process.Environ.Map) ![]const u8 {
    if (environ_map.get("XDG_CACHE_HOME")) |xdg| {
        if (xdg.len > 0) return std.fs.path.join(arena, &.{ xdg, "swivy", "layers" });
    }
    const home = environ_map.get("HOME") orelse return error.NoHomeDir;
    return std.fs.path.join(arena, &.{ home, ".cache", "swivy", "layers" });
}

/// `<layers_dir>/<algo>/<hex>` for a `<algo>:<hex>` digest string.
fn entryPath(arena: std.mem.Allocator, layers_dir: []const u8, digest: []const u8) ![]const u8 {
    const colon = std.mem.indexOfScalar(u8, digest, ':') orelse return error.InvalidDigest;
    return std.fs.path.join(arena, &.{ layers_dir, digest[0..colon], digest[colon + 1 ..] });
}

/// Looks up `digest` under `layers_dir`. `null` covers every "not usable"
/// outcome (missing file, wrong magic/version, digest mismatch, truncated
/// or malformed records) — see the module doc comment. On a hit, every
/// returned slice (`FoundDb.path`/`.data`, `WhiteoutMarker.path`,
/// `os_release_data`) is a zero-copy view into `arena` (the whole file is
/// read into it, then sliced, never duplicated), so `arena` must outlive
/// the caller's use of the result exactly as it would for freshly extracted
/// data — in practice the layer task's own arena, same as a live extraction
/// would use.
pub fn load(
    arena: std.mem.Allocator,
    io: Io,
    layers_dir: []const u8,
    digest: []const u8,
    layer_index: usize,
) !?metadatasink.LayerSlot {
    const path = entryPath(arena, layers_dir, digest) catch |err| switch (err) {
        error.InvalidDigest => return null,
        else => |e| return e,
    };
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    return decode(arena, bytes, digest, layer_index) catch |err| {
        std.log.debug("layer cache entry {s} unusable, rebuilding: {t}", .{ digest, err });
        return null;
    };
}

/// Writes `slot`'s collected entries under `digest`, atomically (temp file
/// + rename — see the module doc comment). `scratch` backs the in-memory
/// encode buffer and the temp path string; nothing it allocates needs to
/// outlive this call. Safe to call from multiple concurrent layer tasks
/// caching different digests at once: each writes its own `<hex>.tmp-*`
/// name (pid + thread id) before renaming, so no two tasks ever share a
/// temp file, and two tasks racing to cache the *same* digest (a layer
/// repeated within one image) just perform the same rename twice — content
/// is identical either way, and a rename is atomic.
pub fn write(
    io: Io,
    layers_dir: []const u8,
    digest: []const u8,
    slot: *const metadatasink.LayerSlot,
    scratch: std.mem.Allocator,
) !void {
    const path = try entryPath(scratch, layers_dir, digest);
    const dir = std.fs.path.dirname(path) orelse return error.InvalidDigest;
    try Io.Dir.cwd().createDirPath(io, dir);

    var encoded: Io.Writer.Allocating = .init(scratch);
    defer encoded.deinit();
    try encode(&encoded.writer, digest, slot);

    const tmp_path = try std.fmt.allocPrint(scratch, "{s}.tmp-{d}-{d}", .{
        path,
        hostPid(),
        std.Thread.getCurrentId(),
    });

    {
        const file = try Io.Dir.cwd().createFile(io, tmp_path, .{ .truncate = true });
        errdefer file.close(io);
        var write_buffer: [8 * 1024]u8 = undefined;
        var fw = file.writerStreaming(io, &write_buffer);
        fw.interface.writeAll(encoded.writer.buffered()) catch |err| {
            file.close(io);
            Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
            return err;
        };
        fw.interface.flush() catch |err| {
            file.close(io);
            Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
            return err;
        };
        file.close(io);
    }
    Io.Dir.renameAbsolute(tmp_path, path, io) catch |err| {
        Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
        return err;
    };
}

fn encode(w: *Io.Writer, digest: []const u8, slot: *const metadatasink.LayerSlot) !void {
    try w.writeAll(magic);
    try w.writeInt(u16, format_version, .little);
    try w.writeInt(u16, @intCast(digest.len), .little);
    try w.writeAll(digest);

    const os_release_records: u32 = if (slot.os_release_data != null) 1 else 0;
    const record_count: u32 = @intCast(slot.dbs.items.len + slot.whiteouts.items.len + os_release_records + slot.lang_packages.items.len);
    try w.writeInt(u32, record_count, .little);

    for (slot.dbs.items) |db| {
        try w.writeByte(0);
        try w.writeByte(@intFromEnum(db.kind));
        try w.writeInt(u32, @intCast(db.path.len), .little);
        try w.writeAll(db.path);
        try w.writeInt(u32, @intCast(db.data.len), .little);
        try w.writeAll(db.data);
    }
    for (slot.whiteouts.items) |wh| {
        try w.writeByte(1);
        try w.writeByte(@intFromEnum(wh.kind));
        try w.writeInt(u32, @intCast(wh.path.len), .little);
        try w.writeAll(wh.path);
    }
    if (slot.os_release_data) |data| {
        try w.writeByte(2);
        try w.writeInt(u32, @intCast(data.len), .little);
        try w.writeAll(data);
    }
    for (slot.lang_packages.items) |pkg| {
        try w.writeByte(3);
        try w.writeInt(u32, @intCast(pkg.name.len), .little);
        try w.writeAll(pkg.name);
        try w.writeInt(u32, @intCast(pkg.version.len), .little);
        try w.writeAll(pkg.version);
        try w.writeByte(@intFromEnum(pkg.ecosystem));
        if (pkg.epoch) |e| {
            try w.writeByte(1);
            try w.writeInt(u32, e, .little);
        } else {
            try w.writeByte(0);
        }
        try w.writeInt(u32, @intCast(pkg.arch.len), .little);
        try w.writeAll(pkg.arch);
        try w.writeInt(u32, @intCast(pkg.path.len), .little);
        try w.writeAll(pkg.path);
    }
}

/// `null` is this function's only non-error way to say "unusable"; that
/// path is version/digest mismatch (module doc comment). Anything else
/// wrong with the bytes (bad tag, truncated record) is `error.Corrupt*`,
/// caught by `load` and folded into the same "treat as a miss" outcome.
fn decode(arena: std.mem.Allocator, bytes: []const u8, want_digest: []const u8, layer_index: usize) !?metadatasink.LayerSlot {
    var r: ByteReader = .{ .bytes = bytes };
    const got_magic = try r.take(magic.len);
    if (!std.mem.eql(u8, got_magic, magic)) return null;
    const version = try r.readU16();
    if (version != format_version) return null;
    const digest_len = try r.readU16();
    const got_digest = try r.take(digest_len);
    if (!std.mem.eql(u8, got_digest, want_digest)) return null;
    const record_count = try r.readU32();

    var slot: metadatasink.LayerSlot = .{};
    var i: u32 = 0;
    while (i < record_count) : (i += 1) {
        switch (try r.readU8()) {
            0 => {
                const kind = enumFromU8(pkgdb.DbKind, try r.readU8()) orelse return error.CorruptDbKind;
                const path = try r.take(try r.readU32());
                const data = try r.take(try r.readU32());
                try slot.dbs.append(arena, .{ .kind = kind, .path = path, .data = data, .layer_index = layer_index });
            },
            1 => {
                const kind = enumFromU8(image.WhiteoutKind, try r.readU8()) orelse return error.CorruptWhiteoutKind;
                const path = try r.take(try r.readU32());
                try slot.whiteouts.append(arena, .{ .layer_index = layer_index, .kind = kind, .path = path });
            },
            2 => {
                if (slot.os_release_data != null) return error.DuplicateOsRelease;
                slot.os_release_data = try r.take(try r.readU32());
            },
            3 => {
                const pkg_name = try r.take(try r.readU32());
                const pkg_version = try r.take(try r.readU32());
                const ecosystem = enumFromU8(types.Ecosystem, try r.readU8()) orelse return error.CorruptEcosystem;
                const has_epoch = try r.readU8();
                const epoch: ?u32 = if (has_epoch != 0) try r.readU32() else null;
                const arch = try r.take(try r.readU32());
                const path = try r.take(try r.readU32());
                try slot.lang_packages.append(arena, .{
                    .name = pkg_name,
                    .version = pkg_version,
                    .ecosystem = ecosystem,
                    .epoch = epoch,
                    .arch = arch,
                    .path = path,
                });
            },
            else => return error.UnknownRecordTag,
        }
    }
    return slot;
}

/// `std.meta` carries no runtime int-to-enum-with-bounds-check helper in
/// this Zig version, so a small local one stands in for it: `null` for an
/// out-of-range byte (a corrupt or future-format record), the matching tag
/// otherwise.
fn enumFromU8(comptime E: type, value: u8) ?E {
    inline for (std.meta.fields(E)) |f| {
        if (f.value == value) return @enumFromInt(value);
    }
    return null;
}

/// Sequential zero-copy reader over an in-memory buffer: every `take`
/// returns a slice straight into `bytes` (which itself is arena-owned, read
/// whole by `load`), so decoding a cache hit allocates nothing beyond the
/// small `ArrayList`s `slot.dbs`/`slot.whiteouts` grow into.
const ByteReader = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn take(self: *ByteReader, n: usize) ![]const u8 {
        if (n > self.bytes.len - self.pos) return error.Truncated;
        const s = self.bytes[self.pos .. self.pos + n];
        self.pos += n;
        return s;
    }

    fn readU8(self: *ByteReader) !u8 {
        return (try self.take(1))[0];
    }

    fn readU16(self: *ByteReader) !u16 {
        return std.mem.readInt(u16, (try self.take(2))[0..2], .little);
    }

    fn readU32(self: *ByteReader) !u32 {
        return std.mem.readInt(u32, (try self.take(4))[0..4], .little);
    }
};

/// One evictable entry found under `layers_dir` during `gc`.
const Entry = struct {
    /// `<algo>` component (owned by the arena passed to `gc`).
    algo: []const u8,
    /// `<hex>` component (owned by the arena passed to `gc`).
    name: []const u8,
    size: u64,
    mtime: Io.Timestamp,
};

pub const GcResult = struct {
    removed_files: usize = 0,
    removed_bytes: u64 = 0,
    remaining_files: usize = 0,
    remaining_bytes: u64 = 0,
};

/// Reclaims disk space under `layers_dir` down to `max_bytes`, oldest
/// (by mtime) entries first, so the cache can be handed a `--max-size` in CI
/// without growing without bound across persisted runs (the cache itself has
/// no expiry: a changed layer gets a new digest automatically, but nothing
/// ever removed an old one). Two independent things are cleaned up:
///
///   - a stale `*.tmp-<pid>-<tid>` file (a `write` that crashed or was killed
///     mid-rename, see the module doc comment's Atomicity section) is always
///     removed, regardless of `max_bytes` — it is never a valid cache entry
///     and `write` would never reuse its name.
///   - once every valid entry's total size is known, entries are evicted
///     oldest-mtime-first until the total is at or under `max_bytes`.
///
/// A missing `layers_dir` (cache never used) is not an error: this returns
/// a zero `GcResult`, the same as a cache already under budget.
pub fn gc(arena: std.mem.Allocator, io: Io, layers_dir: []const u8, max_bytes: u64) !GcResult {
    var result: GcResult = .{};
    var root = Io.Dir.cwd().openDir(io, layers_dir, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return result,
        else => |e| return e,
    };
    defer root.close(io);

    var entries: std.ArrayList(Entry) = .empty;
    var it = root.iterate();
    while (try it.next(io)) |algo_entry| {
        if (algo_entry.kind != .directory) continue;
        const algo = try arena.dupe(u8, algo_entry.name);
        var sub = try root.openDir(io, algo_entry.name, .{ .iterate = true });
        defer sub.close(io);

        var sub_it = sub.iterate();
        while (try sub_it.next(io)) |file_entry| {
            if (file_entry.kind != .file) continue;
            if (std.mem.indexOf(u8, file_entry.name, ".tmp-") != null) {
                const st = sub.statFile(io, file_entry.name, .{}) catch continue;
                sub.deleteFile(io, file_entry.name) catch continue;
                result.removed_files += 1;
                result.removed_bytes += st.size;
                continue;
            }
            const st = sub.statFile(io, file_entry.name, .{}) catch continue;
            try entries.append(arena, .{
                .algo = algo,
                .name = try arena.dupe(u8, file_entry.name),
                .size = st.size,
                .mtime = st.mtime,
            });
        }
    }

    std.mem.sort(Entry, entries.items, {}, struct {
        fn lessThan(_: void, a: Entry, b: Entry) bool {
            return a.mtime.nanoseconds < b.mtime.nanoseconds;
        }
    }.lessThan);

    var total: u64 = 0;
    for (entries.items) |e| total += e.size;

    var evict_upto: usize = 0;
    while (total > max_bytes and evict_upto < entries.items.len) : (evict_upto += 1) {
        total -= entries.items[evict_upto].size;
    }

    for (entries.items[0..evict_upto]) |e| {
        var sub = root.openDir(io, e.algo, .{}) catch continue;
        defer sub.close(io);
        sub.deleteFile(io, e.name) catch continue;
        result.removed_files += 1;
        result.removed_bytes += e.size;
    }
    result.remaining_files = entries.items.len - evict_upto;
    result.remaining_bytes = total;
    return result;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn tmpLayersDir(gpa: std.mem.Allocator, io: Io, tmp: *std.testing.TmpDir) ![]const u8 {
    var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buffer);
    return gpa.dupe(u8, buffer[0..n]);
}

test "write then load round-trips dbs, whiteouts and os-release" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    var slot: metadatasink.LayerSlot = .{};
    try slot.dbs.append(arena, .{ .kind = .apk, .path = "lib/apk/db/installed", .data = "P:musl\nV:1.2.5-r0\n\n", .layer_index = 0 });
    try slot.whiteouts.append(arena, .{ .layer_index = 0, .kind = .file, .path = "var/lib/dpkg/status" });
    slot.os_release_data = "ID=alpine\n";

    const digest = "sha256:" ++ "ab" ** 32;
    var scratch_state: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_state.deinit();
    try write(io, layers_dir, digest, &slot, scratch_state.allocator());

    var load_arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer load_arena_state.deinit();
    const loaded = (try load(load_arena_state.allocator(), io, layers_dir, digest, 7)).?;

    try testing.expectEqual(@as(usize, 1), loaded.dbs.items.len);
    try testing.expectEqual(pkgdb.DbKind.apk, loaded.dbs.items[0].kind);
    try testing.expectEqualStrings("lib/apk/db/installed", loaded.dbs.items[0].path);
    try testing.expectEqualStrings("P:musl\nV:1.2.5-r0\n\n", loaded.dbs.items[0].data);
    // layer_index comes from the *load* call, not what was written.
    try testing.expectEqual(@as(usize, 7), loaded.dbs.items[0].layer_index);

    try testing.expectEqual(@as(usize, 1), loaded.whiteouts.items.len);
    try testing.expectEqual(image.WhiteoutKind.file, loaded.whiteouts.items[0].kind);
    try testing.expectEqualStrings("var/lib/dpkg/status", loaded.whiteouts.items[0].path);
    try testing.expectEqual(@as(usize, 7), loaded.whiteouts.items[0].layer_index);

    try testing.expectEqualStrings("ID=alpine\n", loaded.os_release_data.?);
}

test "write then load round-trips language-ecosystem packages (spec 005 T014)" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    var slot: metadatasink.LayerSlot = .{};
    try slot.lang_packages.append(arena, .{
        .name = "leftpad",
        .version = "1.3.0",
        .ecosystem = .npm,
        .path = "node_modules/leftpad/package.json",
    });
    try slot.lang_packages.append(arena, .{
        .name = "com.example:simple-lib",
        .version = "1.2.3",
        .ecosystem = .maven,
        .path = "usr/lib/app/simple.jar",
    });

    const digest = "sha256:" ++ "33" ** 32;
    var scratch_state: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_state.deinit();
    try write(io, layers_dir, digest, &slot, scratch_state.allocator());

    var load_arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer load_arena_state.deinit();
    const loaded = (try load(load_arena_state.allocator(), io, layers_dir, digest, 0)).?;

    try testing.expectEqual(@as(usize, 2), loaded.lang_packages.items.len);
    try testing.expectEqualStrings("leftpad", loaded.lang_packages.items[0].name);
    try testing.expectEqualStrings("1.3.0", loaded.lang_packages.items[0].version);
    try testing.expectEqual(types.Ecosystem.npm, loaded.lang_packages.items[0].ecosystem);
    try testing.expectEqualStrings("node_modules/leftpad/package.json", loaded.lang_packages.items[0].path);
    try testing.expectEqual(@as(?u32, null), loaded.lang_packages.items[0].epoch);
    try testing.expectEqualStrings("com.example:simple-lib", loaded.lang_packages.items[1].name);
    try testing.expectEqual(types.Ecosystem.maven, loaded.lang_packages.items[1].ecosystem);
}

test "load returns null for a missing entry" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    const result = try load(arena_state.allocator(), io, layers_dir, "sha256:" ++ "00" ** 32, 0);
    try testing.expect(result == null);
}

test "load treats a bumped format version as a miss, not an error (spec 003 US3 T015)" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    const digest = "sha256:" ++ "cd" ** 32;
    var slot: metadatasink.LayerSlot = .{};
    slot.os_release_data = "ID=alpine\n";
    var scratch_state: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_state.deinit();
    try write(io, layers_dir, digest, &slot, scratch_state.allocator());

    // Flip the on-disk version field to something `format_version` will
    // never equal, in place — simulating a file written by a future swivy.
    const path = try entryPath(arena, layers_dir, digest);
    {
        const file = try Io.Dir.cwd().openFile(io, path, .{ .mode = .read_write });
        defer file.close(io);
        var buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &buf, format_version +% 1, .little);
        // version field is right after the 4-byte magic.
        try file.writePositionalAll(io, &buf, magic.len);
    }

    var load_arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer load_arena_state.deinit();
    const result = try load(load_arena_state.allocator(), io, layers_dir, digest, 0);
    try testing.expect(result == null);
}

test "load treats a garbage/truncated file as a miss, not an error" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    const digest = "sha256:" ++ "ef" ** 32;
    const path = try entryPath(arena_state.allocator(), layers_dir, digest);
    try Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(path).?);
    {
        const file = try Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
        defer file.close(io);
        try file.writePositionalAll(io, "z2lc\x01\x00garbage-not-enough-bytes", 0);
    }

    const result = try load(arena_state.allocator(), io, layers_dir, digest, 0);
    try testing.expect(result == null);
}

test "load rejects a digest mismatch (path collision / bit-flip guard)" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    var slot: metadatasink.LayerSlot = .{};
    slot.os_release_data = "ID=alpine\n";
    var scratch_state: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_state.deinit();
    try write(io, layers_dir, "sha256:" ++ "11" ** 32, &slot, scratch_state.allocator());

    // decode() is exercised directly here: entryPath is keyed by the digest
    // string itself, so two different digests never collide on disk in
    // practice — this proves the defensive check works if they ever did
    // (e.g. a future path-normalization bug).
    const bytes = try Io.Dir.cwd().readFileAlloc(io, try entryPath(arena, layers_dir, "sha256:" ++ "11" ** 32), arena, .unlimited);
    const result = try decode(arena, bytes, "sha256:" ++ "22" ** 32, 0);
    try testing.expect(result == null);
}

test "resolveLayersDir prefers XDG_CACHE_HOME over HOME" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("XDG_CACHE_HOME", "/xdg-cache");
    try env.put("HOME", "/home/someone");
    try testing.expectEqualStrings("/xdg-cache/swivy/layers", try resolveLayersDir(arena, &env));
}

test "resolveLayersDir falls back to HOME/.cache when XDG_CACHE_HOME is unset" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try env.put("HOME", "/home/someone");
    try testing.expectEqualStrings("/home/someone/.cache/swivy/layers", try resolveLayersDir(arena, &env));
}

test "gc on a missing layers_dir is a no-op" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();

    const result = try gc(arena_state.allocator(), io, "/does/not/exist/swivy-layers-gc-test", 1);
    try testing.expectEqual(GcResult{}, result);
}

test "gc removes stale tmp files unconditionally and evicts oldest entries over budget" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const layers_dir = try tmpLayersDir(gpa, io, &tmp);
    defer gpa.free(layers_dir);

    var slot: metadatasink.LayerSlot = .{};
    slot.os_release_data = "ID=alpine\n";
    var scratch_state: std.heap.ArenaAllocator = .init(gpa);
    defer scratch_state.deinit();

    const digests = [_][]const u8{
        "sha256:" ++ "01" ** 32,
        "sha256:" ++ "02" ** 32,
        "sha256:" ++ "03" ** 32,
    };
    for (digests) |d| try write(io, layers_dir, d, &slot, scratch_state.allocator());

    // A stray temp file, as a crashed `write` would leave behind: removed
    // regardless of the budget.
    const stale_tmp = try entryPath(arena, layers_dir, digests[0]);
    const stale_tmp_path = try std.fmt.allocPrint(arena, "{s}.tmp-999-1", .{stale_tmp});
    {
        const file = try Io.Dir.cwd().createFile(io, stale_tmp_path, .{ .truncate = true });
        defer file.close(io);
        try file.writePositionalAll(io, "partial", 0);
    }

    // Give the entries distinct mtimes, oldest first, so eviction order is
    // deterministic.
    var t: i96 = 1_000_000_000;
    for (digests) |d| {
        const path = try entryPath(arena, layers_dir, d);
        const file = try Io.Dir.cwd().openFile(io, path, .{ .mode = .read_write });
        defer file.close(io);
        try file.setTimestamps(io, .{
            .access_timestamp = .{ .new = .{ .nanoseconds = t } },
            .modify_timestamp = .{ .new = .{ .nanoseconds = t } },
        });
        t += 1_000_000_000;
    }

    var size_state: std.heap.ArenaAllocator = .init(gpa);
    defer size_state.deinit();
    const one_entry_size = (try Io.Dir.cwd().statFile(io, try entryPath(size_state.allocator(), layers_dir, digests[0]), .{})).size;

    // Budget for exactly two of the three entries: the oldest (digests[0])
    // must go, the two newer ones must survive.
    const result = try gc(arena, io, layers_dir, one_entry_size * 2);

    try testing.expect(result.removed_files >= 2); // the stale tmp + the oldest entry
    try testing.expectEqual(@as(usize, 2), result.remaining_files);

    try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, stale_tmp_path, .{}));
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, try entryPath(arena, layers_dir, digests[0]), .{}));
    try Io.Dir.cwd().access(io, try entryPath(arena, layers_dir, digests[1]), .{});
    try Io.Dir.cwd().access(io, try entryPath(arena, layers_dir, digests[2]), .{});
}

test "resolveLayersDir surfaces NoHomeDir when neither is set" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    try testing.expectError(error.NoHomeDir, resolveLayersDir(arena, &env));
}
