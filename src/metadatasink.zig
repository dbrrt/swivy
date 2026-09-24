//! A `zocker.tarwalk.Sink` that classifies package databases, os-release
//! content, and whiteout markers out of one layer's tar stream — the same
//! three rules `scanner.scanLayer` applies today against `std.tar.Iterator`
//! (`image.classifyWhiteout`, the os-release path check, `pkgdb.classify`),
//! just driven by zocker's streaming walker instead. This file replaces
//! only the iteration mechanism, not the classification logic.
//!
//! ## Import direction
//!
//! This file deliberately does NOT import `scanner.zig`, even though the
//! natural request ("write into scanner.LayerSlot") would suggest it should.
//! The dependency has to run `scanner -> metadatasink`: scanner.zig is the
//! one that will construct a `MetadataSink` per layer task and hand
//! `.sink()` to `zocker.tarwalk.walk` (that's the whole point of this file),
//! so scanner.zig must import metadatasink.zig. If metadatasink.zig also
//! imported scanner.zig — to reach a `pub`-exported `LayerSlot`/`FoundDb`/
//! `WhiteoutMarker` — that would be `scanner -> metadatasink -> scanner`, a
//! cycle Zig's module system rejects.
//!
//! So instead, `LayerSlot`, `FoundDb` and `WhiteoutMarker` are defined here,
//! structurally identical to scanner.zig's current (private) types of the
//! same name, with zero dependency on scanner.zig in either direction from
//! this file. Wiring scanner.zig to actually use `metadatasink.LayerSlot`
//! as its per-layer slot type (collapsing the duplicate definition) is
//! scanner.zig's side of the change (spec 003 tasks T006/T007), not this
//! file's — this file only needs to not be the thing that introduces the
//! cycle, and defining its own copy of the shape guarantees that regardless
//! of how scanner.zig ends up wired.
//!
//! ## Allocation
//!
//! Everything here is arena-owned: `MetadataSink.gpa` is expected to be the
//! owning layer task's arena allocator (Constitution II: a concurrent task
//! writes only to its own exclusively-owned slot, from its own arena).
//! `onEntry` never allocates on the path that returns `.skip` — the three
//! classifiers below only allocate when they *match* (a genuine whiteout,
//! a wanted os-release/package-db entry), never while rejecting an entry —
//! so a multi-gigabyte irrelevant file costs one `entry.kind`/path check,
//! not a byte of allocation, and the walker discards its body without ever
//! calling into the sink again for it.

const std = @import("std");
const Io = std.Io;
const zocker = @import("zocker");
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");

/// One package database pulled out of a layer. Structurally identical to
/// scanner.zig's private `FoundDb`.
pub const FoundDb = struct {
    kind: pkgdb.DbKind,
    path: []const u8,
    data: []const u8,
    /// Position of the layer that contributed this database, in manifest
    /// (bottom-to-top) order — needed to apply whiteouts correctly.
    layer_index: usize,
};

/// A whiteout marker (`.wh.<name>` or `.wh..wh..opq`) recorded from a layer.
/// Structurally identical to scanner.zig's private `WhiteoutMarker`.
pub const WhiteoutMarker = struct {
    layer_index: usize,
    kind: image.WhiteoutKind,
    /// For `.file`: the deleted path. For `.opaque_dir`: the directory whose
    /// lower-layer contents are all deleted (trailing slash included).
    path: []const u8,
};

/// Everything one layer task collects. All slices are owned by whatever
/// arena `MetadataSink.gpa` allocates from — the caller (scanner.zig's
/// per-layer task) owns the arena itself and frees it after merging.
/// Structurally identical to scanner.zig's private `LayerSlot`, minus the
/// arena and error fields, which stay the caller's concern.
pub const LayerSlot = struct {
    dbs: std.ArrayList(FoundDb) = .empty,
    whiteouts: std.ArrayList(WhiteoutMarker) = .empty,
    /// Raw content of this layer's `etc/os-release` or `usr/lib/os-release`
    /// entry, if any.
    os_release_data: ?[]const u8 = null,
};

/// A `zocker.tarwalk.Sink` over one layer's tar stream. One instance per
/// layer task: `slot` is written only by this instance (Constitution II),
/// and `current` is a single reused `Io.Writer.Allocating` — reset before
/// each entry this sink decides to stream, and handed off (via
/// `toOwnedSlice`) to `slot` when that entry finishes.
pub const MetadataSink = struct {
    gpa: std.mem.Allocator,
    layer_index: usize,
    slot: *LayerSlot,
    current: Io.Writer.Allocating,

    pub fn init(gpa: std.mem.Allocator, layer_index: usize, slot: *LayerSlot) MetadataSink {
        return .{
            .gpa = gpa,
            .layer_index = layer_index,
            .slot = slot,
            .current = .init(gpa),
        };
    }

    pub fn sink(self: *MetadataSink) zocker.tarwalk.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable: zocker.tarwalk.Sink.VTable = .{
        .onEntry = onEntry,
        .onStreamed = onStreamed,
    };

    fn onEntry(ctx: *anyopaque, entry: *const zocker.tarwalk.Entry) anyerror!zocker.tarwalk.Action {
        const self: *MetadataSink = @ptrCast(@alignCast(ctx));

        // scanLayer only ever classifies regular files (whiteout markers,
        // os-release, and package databases are all plain files); dirs,
        // symlinks and hardlinks are skipped before any classifier runs.
        if (entry.kind != .file) return .skip;

        if (try image.classifyWhiteout(self.gpa, entry.path)) |wh| {
            try self.slot.whiteouts.append(self.gpa, .{
                .layer_index = self.layer_index,
                .kind = wh.kind,
                .path = wh.path,
            });
            return .skip;
        }

        if (isWantedOsRelease(entry.path, self.slot.os_release_data != null) or
            pkgdb.classify(entry.path) != null)
        {
            self.current.clearRetainingCapacity();
            return .{ .stream = &self.current.writer };
        }

        return .skip;
    }

    fn onStreamed(ctx: *anyopaque, entry: *const zocker.tarwalk.Entry) anyerror!void {
        const self: *MetadataSink = @ptrCast(@alignCast(ctx));
        const data = try self.current.toOwnedSlice();

        if (isWantedOsRelease(entry.path, self.slot.os_release_data != null)) {
            self.slot.os_release_data = data;
            return;
        }

        // The only other reason `onEntry` returns `.stream` is a package-db
        // match, so this re-classification cannot come back null here.
        const kind = pkgdb.classify(entry.path).?;
        try self.slot.dbs.append(self.gpa, .{
            .kind = kind,
            .path = try self.gpa.dupe(u8, entry.path),
            .data = data,
            .layer_index = self.layer_index,
        });
    }
};

/// Same rule `scanLayer` applies inline: `etc/os-release` always wins;
/// `usr/lib/os-release` only counts while nothing has claimed the slot yet.
/// `already_have` is the caller's `slot.os_release_data != null`, read
/// before this entry could itself have set it — safe because a `MetadataSink`
/// is only ever driven by one `walk` call at a time, sequentially.
fn isWantedOsRelease(path: []const u8, already_have: bool) bool {
    if (std.mem.eql(u8, path, "etc/os-release")) return true;
    if (std.mem.eql(u8, path, "usr/lib/os-release") and !already_have) return true;
    return false;
}

// --- tests -------------------------------------------------------------

const testing = std.testing;

fn writeFile(tw: *std.tar.Writer, path: []const u8, content: []const u8) !void {
    try tw.writeFileBytes(path, content, .{ .mode = 0o644 });
}

fn buildTar(allocator: std.mem.Allocator, write: *const fn (*std.tar.Writer) anyerror!void) ![]u8 {
    var tar: Io.Writer.Allocating = .init(allocator);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try write(&tw);
    try tw.finishPedantically();
    return allocator.dupe(u8, tar.writer.buffered());
}

test "MetadataSink matches scanLayer's classification" {
    const allocator = testing.allocator;
    const big = "z" ** (2 * 1024 * 1024); // 2 MiB irrelevant file.
    const apk_installed =
        \\P:musl
        \\V:1.2.5-r0
        \\
        \\
    ;

    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "usr/bin/irrelevant", big);
            try writeFile(tw, "lib/apk/db/installed", apk_installed);
            try writeFile(tw, "etc/os-release", "ID=alpine\n");
            try writeFile(tw, "var/lib/dpkg/.wh.status", "");
            try writeFile(tw, "usr/bin/also-irrelevant", "noise");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 3, &slot);

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    // Package database: same kind/path/data/layer_index scanLayer would
    // have produced from `std.tar.Iterator` on the same content.
    try testing.expectEqual(@as(usize, 1), slot.dbs.items.len);
    const db = slot.dbs.items[0];
    try testing.expectEqual(pkgdb.DbKind.apk, db.kind);
    try testing.expectEqualStrings("lib/apk/db/installed", db.path);
    try testing.expectEqualStrings(apk_installed, db.data);
    try testing.expectEqual(@as(usize, 3), db.layer_index);

    // os-release.
    try testing.expect(slot.os_release_data != null);
    try testing.expectEqualStrings("ID=alpine\n", slot.os_release_data.?);

    // Whiteout marker: deleted path is the marker's directory + de-prefixed
    // name, exactly what `image.classifyWhiteout` returns.
    try testing.expectEqual(@as(usize, 1), slot.whiteouts.items.len);
    const wh = slot.whiteouts.items[0];
    try testing.expectEqual(image.WhiteoutKind.file, wh.kind);
    try testing.expectEqualStrings("var/lib/dpkg/status", wh.path);
    try testing.expectEqual(@as(usize, 3), wh.layer_index);

    // The two irrelevant files contributed nothing.
    try testing.expectEqual(@as(usize, 1), slot.dbs.items.len);
}

test "MetadataSink prefers etc/os-release over usr/lib/os-release regardless of order" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "usr/lib/os-release", "ID=fallback\n");
            try writeFile(tw, "etc/os-release", "ID=real\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqualStrings("ID=real\n", slot.os_release_data.?);
}

test "MetadataSink opaque-dir whiteout" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "var/lib/.wh..wh..opq", "");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 1, &slot);
    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 1), slot.whiteouts.items.len);
    try testing.expectEqual(image.WhiteoutKind.opaque_dir, slot.whiteouts.items[0].kind);
    try testing.expectEqualStrings("var/lib/", slot.whiteouts.items[0].path);
}

/// Counts bytes requested from a child allocator; used below to prove the
/// `.skip` path does not allocate proportionally to a skipped entry's size.
/// scanner.zig has an equivalent `CountingAllocator`, but it's private, so
/// this is a small local copy for this test (its own doc comment covers
/// why: no dependency on scanner.zig from this file).
const CountingAllocator = struct {
    child: std.mem.Allocator,
    bytes: usize = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const result = self.child.rawAlloc(len, alignment, ret_addr);
        if (result != null) self.bytes += len;
        return result;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ok = self.child.rawResize(memory, alignment, new_len, ret_addr);
        if (ok and new_len > memory.len) self.bytes += new_len - memory.len;
        return ok;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const result = self.child.rawRemap(memory, alignment, new_len, ret_addr);
        if (result != null and new_len > memory.len) self.bytes += new_len - memory.len;
        return result;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "MetadataSink does not allocate proportionally to a skipped entry's size" {
    const allocator = testing.allocator;
    const big_len = 8 * 1024 * 1024; // 8 MiB, all skipped.
    const big = try allocator.alloc(u8, big_len);
    defer allocator.free(big);
    @memset(big, 'q');

    // `buildTar`'s callback is a plain function pointer (no captures), so
    // a runtime-sized body can't flow through it — build the tar by hand.
    var tar_buf: Io.Writer.Allocating = .init(allocator);
    defer tar_buf.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
        try writeFile(&tw, "usr/bin/huge", big);
        try tw.finishPedantically();
    }

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var counter: CountingAllocator = .{ .child = arena };
    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(counter.allocator(), 0, &slot);

    var reader: Io.Reader = .fixed(tar_buf.writer.buffered());
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), slot.dbs.items.len);
    try testing.expectEqual(@as(?[]const u8, null), slot.os_release_data);
    // Nothing was streamed through the sink for the 8 MiB entry, so the
    // sink itself never allocated anywhere near its size — well under 1%
    // of it is generous headroom for the sink's own bookkeeping (there is
    // none on this path, so this should in fact be exactly 0).
    try testing.expect(counter.bytes < big_len / 100);
}
