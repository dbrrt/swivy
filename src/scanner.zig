//! Scan orchestration. Parallelism happens at two points, both via
//! `std.Io.Group` structured concurrency:
//!
//!   1. every image layer is scanned for package databases concurrently;
//!   2. OSV.dev queries are fanned out in fixed-size chunks concurrently.
//!
//! Each concurrent task writes exclusively to its own pre-allocated slot
//! (with its own arena), so no locking is needed.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");
const osrelease = @import("osrelease.zig");
const osv = @import("osv.zig");

pub const Options = struct {
    /// Number of packages per OSV querybatch request.
    osv_chunk_size: usize = 100,
    /// Skip the network and only inventory packages.
    offline: bool = false,
    /// Record per-stage wall time, task counts, and byte counts in
    /// `ScanResult.timings`. When false the only cost is a bool branch at
    /// each stage boundary (FR-007).
    timings: bool = false,
};

/// Per-stage instrumentation of one `scanImageTar` call, populated only when
/// `Options.timings` is set. Every field is written by the parent between
/// stages, never by a concurrent task (Constitution Principle II).
///
/// Durations come from the `awake` monotonic clock (`CLOCK_MONOTONIC` on
/// Linux) and are wall time, not CPU time. The field names double as the
/// JSON contract in `report.writeJson` and are read by the bench tool.
pub const Timings = struct {
    /// Reading `manifest.json` from the image tarball.
    manifest_ns: u64 = 0,
    /// Concurrent per-layer extraction (spawn through `Group.await`).
    layers_ns: u64 = 0,
    /// Serial merge of layer slots (whiteouts), package-db parsing, and
    /// os-release detection.
    inventory_ns: u64 = 0,
    /// Concurrent OSV.dev matching (spawn through `Group.await` plus the
    /// findings merge). Zero when `Options.offline` is set.
    match_ns: u64 = 0,
    /// Number of layer tasks spawned (one per manifest layer).
    layer_tasks: usize = 0,
    /// Number of OSV chunk tasks spawned (zero when offline).
    osv_tasks: usize = 0,
    /// Total bytes of package-database and os-release content the layer
    /// tasks pulled out of the layers, summed by the parent after await.
    bytes_extracted: u64 = 0,
    /// Bytes requested from the scan-level (caller-owned) arena during the
    /// scan: allocations plus growth on resize/remap; frees are not
    /// subtracted. Only the parent's arena is counted: each concurrent
    /// task owns a private arena backed by `gpa`, and counting those would
    /// either need a shared atomic counter or a per-slot wrapper, neither
    /// of which this instrumentation justifies yet.
    alloc_bytes: u64 = 0,
};

pub const ScanResult = struct {
    packages: []const types.Package,
    findings: []const types.Finding,
    layers_scanned: usize,
    /// The detected OS release, when `etc/os-release` (or
    /// `usr/lib/os-release`) was present in the merged filesystem.
    os_release: ?osrelease.OsRelease = null,
    /// Stage timings; non-null only when `Options.timings` was set.
    timings: ?Timings = null,
};

/// Minimal `std.mem.Allocator` wrapper that counts bytes requested from a
/// child allocator. Used only when `Options.timings` is on, to fill
/// `Timings.alloc_bytes` for the scan-level arena; it is not thread-safe
/// and is only ever driven from the parent.
const CountingAllocator = struct {
    child: std.mem.Allocator,
    bytes: u64 = 0,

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

/// Returns the nanoseconds elapsed on the `awake` monotonic clock since
/// `last`, and moves `last` forward to now. Only called when timings are on.
fn lap(io: Io, last: *Io.Timestamp) u64 {
    const now = Io.Clock.awake.now(io);
    const elapsed = last.durationTo(now).toNanoseconds();
    last.* = now;
    // The monotonic clock never goes backwards, but the Io contract only
    // promises "not decreasing", so clamp defensively rather than trap.
    return @intCast(@max(elapsed, 0));
}

const FoundDb = struct {
    kind: pkgdb.DbKind,
    path: []const u8,
    data: []const u8,
    /// Position of the layer that contributed this database, in manifest
    /// (bottom-to-top) order — needed to apply whiteouts correctly.
    layer_index: usize,
};

/// A whiteout marker (`.wh.<name>` or `.wh..wh..opq`) recorded from a layer,
/// consumed when building the merged filesystem view.
const WhiteoutMarker = struct {
    layer_index: usize,
    kind: image.WhiteoutKind,
    /// For `.file`: the deleted path. For `.opaque_dir`: the directory whose
    /// lower-layer contents are all deleted (trailing slash included).
    path: []const u8,
};

const LayerSlot = struct {
    arena: std.heap.ArenaAllocator,
    dbs: std.ArrayList(FoundDb) = .empty,
    whiteouts: std.ArrayList(WhiteoutMarker) = .empty,
    /// Raw content of this layer's `etc/os-release` or `usr/lib/os-release`
    /// entry, if any (arena-owned, like everything else in this slot).
    os_release_data: ?[]const u8 = null,
    err: ?anyerror = null,
};

const OsvSlot = struct {
    arena: std.heap.ArenaAllocator,
    findings: []const types.Finding = &.{},
    err: ?anyerror = null,
};

/// Spawns `function` concurrently when the Io implementation supports it,
/// falling back to plain async (which may run eagerly inline) otherwise.
fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Scans a `docker save` tarball. `result_arena` owns everything in the
/// returned `ScanResult`; per-task scratch memory is freed before returning.
pub fn scanImageTar(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    tar_path: []const u8,
    options: Options,
) !ScanResult {
    // With timings on, route the parent's allocations through a counting
    // wrapper; the memory still lives in `result_arena`, so ownership is
    // unchanged. With timings off, `arena` is `result_arena` itself.
    var counter: CountingAllocator = .{ .child = result_arena };
    const arena = if (options.timings) counter.allocator() else result_arena;
    var timings: ?Timings = if (options.timings) .{} else null;
    var last: Io.Timestamp = if (options.timings) Io.Clock.awake.now(io) else .zero;

    const manifests = try image.readManifest(arena, io, tar_path);
    if (manifests.len == 0) return error.NoManifest;
    // `docker save <one image>` produces a single manifest entry.
    const layers = manifests[0].Layers;
    if (timings) |*t| t.manifest_ns = lap(io, &last);

    // Stage 1: scan all layers concurrently.
    const slots = try arena.alloc(LayerSlot, layers.len);
    for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (slots) |*slot| slot.arena.deinit();

    var group: Io.Group = .init;
    for (layers, slots, 0..) |layer, *slot, layer_index| {
        spawn(&group, io, scanLayerTask, .{ io, tar_path, layer, layer_index, slot });
        if (timings) |*t| t.layer_tasks += 1;
    }
    try group.await(io);
    if (timings) |*t| t.layers_ns = lap(io, &last);

    for (slots, 0..) |*slot, i| {
        if (slot.err) |err| {
            std.log.err("failed to scan layer {d} ({s}): {t}", .{ i, layers[i], err });
            return err;
        }
    }

    // Merge: process layers in ascending (manifest, bottom-to-top) order.
    // Each layer first applies its own whiteout markers against everything
    // contributed by strictly lower layers, then inserts its own db entries
    // (which shadow any same-path entry from a lower layer). This is still
    // a single serial pass, run after `group.await` like the old
    // unconditional "last write wins" merge it replaces.
    var merged: std.StringArrayHashMapUnmanaged(FoundDb) = .empty;
    for (slots) |*slot| {
        if (timings) |*t| {
            for (slot.dbs.items) |db| t.bytes_extracted += db.data.len;
            if (slot.os_release_data) |data| t.bytes_extracted += data.len;
        }
        for (slot.whiteouts.items) |wh| {
            switch (wh.kind) {
                .opaque_dir => {
                    var it = merged.iterator();
                    var to_remove: std.ArrayList([]const u8) = .empty;
                    defer to_remove.deinit(arena);
                    while (it.next()) |entry| {
                        if (entry.value_ptr.layer_index < wh.layer_index and
                            std.mem.startsWith(u8, entry.key_ptr.*, wh.path))
                        {
                            try to_remove.append(arena, entry.key_ptr.*);
                        }
                    }
                    for (to_remove.items) |path| _ = merged.swapRemove(path);
                },
                .file => {
                    if (merged.get(wh.path)) |existing| {
                        if (existing.layer_index < wh.layer_index) _ = merged.swapRemove(wh.path);
                    }
                },
            }
        }
        for (slot.dbs.items) |db| {
            const copy: FoundDb = .{
                .kind = db.kind,
                .path = try arena.dupe(u8, db.path),
                .data = try arena.dupe(u8, db.data),
                .layer_index = db.layer_index,
            };
            try merged.put(arena, copy.path, copy);
        }
    }

    // Stage 2: parse the surviving databases into a package inventory.
    var packages: std.ArrayList(types.Package) = .empty;
    for (merged.values()) |db| {
        const pkgs = try pkgdb.parse(arena, db.kind, db.data);
        try packages.appendSlice(arena, pkgs);
    }

    // Detect the OS release from the merged filesystem: os-release isn't a
    // "package database" (pkgdb.DbKind), so it's tracked separately from
    // `merged` above, but follows the same "highest layer wins" rule —
    // slots are already in ascending (manifest) layer order, so a forward
    // scan that overwrites on every non-null sighting lands on the highest
    // layer's content.
    var os_release_data: ?[]const u8 = null;
    for (slots) |*slot| {
        if (slot.os_release_data) |data| os_release_data = data;
    }
    var os_release: ?osrelease.OsRelease = null;
    if (os_release_data) |data| {
        os_release = osrelease.parse(arena, data) catch |err| blk: {
            std.log.warn("failed to parse os-release: {t}", .{err});
            break :blk null;
        };
    }
    if (timings) |*t| t.inventory_ns = lap(io, &last);

    // Stage 3: fan out OSV.dev queries, one concurrent task per chunk.
    var findings: std.ArrayList(types.Finding) = .empty;
    if (!options.offline and packages.items.len > 0) {
        const chunk_size = @max(options.osv_chunk_size, 1);
        const chunk_count = std.math.divCeil(usize, packages.items.len, chunk_size) catch unreachable;
        const osv_slots = try arena.alloc(OsvSlot, chunk_count);
        for (osv_slots) |*slot| slot.* = .{ .arena = .init(gpa) };
        defer for (osv_slots) |*slot| slot.arena.deinit();

        var osv_group: Io.Group = .init;
        for (osv_slots, 0..) |*slot, i| {
            const start = i * chunk_size;
            const end = @min(start + chunk_size, packages.items.len);
            spawn(&osv_group, io, osvChunkTask, .{ io, packages.items[start..end], os_release, slot });
            if (timings) |*t| t.osv_tasks += 1;
        }
        try osv_group.await(io);

        for (osv_slots) |*slot| {
            if (slot.err) |err| return err;
            for (slot.findings) |finding| {
                const vulns = try arena.alloc(types.Vulnerability, finding.vulns.len);
                for (finding.vulns, vulns) |v, *out| {
                    out.* = .{
                        .id = try arena.dupe(u8, v.id),
                        .modified = try arena.dupe(u8, v.modified),
                    };
                }
                try findings.append(arena, .{ .package = finding.package, .vulns = vulns });
            }
        }
        if (timings) |*t| t.match_ns = lap(io, &last);
    }
    if (timings) |*t| t.alloc_bytes = counter.bytes;

    return .{
        .packages = packages.items,
        .findings = findings.items,
        .layers_scanned = layers.len,
        .os_release = os_release,
        .timings = timings,
    };
}

/// Concurrent task: extract one layer from the image tarball and collect any
/// package databases, whiteout markers, and os-release content it contains.
/// Writes only to `slot`.
fn scanLayerTask(io: Io, tar_path: []const u8, layer_path: []const u8, layer_index: usize, slot: *LayerSlot) void {
    scanLayer(io, tar_path, layer_path, layer_index, slot) catch |err| {
        slot.err = err;
    };
}

fn scanLayer(io: Io, tar_path: []const u8, layer_path: []const u8, layer_index: usize, slot: *LayerSlot) !void {
    const gpa = slot.arena.allocator();

    // Each task opens the image tarball itself, so layer reads proceed in
    // parallel on independent file handles.
    // TODO: stream the inner tar instead of buffering the layer in memory.
    const raw = try image.readFileFromTar(gpa, io, tar_path, layer_path) orelse
        return error.LayerNotFound;
    const layer_tar = try image.maybeGunzip(gpa, raw);

    var reader: Io.Reader = .fixed(layer_tar);
    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var it = std.tar.Iterator.init(&reader, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        const trimmed = image.trimDotSlash(entry.name);

        if (try image.classifyWhiteout(gpa, entry.name)) |wh| {
            try slot.whiteouts.append(gpa, .{
                .layer_index = layer_index,
                .kind = wh.kind,
                .path = wh.path,
            });
            continue;
        }

        if (std.mem.eql(u8, trimmed, "etc/os-release") or
            (std.mem.eql(u8, trimmed, "usr/lib/os-release") and slot.os_release_data == null))
        {
            var out: Io.Writer.Allocating = .init(gpa);
            try it.streamRemaining(entry, &out.writer);
            slot.os_release_data = try out.toOwnedSlice();
            continue;
        }

        const kind = pkgdb.classify(entry.name) orelse continue;
        var out: Io.Writer.Allocating = .init(gpa);
        try it.streamRemaining(entry, &out.writer);
        try slot.dbs.append(gpa, .{
            .kind = kind,
            .path = try gpa.dupe(u8, trimmed),
            .data = try out.toOwnedSlice(),
            .layer_index = layer_index,
        });
    }
}

/// Concurrent task: query OSV.dev for one chunk of packages.
fn osvChunkTask(io: Io, packages: []const types.Package, os_release: ?osrelease.OsRelease, slot: *OsvSlot) void {
    slot.findings = osv.queryBatch(slot.arena.allocator(), io, packages, os_release, .{}) catch |err| {
        slot.err = err;
        return;
    };
}

test "scanImageTar detects os-release" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const result = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{ .offline = true });
    try std.testing.expect(result.os_release != null);
    try std.testing.expectEqualStrings("alpine", result.os_release.?.family);
    const eco = try result.os_release.?.osvEcosystem(arena);
    try std.testing.expectEqualStrings("Alpine:v3.20", eco);
    try std.testing.expectEqual(@as(usize, 2), result.packages.len);
}

test "scanImageTar honors whiteouts across layers" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const result = try scanImageTar(arena, gpa, io, "testdata/whiteout/image.tar", .{ .offline = true });
    try std.testing.expectEqual(@as(usize, 1), result.packages.len);
    try std.testing.expectEqualStrings("pkg-c", result.packages[0].name);
}

test "scanImageTar parses rpm sqlite and RHEL ecosystem" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const result = try scanImageTar(arena, gpa, io, "testdata/ubi9/image.tar", .{ .offline = true });
    try std.testing.expect(result.os_release != null);
    const eco = try result.os_release.?.osvEcosystem(arena);
    try std.testing.expectEqualStrings("Red Hat:9", eco);
    try std.testing.expectEqual(@as(usize, 3), result.packages.len);
}

test "scanImageTar records timings only when requested" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const off = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{ .offline = true });
    try std.testing.expect(off.timings == null);

    const on = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{
        .offline = true,
        .timings = true,
    });
    const t = on.timings orelse return error.TestExpectedTimings;
    try std.testing.expectEqual(@as(usize, 1), t.layer_tasks);
    try std.testing.expectEqual(@as(usize, 0), t.osv_tasks);
    try std.testing.expect(t.layers_ns > 0);
    try std.testing.expect(t.bytes_extracted > 0);
    try std.testing.expect(t.alloc_bytes > 0);
    try std.testing.expectEqual(@as(u64, 0), t.match_ns);
    // Instrumentation must not change the scan's output.
    try std.testing.expectEqual(off.packages.len, on.packages.len);
    try std.testing.expectEqual(off.layers_scanned, on.layers_scanned);
}
