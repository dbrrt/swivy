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
};

pub const ScanResult = struct {
    packages: []const types.Package,
    findings: []const types.Finding,
    layers_scanned: usize,
    /// The detected OS release, when `etc/os-release` (or
    /// `usr/lib/os-release`) was present in the merged filesystem.
    os_release: ?osrelease.OsRelease = null,
};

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

/// Scans a `docker save` tarball. `arena` owns everything in the returned
/// `ScanResult`; per-task scratch memory is freed before returning.
pub fn scanImageTar(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    tar_path: []const u8,
    options: Options,
) !ScanResult {
    const manifests = try image.readManifest(arena, io, tar_path);
    if (manifests.len == 0) return error.NoManifest;
    // `docker save <one image>` produces a single manifest entry.
    const layers = manifests[0].Layers;

    // Stage 1: scan all layers concurrently.
    const slots = try arena.alloc(LayerSlot, layers.len);
    for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (slots) |*slot| slot.arena.deinit();

    var group: Io.Group = .init;
    for (layers, slots, 0..) |layer, *slot, layer_index| {
        spawn(&group, io, scanLayerTask, .{ io, tar_path, layer, layer_index, slot });
    }
    try group.await(io);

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
    }

    return .{
        .packages = packages.items,
        .findings = findings.items,
        .layers_scanned = layers.len,
        .os_release = os_release,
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
