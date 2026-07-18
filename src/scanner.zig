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
};

const FoundDb = struct {
    kind: pkgdb.DbKind,
    path: []const u8,
    data: []const u8,
};

const LayerSlot = struct {
    arena: std.heap.ArenaAllocator,
    dbs: std.ArrayList(FoundDb) = .empty,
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
    for (layers, slots) |layer, *slot| {
        spawn(&group, io, scanLayerTask, .{ io, tar_path, layer, slot });
    }
    try group.await(io);

    for (slots, 0..) |*slot, i| {
        if (slot.err) |err| {
            std.log.err("failed to scan layer {d} ({s}): {t}", .{ i, layers[i], err });
            return err;
        }
    }

    // Merge: for each database path keep the copy from the highest layer,
    // since upper layers shadow lower ones in the merged filesystem.
    // TODO: honor whiteout files (.wh.*) that delete a db in an upper layer.
    var merged: std.StringArrayHashMapUnmanaged(FoundDb) = .empty;
    for (slots) |*slot| {
        for (slot.dbs.items) |db| {
            const copy: FoundDb = .{
                .kind = db.kind,
                .path = try arena.dupe(u8, db.path),
                .data = try arena.dupe(u8, db.data),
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
            spawn(&osv_group, io, osvChunkTask, .{ io, packages.items[start..end], slot });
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
    };
}

/// Concurrent task: extract one layer from the image tarball and collect any
/// package databases it contains. Writes only to `slot`.
fn scanLayerTask(io: Io, tar_path: []const u8, layer_path: []const u8, slot: *LayerSlot) void {
    scanLayer(io, tar_path, layer_path, slot) catch |err| {
        slot.err = err;
    };
}

fn scanLayer(io: Io, tar_path: []const u8, layer_path: []const u8, slot: *LayerSlot) !void {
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
        const kind = pkgdb.classify(entry.name) orelse continue;
        var out: Io.Writer.Allocating = .init(gpa);
        try it.streamRemaining(entry, &out.writer);
        try slot.dbs.append(gpa, .{
            .kind = kind,
            .path = try gpa.dupe(u8, image.trimDotSlash(entry.name)),
            .data = try out.toOwnedSlice(),
        });
    }
}

/// Concurrent task: query OSV.dev for one chunk of packages.
fn osvChunkTask(io: Io, packages: []const types.Package, slot: *OsvSlot) void {
    slot.findings = osv.queryBatch(slot.arena.allocator(), io, packages) catch |err| {
        slot.err = err;
        return;
    };
}
