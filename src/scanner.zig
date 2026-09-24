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
const zocker = @import("zocker");
const types = @import("types.zig");
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");
const osrelease = @import("osrelease.zig");
const osv = @import("osv.zig");
const metadatasink = @import("metadatasink.zig");
const layercache = @import("layercache.zig");

pub const Options = struct {
    /// Number of packages per OSV querybatch request.
    osv_chunk_size: usize = 100,
    /// Skip the network and only inventory packages.
    offline: bool = false,
    /// Record per-stage wall time, task counts, and byte counts in
    /// `ScanResult.timings`. When false the only cost is a bool branch at
    /// each stage boundary (FR-007).
    timings: bool = false,
    /// Layer-metadata cache directory (spec 003 US3), already resolved by
    /// the caller (`main.zig`'s `layercache.resolveLayersDir`, or a fixed
    /// path in a test). `null` disables the cache: `--no-cache`, or
    /// resolution failed (no `$HOME`/`$XDG_CACHE_HOME`) and the caller
    /// chose to keep scanning without it rather than fail.
    cache_dir: ?[]const u8 = null,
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
/// and is only ever driven from the parent. `pub` so `main.zig`'s registry
/// scan path (which needs the same instrumentation but lives outside this
/// file) can reuse it instead of redefining an identical wrapper.
pub const CountingAllocator = struct {
    child: std.mem.Allocator,
    bytes: u64 = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    pub fn allocator(self: *CountingAllocator) std.mem.Allocator {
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

/// One layer's collected metadata plus the scaffolding a concurrent layer
/// task needs to produce it: its own arena (Constitution II — a task
/// allocates only from its own arena and writes only to its own slot) and
/// an error slot for the parent to check after `await`/`pullStream` returns.
///
/// `md` is `metadatasink.LayerSlot` — the very struct a `MetadataSink`
/// writes into — rather than a duplicate scanner-local type. This is where
/// spec 003 tasks T006/T007 collapse the two: metadatasink.zig couldn't
/// import this file's old private `LayerSlot` (that would cycle back
/// through `scanner -> metadatasink -> scanner`), so it defined its own
/// structurally-identical copy; now that this file already imports
/// metadatasink.zig (to construct `MetadataSink`s), reusing its type here
/// removes the duplicate definition instead of keeping both in sync by hand.
///
/// Three entry points build an array of these and fill it concurrently:
/// `scanImageTar` (docker-save tarball), `scanImageOciLayout` (OCI layout
/// directory), and `main.zig`'s registry path (via `zocker.pull_stream`'s
/// `SinkFactory`, which is why this type is `pub`). All three then hand the
/// filled slice to `mergeAndScan`.
pub const LayerSlot = struct {
    arena: std.heap.ArenaAllocator,
    md: metadatasink.LayerSlot = .{},
    err: ?anyerror = null,
    /// Set when `md` was loaded from the layer-metadata cache (spec 003
    /// US3) instead of a live extraction. `mergeAndScan` reads this to keep
    /// `Timings.bytes_extracted` measuring only bytes actually pulled out
    /// of a layer this scan — a cache hit contributes the same package
    /// data to the merge either way, but didn't "extract" anything, so it
    /// must not count toward that field (spec 003 T014/T015: a fully
    /// cached layer's `bytes_extracted` should read 0).
    from_cache: bool = false,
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

    // One sequential pass over the outer tar records every layer entry's
    // byte offset and size, so no layer task re-scans the whole outer tar
    // from byte 0 (the old `image.readFileFromTar` behaviour) — each task
    // seeks straight to its own entry on its own file handle instead.
    const index = try image.indexTar(gpa, io, tar_path);
    defer {
        for (index.entries) |e| gpa.free(e.name);
        gpa.free(index.entries);
    }
    if (timings) |*t| t.manifest_ns = lap(io, &last);

    // Stage 1: scan all layers concurrently.
    const slots = try arena.alloc(LayerSlot, layers.len);
    for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (slots) |*slot| slot.arena.deinit();

    var group: Io.Group = .init;
    for (layers, slots, 0..) |layer_path, *slot, layer_index| {
        spawn(&group, io, scanLayerTask, .{ io, index, tar_path, layer_path, layer_index, options.cache_dir, slot });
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

    var result = try mergeAndScan(arena, gpa, io, slots, options, timings, last);
    if (result.timings) |*t| t.alloc_bytes = counter.bytes;
    return result;
}

/// Scans an OCI image layout directory (`index.json` + `blobs/<algo>/<hex>`,
/// as `docker buildx build --output type=oci,dest=...` or `skopeo copy
/// ... oci:` produce). No registry and no `docker save` round trip: layer
/// blobs are read straight off disk. Shares the streaming
/// decompress-and-walk path (`zocker.layer.decompressor` ->
/// `zocker.tarwalk.walk` -> `MetadataSink`) with `scanImageTar`, and the
/// whole merge/inventory/match pipeline via `mergeAndScan`.
pub fn scanImageOciLayout(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    dir_path: []const u8,
    options: Options,
) !ScanResult {
    var counter: CountingAllocator = .{ .child = result_arena };
    const arena = if (options.timings) counter.allocator() else result_arena;
    var timings: ?Timings = if (options.timings) .{} else null;
    var last: Io.Timestamp = if (options.timings) Io.Clock.awake.now(io) else .zero;

    const m = try resolveOciLayoutManifest(arena, io, dir_path, .{});
    if (timings) |*t| t.manifest_ns = lap(io, &last);

    const slots = try arena.alloc(LayerSlot, m.layers.len);
    for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (slots) |*slot| slot.arena.deinit();

    var group: Io.Group = .init;
    for (m.layers, slots, 0..) |desc, *slot, layer_index| {
        spawn(&group, io, scanOciLayerTask, .{ io, dir_path, desc, layer_index, options.cache_dir, slot });
        if (timings) |*t| t.layer_tasks += 1;
    }
    try group.await(io);
    if (timings) |*t| t.layers_ns = lap(io, &last);

    for (slots, 0..) |*slot, i| {
        if (slot.err) |err| {
            std.log.err("failed to scan oci-layout layer {d} ({s}): {t}", .{ i, m.layers[i].digest, err });
            return err;
        }
    }

    var result = try mergeAndScan(arena, gpa, io, slots, options, timings, last);
    if (result.timings) |*t| t.alloc_bytes = counter.bytes;
    return result;
}

/// The shared second half of every scan source (tarball, OCI layout, and
/// `main.zig`'s registry pull): merge already-populated layer slots into one
/// package inventory + OS release, then (unless `options.offline`) fan the
/// inventory out to OSV.dev. `slots` must already be free of per-layer
/// errors — each caller checks its own `LayerSlot.err` (tarball/OCI layout)
/// or `zocker.pull_stream.LayerResult.status` (registry) before calling
/// this. `timings_in`/`last_in` are the timings/clock state the caller has
/// accumulated so far (post-manifest, post-layers); the returned
/// `ScanResult.timings` has `inventory_ns`/`match_ns` filled in too —
/// `alloc_bytes` is left for the caller to set from its own
/// `CountingAllocator`, which this function does not have access to.
pub fn mergeAndScan(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    slots: []const LayerSlot,
    options: Options,
    timings_in: ?Timings,
    last_in: Io.Timestamp,
) !ScanResult {
    var timings = timings_in;
    var last = last_in;

    // Merge: process layers in ascending (manifest, bottom-to-top) order.
    // Each layer first applies its own whiteout markers against everything
    // contributed by strictly lower layers, then inserts its own db entries
    // (which shadow any same-path entry from a lower layer). This is still
    // a single serial pass, run after every layer task has finished, like
    // the old unconditional "last write wins" merge it replaces.
    var merged: std.StringArrayHashMapUnmanaged(metadatasink.FoundDb) = .empty;
    for (slots) |*slot| {
        // Only a live extraction counts toward `bytes_extracted` — see
        // `LayerSlot.from_cache`'s doc comment.
        if (timings) |*t| if (!slot.from_cache) {
            for (slot.md.dbs.items) |db| t.bytes_extracted += db.data.len;
            if (slot.md.os_release_data) |data| t.bytes_extracted += data.len;
        };
        for (slot.md.whiteouts.items) |wh| {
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
        for (slot.md.dbs.items) |db| {
            const copy: metadatasink.FoundDb = .{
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
        if (slot.md.os_release_data) |data| os_release_data = data;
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

    return .{
        .packages = packages.items,
        .findings = findings.items,
        .layers_scanned = slots.len,
        .os_release = os_release,
        .timings = timings,
    };
}

/// Concurrent task: extract one layer from the image tarball and collect any
/// package databases, whiteout markers, and os-release content it contains.
/// Writes only to `slot`.
fn scanLayerTask(io: Io, index: image.TarIndex, tar_path: []const u8, layer_path: []const u8, layer_index: usize, cache_dir: ?[]const u8, slot: *LayerSlot) void {
    scanLayer(io, index, tar_path, layer_path, layer_index, cache_dir, slot) catch |err| {
        slot.err = err;
    };
}

/// Streams one layer straight from its recorded byte range in the outer
/// tarball: a positional reader (own file handle, no shared cursor) through
/// a gzip/zstd/identity decompressor (media type is unknown for a
/// docker-save layer, so the magic bytes are sniffed) into
/// `zocker.tarwalk.walk`, which drives a `MetadataSink` writing straight
/// into `slot.md`. Replaces the old whole-layer `image.readFileFromTar` +
/// `image.maybeGunzip` + `std.tar.Iterator` path: nothing here buffers more
/// than one classified entry at a time (Constitution I).
///
/// When `cache_dir` is set (spec 003 US3, T014), a content digest is
/// derived first (`computeLayerDigest` — a tarball layer carries none in
/// `manifest.json`) and checked against the layer-metadata cache before any
/// decompression happens; a hit loads `slot.md` straight from the cache
/// file and returns without ever building a decompressor or walking the
/// tar. A miss runs the normal path and then writes the freshly collected
/// `slot.md` back to the cache, keyed by that same digest — safe to trust
/// unconditionally here (unlike the registry path in `main.zig`) because
/// this digest is computed from the bytes actually read, not claimed by
/// something else that could still turn out to be wrong.
fn scanLayer(io: Io, index: image.TarIndex, tar_path: []const u8, layer_path: []const u8, layer_index: usize, cache_dir: ?[]const u8, slot: *LayerSlot) !void {
    const gpa = slot.arena.allocator();
    const entry = index.find(layer_path) orelse return error.LayerNotFound;

    const digest: ?[]const u8 = if (cache_dir != null) try computeLayerDigest(gpa, io, tar_path, entry) else null;
    if (cache_dir) |dir| {
        if (try layercache.load(gpa, io, dir, digest.?, layer_index)) |cached| {
            slot.md = cached;
            slot.from_cache = true;
            return;
        }
    }

    // Each task opens the outer tarball itself (its own fd, its own
    // cursor), so layer reads proceed in parallel with no shared state.
    var read_buffer: [64 * 1024]u8 = undefined;
    var limited_buffer: [8 * 1024]u8 = undefined;
    var pr = try image.readerAt(io, tar_path, entry.offset, entry.size, &read_buffer, &limited_buffer);
    defer pr.close(io);

    const compression = zocker.layer.detectCompression(pr.reader(), null);
    const window_buf = try gpa.alloc(u8, zocker.layer.windowBufLen(compression));
    var dec = zocker.layer.Decompressor.init(pr.reader(), compression, window_buf) catch
        return error.DecompressFailed;

    var md_sink: metadatasink.MetadataSink = .init(gpa, layer_index, &slot.md);
    try zocker.tarwalk.walk(dec.reader(), md_sink.sink(), null);

    if (cache_dir) |dir| {
        layercache.write(io, dir, digest.?, &slot.md, gpa) catch |err| {
            std.log.warn("failed to write layer cache entry for layer {d}: {t}", .{ layer_index, err });
        };
    }
}

/// Derives a content digest for a `docker save` tarball layer, which
/// (unlike an OCI-layout or registry layer) carries none anywhere in
/// `manifest.json`: a streaming sha256 over the layer's raw, still
/// possibly-compressed bytes, read through the same bounded positional
/// reader `scanLayer` itself uses — no buffer proportional to the layer's
/// size (mirrors `zocker.pull_stream`'s own `HashingReader`). This costs
/// one extra sequential read of the layer, but that is far cheaper than the
/// decompress + tar-walk + classify pass a cache hit lets `scanLayer` skip
/// entirely, especially for a layer dominated by large files none of
/// z2's classifiers want (the same case `metadatasink.zig`'s zero-
/// allocation skip path targets).
fn computeLayerDigest(gpa: std.mem.Allocator, io: Io, tar_path: []const u8, entry: image.TarEntry) ![]const u8 {
    var read_buffer: [64 * 1024]u8 = undefined;
    var limited_buffer: [8 * 1024]u8 = undefined;
    var pr = try image.readerAt(io, tar_path, entry.offset, entry.size, &read_buffer, &limited_buffer);
    defer pr.close(io);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var scratch: [64 * 1024]u8 = undefined;
    const r = pr.reader();
    while (true) {
        const n = try r.readSliceShort(&scratch);
        if (n == 0) break;
        hasher.update(scratch[0..n]);
    }
    var digest_bytes: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    hasher.final(&digest_bytes);
    return std.fmt.allocPrint(gpa, "sha256:{s}", .{std.fmt.bytesToHex(digest_bytes, .lower)});
}

/// Concurrent task: extract one layer blob (a plain file under
/// `blobs/<algo>/<hex>`) of an OCI layout directory.
fn scanOciLayerTask(io: Io, dir_path: []const u8, desc: zocker.manifest.Descriptor, layer_index: usize, cache_dir: ?[]const u8, slot: *LayerSlot) void {
    scanOciLayer(io, dir_path, desc, layer_index, cache_dir, slot) catch |err| {
        slot.err = err;
    };
}

/// Unlike a `docker save` tarball layer, an OCI-layout blob's descriptor
/// (`desc.digest`) already names it — the cache can be checked directly,
/// with no digest to derive first. Trusting it for a cache lookup here is
/// safe for the same reason it's safe to skip verifying it against the
/// blob's bytes at all (see `resolveOciLayoutManifest`'s doc comment): this
/// is a local, trusted file, not network input.
fn scanOciLayer(io: Io, dir_path: []const u8, desc: zocker.manifest.Descriptor, layer_index: usize, cache_dir: ?[]const u8, slot: *LayerSlot) !void {
    const gpa = slot.arena.allocator();

    if (cache_dir) |dir| {
        if (try layercache.load(gpa, io, dir, desc.digest, layer_index)) |cached| {
            slot.md = cached;
            slot.from_cache = true;
            return;
        }
    }

    const path = try ociBlobPath(gpa, dir_path, desc.digest);
    const file = try Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);

    const media_type: ?[]const u8 = if (desc.mediaType.len > 0) desc.mediaType else null;
    const compression = zocker.layer.detectCompression(&file_reader.interface, media_type);
    const window_buf = try gpa.alloc(u8, zocker.layer.windowBufLen(compression));
    var dec = zocker.layer.Decompressor.init(&file_reader.interface, compression, window_buf) catch
        return error.DecompressFailed;

    var md_sink: metadatasink.MetadataSink = .init(gpa, layer_index, &slot.md);
    try zocker.tarwalk.walk(dec.reader(), md_sink.sink(), null);

    if (cache_dir) |dir| {
        layercache.write(io, dir, desc.digest, &slot.md, gpa) catch |err| {
            std.log.warn("failed to write layer cache entry for layer {d} ({s}): {t}", .{ layer_index, desc.digest, err });
        };
    }
}

/// Resolves an OCI image layout directory's `index.json` to its concrete
/// manifest: reads `index.json`, picks the one manifest entry when there is
/// only one (the common case — a single-platform `docker buildx --output
/// type=oci` export), otherwise the entry matching `platform`
/// (`zocker.manifest.selectPlatform`, the same rule the registry path
/// applies), rejects a schema1 manifest with a clear error, and parses the
/// concrete manifest blob. No digest verification: unlike a registry pull,
/// these bytes are already local trusted files, not network input — the
/// digest here is only used as the blob's filename.
fn resolveOciLayoutManifest(arena: std.mem.Allocator, io: Io, dir_path: []const u8, platform: zocker.registry.Platform) !zocker.manifest.Manifest {
    const index_path = try std.fs.path.join(arena, &.{ dir_path, "index.json" });
    const index_bytes = try Io.Dir.cwd().readFileAlloc(io, index_path, arena, .unlimited);
    const idx = try std.json.parseFromSliceLeaky(zocker.manifest.Index, arena, index_bytes, .{ .ignore_unknown_fields = true });
    if (idx.manifests.len == 0) return error.NoManifest;

    const entry = if (idx.manifests.len == 1)
        idx.manifests[0]
    else
        zocker.manifest.selectPlatform(idx, platform) orelse return error.NoMatchingPlatform;

    if (zocker.manifest.isSchema1MediaType(entry.mediaType)) return error.Schema1Unsupported;

    const manifest_bytes = try readOciBlob(arena, io, dir_path, entry.digest);
    switch (zocker.manifest.classify(arena, manifest_bytes)) {
        .manifest => {},
        .schema1 => return error.Schema1Unsupported,
        else => return error.InvalidManifest,
    }
    return std.json.parseFromSliceLeaky(zocker.manifest.Manifest, arena, manifest_bytes, .{ .ignore_unknown_fields = true });
}

/// `<dir_path>/blobs/<algo>/<hex>` for a `<algo>:<hex>` digest.
fn ociBlobPath(arena: std.mem.Allocator, dir_path: []const u8, digest: []const u8) ![]const u8 {
    const colon = std.mem.indexOfScalar(u8, digest, ':') orelse return error.InvalidDigest;
    return std.fs.path.join(arena, &.{ dir_path, "blobs", digest[0..colon], digest[colon + 1 ..] });
}

fn readOciBlob(arena: std.mem.Allocator, io: Io, dir_path: []const u8, digest: []const u8) ![]u8 {
    const path = try ociBlobPath(arena, dir_path, digest);
    return Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited);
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

test "scanImageOciLayout matches scanImageTar for the same content (spec 003 SC-004)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // testdata/oci-layout/ is built from the exact same os-release + apk
    // `installed` bytes as testdata/alpine/image.tar's single layer (see
    // testdata/README.md) — one uncompressed docker-save tarball layer,
    // one gzip OCI-layout blob layer, same content either way.
    const from_tar = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{ .offline = true });
    const from_oci = try scanImageOciLayout(arena, gpa, io, "testdata/oci-layout", .{ .offline = true });

    try std.testing.expectEqual(from_tar.layers_scanned, from_oci.layers_scanned);
    try std.testing.expectEqual(from_tar.packages.len, from_oci.packages.len);
    try std.testing.expect(from_oci.os_release != null);
    try std.testing.expectEqualStrings(from_tar.os_release.?.family, from_oci.os_release.?.family);
    try std.testing.expectEqualStrings(from_tar.os_release.?.version_id, from_oci.os_release.?.version_id);

    for (from_tar.packages, from_oci.packages) |a, b| {
        try std.testing.expectEqualStrings(a.name, b.name);
        try std.testing.expectEqualStrings(a.version, b.version);
        try std.testing.expectEqual(a.ecosystem, b.ecosystem);
    }
}

test "a synthetic large-irrelevant-file layer does not blow up peak allocation (streaming, spec 003 US2)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Build a docker-save tarball with one layer: a real package database
    // plus an 8 MiB file that isn't one of z2's classified paths. If the
    // streaming rewrite regressed back to whole-layer buffering, this test
    // would still pass functionally but `alloc_bytes` would balloon by
    // ~8 MiB; asserting the bound catches that regression directly.
    const big_len = 8 * 1024 * 1024;
    const big = try gpa.alloc(u8, big_len);
    defer gpa.free(big);
    @memset(big, 'z');

    var layer_tar: Io.Writer.Allocating = .init(gpa);
    defer layer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &layer_tar.writer };
        try tw.writeFileBytes("etc/os-release", "ID=alpine\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("usr/share/huge-irrelevant-blob", big, .{ .mode = 0o644 });
        try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
        try tw.finishPedantically();
    }

    var outer_tar: Io.Writer.Allocating = .init(gpa);
    defer outer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &outer_tar.writer };
        try tw.writeFileBytes("manifest.json",
            \\[{"Config":"config.json","RepoTags":["big:latest"],"Layers":["layer0/layer.tar"]}]
        , .{ .mode = 0o644 });
        try tw.writeFileBytes("config.json", "{}", .{ .mode = 0o644 });
        try tw.writeFileBytes("layer0/layer.tar", layer_tar.writer.buffered(), .{ .mode = 0o644 });
        try tw.finishPedantically();
    }

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "image.tar", .data = outer_tar.writer.buffered() });
    const tar_path = try tmp.dir.realPathFileAlloc(io, "image.tar", gpa);
    defer gpa.free(tar_path);

    const result = try scanImageTar(arena, gpa, io, tar_path, .{ .offline = true, .timings = true });
    try std.testing.expectEqual(@as(usize, 1), result.packages.len);
    const t = result.timings orelse return error.TestExpectedTimings;
    // Only the os-release + apk db bytes were ever streamed into memory —
    // nowhere near the 8 MiB irrelevant file's size.
    try std.testing.expect(t.bytes_extracted < big_len / 100);
    try std.testing.expect(t.alloc_bytes < big_len / 10);
}

// --- layer cache wiring (spec 003 US3, T014/T015) -----------------------

/// Writes a single-layer `docker save`-shaped outer tar (`manifest.json` +
/// `config.json` + `layer0/layer.tar`) whose layer body is exactly
/// `layer_bytes`, and returns its real path. Mirrors the previous test's
/// inline tar-building, factored out so it can build two images that share
/// one layer's bytes byte-for-byte — the same shape as two images built
/// `FROM` the same base (spec 003 US3's independent test).
fn buildSingleLayerImage(gpa: std.mem.Allocator, io: Io, tmp: *std.testing.TmpDir, file_name: []const u8, repo_tag: []const u8, layer_bytes: []const u8) ![:0]u8 {
    const manifest_json = try std.fmt.allocPrint(gpa,
        \\[{{"Config":"config.json","RepoTags":["{s}"],"Layers":["layer0/layer.tar"]}}]
    , .{repo_tag});
    defer gpa.free(manifest_json);

    var outer_tar: Io.Writer.Allocating = .init(gpa);
    defer outer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &outer_tar.writer };
        try tw.writeFileBytes("manifest.json", manifest_json, .{ .mode = 0o644 });
        try tw.writeFileBytes("config.json", "{}", .{ .mode = 0o644 });
        try tw.writeFileBytes("layer0/layer.tar", layer_bytes, .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    try tmp.dir.writeFile(io, .{ .sub_path = file_name, .data = outer_tar.writer.buffered() });
    return tmp.dir.realPathFileAlloc(io, file_name, gpa);
}

test "layer cache: a second image sharing a layer's bytes skips its extraction (spec 003 US3 T015)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var layer_tar: Io.Writer.Allocating = .init(gpa);
    defer layer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &layer_tar.writer };
        try tw.writeFileBytes("etc/os-release", "ID=alpine\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    const layer_bytes = layer_tar.writer.buffered();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path_a = try buildSingleLayerImage(gpa, io, &tmp, "a.tar", "shared-a:latest", layer_bytes);
    defer gpa.free(path_a);
    const path_b = try buildSingleLayerImage(gpa, io, &tmp, "b.tar", "shared-b:latest", layer_bytes);
    defer gpa.free(path_b);

    var real_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const real_n = try tmp.dir.realPath(io, &real_buf);
    const cache_dir = try std.fmt.allocPrint(gpa, "{s}/cache", .{real_buf[0..real_n]});
    defer gpa.free(cache_dir);

    const opts: Options = .{ .offline = true, .timings = true, .cache_dir = cache_dir };

    // Cold: image A's layer has never been seen, so it's fully extracted
    // and the cache is populated.
    const result_a = try scanImageTar(arena, gpa, io, path_a, opts);
    const t_a = result_a.timings orelse return error.TestExpectedTimings;
    try std.testing.expect(t_a.bytes_extracted > 0);

    // Warm: image B's single layer is byte-identical to image A's, so its
    // digest (spec 003's derived-for-tarballs digest) matches and the whole
    // decompress+walk+classify pass is skipped — bytes_extracted reads
    // exactly 0, not just "small".
    const result_b = try scanImageTar(arena, gpa, io, path_b, opts);
    const t_b = result_b.timings orelse return error.TestExpectedTimings;
    try std.testing.expectEqual(@as(u64, 0), t_b.bytes_extracted);

    // Instrumentation must not change the scan's actual output.
    try std.testing.expectEqual(result_a.packages.len, result_b.packages.len);
    try std.testing.expectEqualStrings(result_a.packages[0].name, result_b.packages[0].name);
}

test "layer cache: cache_dir left null (as if --no-cache) never touches disk" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Two scans of the same fixture with no cache_dir set: if caching were
    // engaged unconditionally, the second scan's bytes_extracted would drop
    // to 0 like the test above; instead it must stay identical every time.
    const first = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{ .offline = true, .timings = true });
    const second = try scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", .{ .offline = true, .timings = true });
    try std.testing.expectEqual(first.timings.?.bytes_extracted, second.timings.?.bytes_extracted);
    try std.testing.expect(second.timings.?.bytes_extracted > 0);
}
