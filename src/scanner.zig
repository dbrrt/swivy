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
const corail = @import("corail");
const types = @import("types.zig");
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");
const osrelease = @import("osrelease.zig");
const osv = @import("osv.zig");
const metadatasink = @import("metadatasink.zig");
const layercache = @import("layercache.zig");
const lang_dispatch = @import("lang/dispatch.zig");
const db_reader = @import("db/reader.zig");
const db_match = @import("db/match.zig");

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
    /// Which analyzer families run at all (spec 005 T003, `--scanners
    /// os|<comma-list>`; default: everything). Threaded straight into every
    /// `MetadataSink` this file (and `main.zig`'s registry path) constructs.
    /// Never gates OS package-database/os-release/whiteout classification —
    /// see `metadatasink.Scanner`'s doc comment for why.
    scanners: metadatasink.Scanners = metadatasink.Scanners.initFull(),
    /// Directory prefixes language-manifest classification ignores
    /// entirely (`--skip-dirs`, spec 005 T003/FR-007).
    skip_dirs: []const []const u8 = &.{},
    /// File paths/names language-manifest classification ignores entirely
    /// (`--skip-files`, spec 005 T003/FR-007).
    skip_files: []const []const u8 = &.{},
    /// Local vulnerability database directory (spec 004 FR-010), already
    /// resolved by the caller (`main.zig`'s `db.cli.resolveDbDir`, or a
    /// fixed path in a test) — mirrors `cache_dir`'s convention. `null`
    /// disables the local-db path entirely: Stage 3 always goes straight
    /// to OSV.dev online (subject to `offline`/`db_only`).
    db_dir: ?[]const u8 = null,
    /// "Fresh" threshold for the local database's generation
    /// (`--db-max-age`, default 7 days — FR-010's spec amendment). Ignored
    /// when `db_dir` is `null` or `online` is set.
    db_max_age_ns: u64 = 7 * std.time.ns_per_day,
    /// `--db-only`: require a fresh local database; on any failure to open
    /// or match it, propagate the specific error instead of ever falling
    /// back to OSV.dev online (US1 acceptance scenario 3). Mutually
    /// exclusive with `online` — the caller (`main.zig`) rejects both set.
    db_only: bool = false,
    /// `--online`: force the OSV.dev path unconditionally, even when a
    /// fresh local database is present. The wave-1/3 default before this
    /// wave, kept as an explicit opt-in.
    online: bool = false,
    /// Concurrency for the local database's route+match phases
    /// (`db/match.zig`'s `MatchOptions.parallel`); 0 (default) uses the CPU
    /// count. Ignored when the local-db path isn't taken.
    db_parallel: usize = 0,
    /// The OSV.dev `querybatch` endpoint Stage 3's online path POSTs to —
    /// mirrors `osv.zig`'s own `QueryOptions.base_url`, threaded through
    /// here so a test can point Stage 3's online fallback at a loopback
    /// server instead of the real OSV.dev host (Constitution IV: no test
    /// ever reaches the network). Defaults to the real host.
    osv_base_url: []const u8 = osv.querybatch_url,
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
    /// Number of OSV chunk tasks spawned (zero when offline, or when the
    /// local database served the whole scan).
    osv_tasks: usize = 0,
    /// `true` when Stage 3 matched against the local database instead of
    /// OSV.dev online (spec 004 FR-010).
    db_used: bool = false,
    /// Packages whose ecosystem string had no match in the local database
    /// (FR-013) — only meaningful when `db_used` is true.
    db_unresolved_ecosystems: usize = 0,
    /// Packages that met at least one encoded database row whose scheme
    /// couldn't represent the installed version — only meaningful when
    /// `db_used` is true.
    db_unresolved_versions: usize = 0,
    /// Distinct OSV ecosystem strings that fell back to OSV.dev online
    /// instead of the local database (FR-010); empty when `db_used` is
    /// true or the local-db path wasn't taken at all. This file's fallback
    /// is all-or-nothing (see `mergeAndScan`'s Stage 3 doc comment), so a
    /// non-empty list here always names every base ecosystem the scan's
    /// packages carry, not a per-ecosystem subset.
    db_online_fallback_ecosystems: []const []const u8 = &.{},
    /// Total bytes of package-database and os-release content the layer
    /// tasks pulled out of the layers, summed by the parent after await.
    bytes_extracted: u64 = 0,
    /// Compressed layer bytes a registry pull consumed (spec 007 T006/T007:
    /// what the live benchmark charges the registry path for), summed by
    /// `main.zig`'s `scanRegistry` from corail's per-layer `LayerResult.bytes`
    /// after the pull. `null` — serialised as JSON `null` — for a tarball
    /// or OCI-layout scan, which downloads nothing. A layer served from
    /// swivy's own layer cache is skipped by the registry sink factory before
    /// any blob request (spec 008 T010) and counts 0, so a fully cached
    /// image reads 0 here; corail's blob store is never used by swivy
    /// (`persist_blobs = false`).
    bytes_downloaded: ?u64 = null,
    /// Bytes requested from the scan-level (caller-owned) arena during the
    /// scan: allocations plus growth on resize/remap; frees are not
    /// subtracted. Only the parent's arena is counted: each concurrent
    /// task owns a private arena backed by `gpa`, and counting those would
    /// either need a shared atomic counter or a per-slot wrapper, neither
    /// of which this instrumentation justifies yet.
    alloc_bytes: u64 = 0,
    /// Findings present before any spec 006 policy filter ran, i.e.
    /// `ScanResult.findings.len` as Stage 3 produced it. Filled in by
    /// `main.zig` after the scan returns (this struct's other fields are
    /// all written by the scanner itself; this one and the three below
    /// are the exception, since the scanner has no policy flags of its
    /// own to filter by) — zero when `Options.timings` is unset, same as
    /// every other field here. Spec 006 T015: "--timings gains counts for
    /// severity-filtered/ignore-unfixed-filtered/ignorefile-filtered
    /// findings, separate from the raw 'found' count."
    findings_found: usize = 0,
    /// Findings dropped by `--severity` (0 when the flag wasn't given).
    findings_severity_filtered: usize = 0,
    /// Findings dropped by `--ignore-unfixed` (0 when the flag wasn't
    /// given).
    findings_ignore_unfixed_filtered: usize = 0,
    /// Findings suppressed by the ignorefile (0 when no ignorefile rule
    /// applied to anything). Does not count expired entries, which are
    /// never applied at all (see `policy.ApplyIgnoreFileResult.expired_count`).
    findings_ignorefile_filtered: usize = 0,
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
/// directory), and `main.zig`'s registry path (via `corail.pull_stream`'s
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
        spawn(&group, io, scanLayerTask, .{ io, index, tar_path, layer_path, layer_index, options, slot });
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
/// decompress-and-walk path (`corail.layer.decompressor` ->
/// `corail.tarwalk.walk` -> `MetadataSink`) with `scanImageTar`, and the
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
        spawn(&group, io, scanOciLayerTask, .{ io, dir_path, desc, layer_index, options, slot });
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
/// or `corail.pull_stream.LayerResult.status` (registry) before calling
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

    // Language-ecosystem packages (spec 005 T014): every layer's
    // `MetadataSink.lang_dispatch` (wired above in `scanLayer`/
    // `scanOciLayer`, and in `main.zig`'s registry path) already collected
    // these into `slot.md.lang_packages`, layer-arena-owned — unlike
    // `merged`'s dbs above, there's no whiteout/shadowing rule to apply
    // (spec.md doesn't ask for one: a vendored copy at a different path is
    // its own package, not a duplicate to resolve against a lower layer),
    // so every layer's packages are simply concatenated, each field copied
    // into `arena` since the owning layer's own arena is freed once this
    // function's caller returns (see `LayerSlot.arena`'s doc comment).
    for (slots) |*slot| {
        if (timings) |*t| if (!slot.from_cache) {
            for (slot.md.lang_packages.items) |pkg| {
                t.bytes_extracted += pkg.name.len + pkg.version.len + pkg.path.len;
            }
        };
        for (slot.md.lang_packages.items) |pkg| {
            try packages.append(arena, .{
                .name = try arena.dupe(u8, pkg.name),
                .version = try arena.dupe(u8, pkg.version),
                .ecosystem = pkg.ecosystem,
                .epoch = pkg.epoch,
                .arch = try arena.dupe(u8, pkg.arch),
                .path = try arena.dupe(u8, pkg.path),
            });
        }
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

    // Stage 3 (spec 004 FR-010): the local vulnerability database when
    // `Options.db_dir` names one and it opens fresh, otherwise OSV.dev
    // online — honouring `--db-only` (never fall back; propagate the
    // specific open/match error) and `--online` (always OSV.dev,
    // unconditionally). This file's local-db fallback is deliberately
    // all-or-nothing: a corrupt shard or a stale/missing generation falls
    // the *whole* batch back online, not just the affected base
    // ecosystem(s) — design.md §9.1 item 4 describes a finer-grained
    // per-ecosystem fallback (one corrupt shard's base ecosystem goes
    // online, the rest stay local), which would need `db/match.zig` to
    // report *which* routed packages hit the failure rather than aborting
    // the whole call; that's `db/match.zig`'s file territory (Phase 3,
    // already closed out), not this wave's. `Timings.db_online_fallback_ecosystems`
    // is documented with this same limitation.
    var findings: std.ArrayList(types.Finding) = .empty;
    var db_fallback_ecosystems: []const []const u8 = &.{};
    if (!options.offline and packages.items.len > 0) {
        if (options.online or options.db_dir == null) {
            if (options.db_only) return error.NoLocalDatabase;
            try matchOnline(arena, gpa, io, packages.items, os_release, options, &timings, &last, &findings);
        } else {
            const dir = options.db_dir.?;
            var used_local = false;
            var db_err: anyerror = error.NoDatabase;
            open_db: {
                var db = db_reader.open(gpa, io, dir, .{ .max_age_ns = options.db_max_age_ns }) catch |err| {
                    db_err = err;
                    break :open_db;
                };
                defer db.close();
                const mr = db_match.match(arena, gpa, io, &db, packages.items, os_release, .{ .parallel = options.db_parallel }) catch |err| {
                    db_err = err;
                    break :open_db;
                };
                for (mr.findings) |f| try findings.append(arena, f);
                used_local = true;
                if (timings) |*t| {
                    t.db_used = true;
                    t.db_unresolved_ecosystems = mr.stats.unresolved_ecosystems;
                    t.db_unresolved_versions = mr.stats.unparseable_versions;
                    t.match_ns = lap(io, &last);
                }
            }
            if (!used_local) {
                if (options.db_only) return db_err;
                std.log.warn(
                    "no usable local vulnerability database at \"{s}\" ({t}); scanning online instead - run `swivy db update` to build one",
                    .{ dir, db_err },
                );
                db_fallback_ecosystems = try collectEcosystemStrings(arena, packages.items, os_release);
                try matchOnline(arena, gpa, io, packages.items, os_release, options, &timings, &last, &findings);
            }
        }
    }
    if (timings) |*t| t.db_online_fallback_ecosystems = db_fallback_ecosystems;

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
fn scanLayerTask(io: Io, index: image.TarIndex, tar_path: []const u8, layer_path: []const u8, layer_index: usize, options: Options, slot: *LayerSlot) void {
    scanLayer(io, index, tar_path, layer_path, layer_index, options, slot) catch |err| {
        slot.err = err;
    };
}

/// Streams one layer straight from its recorded byte range in the outer
/// tarball: a positional reader (own file handle, no shared cursor) through
/// a gzip/zstd/identity decompressor (media type is unknown for a
/// docker-save layer, so the magic bytes are sniffed) into
/// `corail.tarwalk.walk`, which drives a `MetadataSink` writing straight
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
fn scanLayer(io: Io, index: image.TarIndex, tar_path: []const u8, layer_path: []const u8, layer_index: usize, options: Options, slot: *LayerSlot) !void {
    const gpa = slot.arena.allocator();
    const entry = index.find(layer_path) orelse return error.LayerNotFound;
    const cache_dir = options.cache_dir;

    const digest: ?[]const u8 = if (cache_dir != null) try computeLayerDigest(gpa, io, tar_path, entry) else null;
    // spec 005: the cache key must also depend on --scanners/--skip-dirs/
    // --skip-files, not just the layer's content digest — see
    // `layercache.cacheKey`'s doc comment.
    const cache_key: ?[]const u8 = if (digest) |d|
        try layercache.cacheKey(gpa, d, options.scanners, options.skip_dirs, options.skip_files)
    else
        null;
    if (cache_dir) |dir| {
        if (try layercache.load(gpa, io, dir, cache_key.?, layer_index)) |cached| {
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

    const compression = corail.layer.detectCompression(pr.reader(), null);
    const window_buf = try gpa.alloc(u8, corail.layer.windowBufLen(compression));
    var dec = corail.layer.Decompressor.init(pr.reader(), compression, window_buf) catch
        return error.DecompressFailed;

    var md_sink: metadatasink.MetadataSink = .init(gpa, layer_index, &slot.md);
    md_sink.scanners = options.scanners;
    md_sink.skip_dirs = options.skip_dirs;
    md_sink.skip_files = options.skip_files;
    // Spec 005 T013: dispatches classifyLang's LangKind to the six
    // language-ecosystem analyzers. `lc` only needs to outlive this
    // synchronous `walk` call (which invokes `lc`'s `finish` itself, via
    // `MetadataSink.onEnd`, before returning) — no arena allocation needed,
    // unlike `main.zig`'s registry path where the walk runs later.
    var lc: lang_dispatch.Ctx = .{};
    md_sink.lang_dispatch = lc.dispatch();
    try corail.tarwalk.walk(dec.reader(), md_sink.sink(), null);

    if (cache_dir) |dir| {
        layercache.write(io, dir, cache_key.?, &slot.md, gpa) catch |err| {
            std.log.warn("failed to write layer cache entry for layer {d}: {t}", .{ layer_index, err });
        };
    }
}

/// Derives a content digest for a `docker save` tarball layer, which
/// (unlike an OCI-layout or registry layer) carries none anywhere in
/// `manifest.json`: a streaming sha256 over the layer's raw, still
/// possibly-compressed bytes, read through the same bounded positional
/// reader `scanLayer` itself uses — no buffer proportional to the layer's
/// size (mirrors `corail.pull_stream`'s own `HashingReader`). This costs
/// one extra sequential read of the layer, but that is far cheaper than the
/// decompress + tar-walk + classify pass a cache hit lets `scanLayer` skip
/// entirely, especially for a layer dominated by large files none of
/// swivy's classifiers want (the same case `metadatasink.zig`'s zero-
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
fn scanOciLayerTask(io: Io, dir_path: []const u8, desc: corail.manifest.Descriptor, layer_index: usize, options: Options, slot: *LayerSlot) void {
    scanOciLayer(io, dir_path, desc, layer_index, options, slot) catch |err| {
        slot.err = err;
    };
}

/// Unlike a `docker save` tarball layer, an OCI-layout blob's descriptor
/// (`desc.digest`) already names it — the cache can be checked directly,
/// with no digest to derive first. Trusting it for a cache lookup here is
/// safe for the same reason it's safe to skip verifying it against the
/// blob's bytes at all (see `resolveOciLayoutManifest`'s doc comment): this
/// is a local, trusted file, not network input.
fn scanOciLayer(io: Io, dir_path: []const u8, desc: corail.manifest.Descriptor, layer_index: usize, options: Options, slot: *LayerSlot) !void {
    const gpa = slot.arena.allocator();
    const cache_dir = options.cache_dir;
    // spec 005: see `layercache.cacheKey`'s doc comment for why the digest
    // alone is not a safe cache key once --scanners/--skip-dirs/
    // --skip-files can vary between scans of the same layer.
    const cache_key: ?[]const u8 = if (cache_dir != null)
        try layercache.cacheKey(gpa, desc.digest, options.scanners, options.skip_dirs, options.skip_files)
    else
        null;

    if (cache_dir) |dir| {
        if (try layercache.load(gpa, io, dir, cache_key.?, layer_index)) |cached| {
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
    const compression = corail.layer.detectCompression(&file_reader.interface, media_type);
    const window_buf = try gpa.alloc(u8, corail.layer.windowBufLen(compression));
    var dec = corail.layer.Decompressor.init(&file_reader.interface, compression, window_buf) catch
        return error.DecompressFailed;

    var md_sink: metadatasink.MetadataSink = .init(gpa, layer_index, &slot.md);
    md_sink.scanners = options.scanners;
    md_sink.skip_dirs = options.skip_dirs;
    md_sink.skip_files = options.skip_files;
    // Spec 005 T013 — see scanLayer's identical wiring above for why `lc`
    // needs no arena allocation on this synchronous path.
    var lc: lang_dispatch.Ctx = .{};
    md_sink.lang_dispatch = lc.dispatch();
    try corail.tarwalk.walk(dec.reader(), md_sink.sink(), null);

    if (cache_dir) |dir| {
        layercache.write(io, dir, cache_key.?, &slot.md, gpa) catch |err| {
            std.log.warn("failed to write layer cache entry for layer {d} ({s}): {t}", .{ layer_index, desc.digest, err });
        };
    }
}

/// Resolves an OCI image layout directory's `index.json` to its concrete
/// manifest: reads `index.json`, picks the one manifest entry when there is
/// only one (the common case — a single-platform `docker buildx --output
/// type=oci` export), otherwise the entry matching `platform`
/// (`corail.manifest.selectPlatform`, the same rule the registry path
/// applies), rejects a schema1 manifest with a clear error, and parses the
/// concrete manifest blob. No digest verification: unlike a registry pull,
/// these bytes are already local trusted files, not network input — the
/// digest here is only used as the blob's filename.
fn resolveOciLayoutManifest(arena: std.mem.Allocator, io: Io, dir_path: []const u8, platform: corail.registry.Platform) !corail.manifest.Manifest {
    const index_path = try std.fs.path.join(arena, &.{ dir_path, "index.json" });
    const index_bytes = try Io.Dir.cwd().readFileAlloc(io, index_path, arena, .unlimited);
    const idx = try std.json.parseFromSliceLeaky(corail.manifest.Index, arena, index_bytes, .{ .ignore_unknown_fields = true });
    if (idx.manifests.len == 0) return error.NoManifest;

    const entry = if (idx.manifests.len == 1)
        idx.manifests[0]
    else
        corail.manifest.selectPlatform(idx, platform) orelse return error.NoMatchingPlatform;

    if (corail.manifest.isSchema1MediaType(entry.mediaType)) return error.Schema1Unsupported;

    const manifest_bytes = try readOciBlob(arena, io, dir_path, entry.digest);
    switch (corail.manifest.classify(arena, manifest_bytes)) {
        .manifest => {},
        .schema1 => return error.Schema1Unsupported,
        else => return error.InvalidManifest,
    }
    return std.json.parseFromSliceLeaky(corail.manifest.Manifest, arena, manifest_bytes, .{ .ignore_unknown_fields = true });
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
fn osvChunkTask(io: Io, base_url: []const u8, packages: []const types.Package, os_release: ?osrelease.OsRelease, slot: *OsvSlot) void {
    slot.findings = osv.queryBatch(slot.arena.allocator(), io, packages, os_release, .{ .base_url = base_url }) catch |err| {
        slot.err = err;
        return;
    };
}

/// Fans `packages` out to OSV.dev online, one concurrent task per chunk —
/// the original (wave 1/3) Stage 3 path, factored out so `mergeAndScan`'s
/// local-database branch (spec 004 FR-010) can call it both as the
/// `--online` path and as the local-db-unavailable fallback path without
/// duplicating the chunk/spawn/merge logic. Appends every finding into
/// `findings` (`arena`-owned copies, matching the original inline code);
/// updates `timings.osv_tasks`/`match_ns` when timings are on.
fn matchOnline(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    packages: []const types.Package,
    os_release: ?osrelease.OsRelease,
    options: Options,
    timings: *?Timings,
    last: *Io.Timestamp,
    findings: *std.ArrayList(types.Finding),
) !void {
    const chunk_size = @max(options.osv_chunk_size, 1);
    const chunk_count = std.math.divCeil(usize, packages.len, chunk_size) catch unreachable;
    const osv_slots = try arena.alloc(OsvSlot, chunk_count);
    for (osv_slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (osv_slots) |*slot| slot.arena.deinit();

    var osv_group: Io.Group = .init;
    for (osv_slots, 0..) |*slot, i| {
        const start = i * chunk_size;
        const end = @min(start + chunk_size, packages.len);
        spawn(&osv_group, io, osvChunkTask, .{ io, options.osv_base_url, packages[start..end], os_release, slot });
        if (timings.*) |*t| t.osv_tasks += 1;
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
    if (timings.*) |*t| t.match_ns = lap(io, last);
}

/// Distinct OSV ecosystem query strings across `packages` (design.md
/// §4.3's query string, computed exactly like `db/match.zig`'s private
/// `queryEcosystemString`) — used only to fill
/// `Timings.db_online_fallback_ecosystems` when the local-db path falls
/// back to online for the whole batch (see `mergeAndScan`'s Stage 3 doc
/// comment for why this is all-or-nothing rather than a true per-ecosystem
/// subset).
fn collectEcosystemStrings(arena: std.mem.Allocator, packages: []const types.Package, os_release: ?osrelease.OsRelease) ![]const []const u8 {
    var seen: std.StringArrayHashMapUnmanaged(void) = .empty;
    for (packages) |pkg| {
        const s = if (os_release) |rel| blk: {
            if (pkg.ecosystem.isOsFamily()) break :blk try rel.osvEcosystem(arena);
            break :blk pkg.ecosystem.osvName();
        } else pkg.ecosystem.osvName();
        _ = try seen.getOrPut(arena, s);
    }
    return seen.keys();
}

test "scanImageTar threads Options.scanners/skip_dirs into MetadataSink without affecting OS packages" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A layer with an OS package database plus a language-manifest path
    // (spec 005 T002's classifyLang) and a would-be-skipped one. Both
    // package-lock.json entries here are content-empty ("{}": no
    // "dependencies"/"packages" key), so `lang/npm.zig`'s `parseLockfile`
    // resolves zero packages from either regardless of `scanners`/
    // `skip_dirs` (a non-empty-lockfile version of this same scenario is
    // exercised below, in "...also gates real language packages, not just
    // classification") — this test only proves the plumbing (T003) reaches
    // `MetadataSink` and doesn't disturb the unrelated OS package path
    // either way.
    var layer_tar: Io.Writer.Allocating = .init(gpa);
    defer layer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &layer_tar.writer };
        try tw.writeFileBytes("etc/os-release", "ID=alpine\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("package-lock.json", "{}", .{ .mode = 0o644 });
        try tw.writeFileBytes("app/test/package-lock.json", "{}", .{ .mode = 0o644 });
        try tw.finishPedantically();
    }

    var outer_tar: Io.Writer.Allocating = .init(gpa);
    defer outer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &outer_tar.writer };
        try tw.writeFileBytes("manifest.json",
            \\[{"Config":"config.json","RepoTags":["scanners:latest"],"Layers":["layer0/layer.tar"]}]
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

    // Default: every scanner enabled, no skips.
    const default_result = try scanImageTar(arena, gpa, io, tar_path, .{ .offline = true });
    try std.testing.expectEqual(@as(usize, 1), default_result.packages.len);

    // `--scanners os` and `--skip-dirs app/test` must not change OS package
    // detection (FR-007: they only gate language-manifest classification).
    const gated_result = try scanImageTar(arena, gpa, io, tar_path, .{
        .offline = true,
        .scanners = metadatasink.Scanners.initOne(.os),
        .skip_dirs = &.{"app/test"},
    });
    try std.testing.expectEqual(@as(usize, 1), gated_result.packages.len);
    try std.testing.expectEqualStrings("musl", gated_result.packages[0].name);
}

/// Builds a single-layer docker-save-shaped image tarball, returning its
/// real path. `layer_write` fills the one layer's own tar; shared by the
/// language-ecosystem end-to-end tests below.
fn buildLangImage(gpa: std.mem.Allocator, io: Io, tmp: *std.testing.TmpDir, layer_write: *const fn (*std.tar.Writer) anyerror!void) ![:0]u8 {
    var layer_tar: Io.Writer.Allocating = .init(gpa);
    defer layer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &layer_tar.writer };
        try layer_write(&tw);
        try tw.finishPedantically();
    }

    var outer_tar: Io.Writer.Allocating = .init(gpa);
    defer outer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &outer_tar.writer };
        try tw.writeFileBytes("manifest.json",
            \\[{"Config":"config.json","RepoTags":["lang:latest"],"Layers":["layer0/layer.tar"]}]
        , .{ .mode = 0o644 });
        try tw.writeFileBytes("config.json", "{}", .{ .mode = 0o644 });
        try tw.writeFileBytes("layer0/layer.tar", layer_tar.writer.buffered(), .{ .mode = 0o644 });
        try tw.finishPedantically();
    }

    try tmp.dir.writeFile(io, .{ .sub_path = "image.tar", .data = outer_tar.writer.buffered() });
    return tmp.dir.realPathFileAlloc(io, "image.tar", gpa);
}

// Spec 005 T013/T014 end-to-end: a real (non-empty) npm lockfile package
// reaches `ScanResult.packages` alongside the OS package, carrying its
// `Package.path` (FR-006); `--scanners os` truly disables it (not just the
// classifier — `lang_packages` stays empty, nothing is even allocated for
// it), and `--skip-dirs` excludes a matching manifest before it is even
// classified.
test "scanImageTar wires real language packages into the merged inventory, gated by --scanners/--skip-dirs (T013/T014)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const write = struct {
        fn write(tw: *std.tar.Writer) !void {
            try tw.writeFileBytes("etc/os-release", "ID=alpine\n", .{ .mode = 0o644 });
            try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
            try tw.writeFileBytes("app/package-lock.json",
                \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
            , .{ .mode = 0o644 });
        }
    }.write;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tar_path = try buildLangImage(gpa, io, &tmp, write);
    defer gpa.free(tar_path);

    // Default: OS package + the npm package, with its source path recorded.
    const default_result = try scanImageTar(arena, gpa, io, tar_path, .{ .offline = true });
    try std.testing.expectEqual(@as(usize, 2), default_result.packages.len);
    var found_musl = false;
    var found_leftpad = false;
    for (default_result.packages) |p| {
        if (std.mem.eql(u8, p.name, "musl")) found_musl = true;
        if (std.mem.eql(u8, p.name, "leftpad")) {
            found_leftpad = true;
            try std.testing.expectEqual(types.Ecosystem.npm, p.ecosystem);
            try std.testing.expectEqualStrings("1.0.0", p.version);
            try std.testing.expectEqualStrings("app/package-lock.json", p.path);
        }
    }
    try std.testing.expect(found_musl and found_leftpad);

    // `--scanners os`: only the OS package survives — not just "the
    // classifier doesn't run", but zero language packages end up in the
    // merged inventory and zero bytes/allocation go toward them.
    const os_only = try scanImageTar(arena, gpa, io, tar_path, .{
        .offline = true,
        .timings = true,
        .scanners = metadatasink.Scanners.initOne(.os),
    });
    try std.testing.expectEqual(@as(usize, 1), os_only.packages.len);
    try std.testing.expectEqualStrings("musl", os_only.packages[0].name);

    // `--skip-dirs app`: the lockfile sits under app/, so it's excluded
    // before classification even runs, same end result.
    const skipped = try scanImageTar(arena, gpa, io, tar_path, .{
        .offline = true,
        .skip_dirs = &.{"app"},
    });
    try std.testing.expectEqual(@as(usize, 1), skipped.packages.len);
    try std.testing.expectEqualStrings("musl", skipped.packages[0].name);
}

// Spec 005 T015: sanity-checks each `testdata/lang-images/*/image.tar`
// reference fixture end-to-end (real OS layer + real language-ecosystem
// layer, scanned through the same public entry point `moon run bench` and a
// real user both use) — every fixture yields the OS package plus the
// expected language package(s), each under the right ecosystem.
test "scanImageTar reads the reference language-ecosystem image fixtures (T015)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // node: package-lock.json (lodash + @babel/core) plus an installed
    // node_modules/lodash agreeing with the lockfile — Resolver still
    // reports it once, from node_modules.
    {
        const result = try scanImageTar(arena, gpa, io, "testdata/lang-images/node/image.tar", .{ .offline = true });
        var found_musl = false;
        var found_lodash = false;
        var found_babel = false;
        for (result.packages) |p| {
            if (std.mem.eql(u8, p.name, "musl")) found_musl = true;
            if (std.mem.eql(u8, p.name, "lodash")) {
                found_lodash = true;
                try std.testing.expectEqual(types.Ecosystem.npm, p.ecosystem);
            }
            if (std.mem.eql(u8, p.name, "@babel/core")) found_babel = true;
        }
        try std.testing.expect(found_musl and found_lodash and found_babel);
    }

    // python: 3 pinned requirements.txt entries + the Django dist-info
    // package (also PyPI-normalised "django", so it collapses in the
    // inventory's uniqueness only insofar as OSV matching treats them the
    // same name — both entries still appear, from two different files).
    {
        const result = try scanImageTar(arena, gpa, io, "testdata/lang-images/python/image.tar", .{ .offline = true });
        var found_musl = false;
        var found_flask = false;
        var found_django = false;
        for (result.packages) |p| {
            if (std.mem.eql(u8, p.name, "musl")) found_musl = true;
            if (std.mem.eql(u8, p.name, "flask")) {
                found_flask = true;
                try std.testing.expectEqual(types.Ecosystem.pypi, p.ecosystem);
            }
            if (std.mem.eql(u8, p.name, "django")) found_django = true;
        }
        try std.testing.expect(found_musl and found_flask and found_django);
    }

    // go: the real embedded build-info blob's main module + dependency.
    {
        const result = try scanImageTar(arena, gpa, io, "testdata/lang-images/go/image.tar", .{ .offline = true });
        var found_musl = false;
        var found_dep = false;
        for (result.packages) |p| {
            if (std.mem.eql(u8, p.name, "musl")) found_musl = true;
            if (std.mem.eql(u8, p.name, "golang.org/x/crypto")) {
                found_dep = true;
                try std.testing.expectEqual(types.Ecosystem.go, p.ecosystem);
            }
        }
        try std.testing.expect(found_musl and found_dep);
    }

    // java: a resolved Maven coordinate from simple.jar's pom.properties,
    // plus the fat jar's unresolved-artifact fallback package.
    {
        const result = try scanImageTar(arena, gpa, io, "testdata/lang-images/java/image.tar", .{ .offline = true });
        var found_musl = false;
        var found_simple = false;
        var found_fat = false;
        for (result.packages) |p| {
            if (std.mem.eql(u8, p.name, "musl")) found_musl = true;
            if (std.mem.eql(u8, p.name, "com.example:simple-lib")) {
                found_simple = true;
                try std.testing.expectEqual(types.Ecosystem.maven, p.ecosystem);
            }
            if (std.mem.eql(u8, p.name, "service-fat.jar")) found_fat = true;
        }
        try std.testing.expect(found_musl and found_simple and found_fat);
    }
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
    try std.testing.expectEqualStrings("Red Hat:enterprise_linux:9", eco);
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
    // plus an 8 MiB file that isn't one of swivy's classified paths. If the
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

// Adversarial review of spec 005's integration wave: with a real (non-null)
// `cache_dir`, the layer cache is keyed purely by content digest before
// this fix — so a `--scanners os` scan run after a default scan of the
// *same* layer bytes would hit the default scan's cache entry and return
// its full (unrestricted) package set, `--scanners os` silently having no
// effect; the reverse order poisons the default scan's results the same
// way. Every other `--scanners`/`--skip-dirs` test in this file and in
// `metadatasink.zig` uses `.offline = true` with no `cache_dir`, so none of
// them exercised this path — this is the one that would have caught it.
test "layer cache: --scanners/--skip-dirs get their own cache entry, not the default scan's (spec 005)" {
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
        try tw.writeFileBytes("package-lock.json",
            \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        , .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    const layer_bytes = layer_tar.writer.buffered();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const image_path = try buildSingleLayerImage(gpa, io, &tmp, "img.tar", "cachekey:latest", layer_bytes);
    defer gpa.free(image_path);

    var real_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const real_n = try tmp.dir.realPath(io, &real_buf);
    const cache_dir = try std.fmt.allocPrint(gpa, "{s}/cache", .{real_buf[0..real_n]});
    defer gpa.free(cache_dir);

    // 1. Default scan: caches the OS package + the npm package.
    const default_result = try scanImageTar(arena, gpa, io, image_path, .{ .offline = true, .cache_dir = cache_dir });
    try std.testing.expectEqual(@as(usize, 2), default_result.packages.len);

    // 2. `--scanners os` on the same layer bytes, same cache_dir: must NOT
    // hit the default scan's cache entry from step 1 — only the OS package.
    const os_only_result = try scanImageTar(arena, gpa, io, image_path, .{
        .offline = true,
        .cache_dir = cache_dir,
        .scanners = metadatasink.Scanners.initOne(.os),
    });
    try std.testing.expectEqual(@as(usize, 1), os_only_result.packages.len);
    try std.testing.expectEqual(types.Ecosystem.alpine, os_only_result.packages[0].ecosystem);

    // 3. Back to a default scan: must NOT have been poisoned by step 2's
    // narrower cache entry either — the npm package is back.
    const default_again = try scanImageTar(arena, gpa, io, image_path, .{ .offline = true, .cache_dir = cache_dir });
    try std.testing.expectEqual(@as(usize, 2), default_again.packages.len);

    // 4. `--skip-dirs` excluding the lockfile's own (root) path gets its
    // own entry too, distinct from both of the above.
    const skipped_result = try scanImageTar(arena, gpa, io, image_path, .{
        .offline = true,
        .cache_dir = cache_dir,
        .skip_files = &.{"package-lock.json"},
    });
    try std.testing.expectEqual(@as(usize, 1), skipped_result.packages.len);
}

// --- spec 004 T029: local-database Stage 3 end-to-end -------------------
//
// US1 acceptance scenarios 1-3, offline throughout (Constitution IV): a
// real database generation is built by `db/update.zig`'s own `runUpdate`
// against the shared `testdata/osv-corpus/` fixtures (over a loopback
// server, exactly like `update.zig`'s own tests, duplicated here in
// miniature per this codebase's "every file keeps its own small
// test-only copy" convention — see `ecoSlug`/`slugAlloc` for the
// precedent), then a synthetic image is scanned against it.

const db_update = @import("db/update.zig");
const db_zipcd = @import("db/zipcd.zig");

fn dbTmpDirPath(buf: []u8, tmp: *std.testing.TmpDir) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
}

fn buildDbEcoZip(gpa: std.mem.Allocator, io: Io, eco_dir: []const u8, names_: []const []const u8) ![]u8 {
    const entries = try gpa.alloc(db_zipcd.ZipEntrySource, names_.len);
    defer gpa.free(entries);
    defer for (entries) |e| gpa.free(e.data);
    var path_buf: [256]u8 = undefined;
    for (entries, names_) |*e, n| {
        const path = try std.fmt.bufPrint(&path_buf, "testdata/osv-corpus/{s}/{s}", .{ eco_dir, n });
        e.* = .{ .name = n, .data = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) };
    }
    return db_zipcd.buildZip(gpa, entries);
}

const DbRoute = struct { path: []const u8, zip: []const u8, etag: []const u8 };
const MockServerSlot = struct { err: ?anyerror = null };

fn serveDbUpdateRoutes(io: Io, server: *Io.net.Server, routes: []const DbRoute, total_requests: usize, slot: *MockServerSlot) void {
    var served: usize = 0;
    while (served < total_requests) : (served += 1) {
        serveOneDbUpdateRoute(io, server, routes) catch |err| {
            slot.err = err;
            return;
        };
    }
}

fn serveOneDbUpdateRoute(io: Io, server: *Io.net.Server, routes: []const DbRoute) !void {
    var stream = try server.accept(io);
    defer stream.close(io);
    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);
    var request = try http_server.receiveHead();
    for (routes) |r| {
        if (!std.mem.eql(u8, request.head.target, r.path)) continue;
        try request.respond(r.zip, .{ .status = .ok, .extra_headers = &.{.{ .name = "ETag", .value = r.etag }} });
        return;
    }
    try request.respond("", .{ .status = .not_found });
}

/// A minimal loopback stand-in for OSV.dev's `querybatch` endpoint: always
/// answers one request with an empty result set (matching whatever number
/// of queries the request carries would need `results.len ==
/// packages.len` per `osv.zig`'s own check — every test using this serves
/// exactly one package, so one empty result object is always correct).
/// Proves only that the fallback path really reaches the network client,
/// never a live host.
fn serveEmptyOsvBatch(io: Io, server: *Io.net.Server, slot: *MockServerSlot) void {
    serveEmptyOsvBatchOnce(io, server) catch |err| {
        slot.err = err;
    };
}

fn serveEmptyOsvBatchOnce(io: Io, server: *Io.net.Server) !void {
    var stream = try server.accept(io);
    defer stream.close(io);
    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);
    var request = try http_server.receiveHead();
    try request.respond("{\"results\":[{}]}", .{ .status = .ok });
}

test "scanImageTar Stage 3 matches against a real local database built by db/update.zig's runUpdate, offline (T029, US1 scenario 1)" {
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // --- build a real db generation from the shared osv-corpus fixtures --
    const debian_zip = try buildDbEcoZip(gpa, io, "Debian", &.{ "DSA-1234-1.json", "DSA-9999-1.json", "GHSA-multi-eco.json" });
    defer gpa.free(debian_zip);
    const alpine_zip = try buildDbEcoZip(gpa, io, "Alpine", &.{ "GHSA-multi-eco.json", "GHSA-alpine-multi.json", "GHSA-alpine-last.json" });
    defer gpa.free(alpine_zip);

    var db_tmp = std.testing.tmpDir(.{});
    defer db_tmp.cleanup();
    var db_dir = try db_tmp.dir.openDir(io, ".", .{ .iterate = true });
    defer db_dir.close(io);

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    const base_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});
    defer gpa.free(base_url);

    const routes = [_]DbRoute{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    };
    var slot: MockServerSlot = .{};
    var group: Io.Group = .init;
    spawn(&group, io, serveDbUpdateRoutes, .{ io, &server, &routes, @as(usize, 2), &slot });

    const update_result = try db_update.runUpdate(gpa, io, db_dir, .{
        .base_url = base_url,
        .ecosystems = &.{ "Debian", "Alpine" },
        .parallel = 2,
    });
    defer gpa.free(update_result.outcomes);
    try group.await(io);
    server.deinit(io);
    if (slot.err) |err| return err;
    try std.testing.expect(!update_result.any_failed);

    var db_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_path = try dbTmpDirPath(&db_path_buf, &db_tmp);

    // --- a synthetic Debian image: two vulnerable dpkg packages, one not -
    const write = struct {
        fn write(tw: *std.tar.Writer) !void {
            try tw.writeFileBytes("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n", .{ .mode = 0o644 });
            try tw.writeFileBytes("var/lib/dpkg/status",
                \\Package: openssl
                \\Status: install ok installed
                \\Version: 3.0.9-1
                \\
                \\Package: curl
                \\Status: install ok installed
                \\Version: 7.80.0-1
                \\
                \\Package: bash
                \\Status: install ok installed
                \\Version: 5.2.15-2+b7
                \\
            , .{ .mode = 0o644 });
        }
    }.write;

    var img_tmp = std.testing.tmpDir(.{});
    defer img_tmp.cleanup();
    const tar_path = try buildLangImage(gpa, io, &img_tmp, write);
    defer gpa.free(tar_path);

    const result = try scanImageTar(arena, gpa, io, tar_path, .{
        .db_dir = db_path,
        .timings = true,
    });

    try std.testing.expect(result.timings.?.db_used);
    try std.testing.expectEqual(@as(usize, 0), result.timings.?.osv_tasks);
    try std.testing.expectEqual(@as(usize, 2), result.findings.len);

    var seen = std.StringHashMap([]const u8).init(gpa);
    defer seen.deinit();
    for (result.findings) |f| {
        try std.testing.expectEqual(@as(usize, 1), f.vulns.len);
        try seen.put(f.package.name, f.vulns[0].id);
    }
    // spec 006 T003: `db/match.zig` now reports the CVE alias as the
    // primary id when one is present (DSA-1234-1's/GHSA-multi-eco's own
    // `testdata/osv-corpus` fixtures both carry a `"CVE-…"` alias) — this
    // wave-4 test predates that rule and asserted the bare advisory id;
    // updated to match spec 006's contract rather than left stale.
    try std.testing.expectEqualStrings("CVE-2024-0001", seen.get("openssl").?);
    try std.testing.expectEqualStrings("CVE-2024-0099", seen.get("curl").?);
}

test "scanImageTar Stage 3 falls back to OSV.dev online (mocked, loopback-only) when no local database exists, with a hint logged (T029, US1 scenario 2)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    const base_url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});
    defer gpa.free(base_url);

    var slot: MockServerSlot = .{};
    var group: Io.Group = .init;
    spawn(&group, io, serveEmptyOsvBatch, .{ io, &server, &slot });

    const write = struct {
        fn write(tw: *std.tar.Writer) !void {
            try tw.writeFileBytes("etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n", .{ .mode = 0o644 });
            try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
        }
    }.write;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tar_path = try buildLangImage(gpa, io, &tmp, write);
    defer gpa.free(tar_path);

    var no_db_buf: [std.fs.max_path_bytes]u8 = undefined;
    const no_db_path = try std.fmt.bufPrint(&no_db_buf, ".zig-cache/tmp/{s}-no-such-db", .{tmp.sub_path});

    const result = try scanImageTar(arena, gpa, io, tar_path, .{
        .db_dir = no_db_path,
        .osv_base_url = base_url,
        .timings = true,
    });
    try group.await(io);
    server.deinit(io);
    if (slot.err) |err| return err;

    // The fallback path was really taken (not the local db): `db_used` is
    // false, the online chunk task ran, and every base ecosystem the
    // packages carry is reported as having fallen back. `std.log.warn`
    // (checked by inspection, not capture — this codebase has no log-
    // capture harness) carries the "run `swivy db update`" hint at this same
    // call site (`mergeAndScan`'s Stage 3).
    try std.testing.expect(!result.timings.?.db_used);
    try std.testing.expectEqual(@as(usize, 1), result.timings.?.db_online_fallback_ecosystems.len);
    try std.testing.expectEqualStrings("Alpine:v3.20", result.timings.?.db_online_fallback_ecosystems[0]);
    try std.testing.expect(result.timings.?.osv_tasks > 0);
    try std.testing.expectEqual(@as(usize, 0), result.findings.len);
}

test "scanImageTar Stage 3: --db-only with no database is a clear, named error, never a silent online fallback (T029, US1 scenario 3)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const write = struct {
        fn write(tw: *std.tar.Writer) !void {
            try tw.writeFileBytes("etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n", .{ .mode = 0o644 });
            try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5-r0\n\n", .{ .mode = 0o644 });
        }
    }.write;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tar_path = try buildLangImage(gpa, io, &tmp, write);
    defer gpa.free(tar_path);

    var no_db_buf: [std.fs.max_path_bytes]u8 = undefined;
    const no_db_path = try std.fmt.bufPrint(&no_db_buf, ".zig-cache/tmp/{s}-no-such-db", .{tmp.sub_path});

    try std.testing.expectError(error.NoDatabase, scanImageTar(arena, gpa, io, tar_path, .{
        .db_dir = no_db_path,
        .db_only = true,
    }));
}
