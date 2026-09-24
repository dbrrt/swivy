//! `z2 db update`'s stage orchestration (design.md §8: S0 plan, S1 fetch,
//! S2 partition, S3 shard plan, S4 shard build, then `publish.zig` for
//! S5/S6). Every concurrent fan-out here is one `Io.Group`, one exclusive
//! slot and one private arena per task (Constitution II); the parent
//! sequences stages and merges after each `group.await`.
//!
//! Deviation note (flagged per instructions): design.md §8.3 splits S2
//! into `K` parse tasks per changed ecosystem, over disjoint
//! central-directory slices. This file runs S2 as a single task per
//! ecosystem (`K = 1`) rather than `K = clamp(entries / 2000, 1,
//! parallel)`: `partition.partitionEntries` already takes an arbitrary
//! entry slice, so splitting further is a call-site change here, not a
//! format or API change, and the fixture corpora this wave's tests use
//! (a handful of advisories per ecosystem) would not exercise the split
//! meaningfully either way. The parallelism this file *does* exercise and
//! test — one task per base ecosystem (S1+S2 combined) and one task per
//! shard (S4) — is where design.md's FR-003 ("download, parse, index and
//! write of each shard MUST run in its own concurrent task") and SC-002
//! are actually anchored.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const names = @import("names.zig");
const scheme_mod = @import("version/scheme.zig");
const Scheme = scheme_mod.Scheme;
const current_mod = @import("current.zig");
const manifest_mod = @import("manifest.zig");
const fetch = @import("fetch.zig");
const zipcd = @import("zipcd.zig");
const partition = @import("partition.zig");
const shard_writer = @import("shard_writer.zig");
const publish = @import("publish.zig");

pub const Options = struct {
    base_url: []const u8 = fetch.default_base_url,
    /// Base ecosystem names to update this run (design.md §13 Q4: default
    /// scope is a product decision left to the caller — `cli.zig`, not
    /// this file).
    ecosystems: []const []const u8,
    parallel: u32 = 4,
    shard_bytes: u64 = 16 * 1024 * 1024,
    gc_grace_ns: u64 = 10 * std.time.ns_per_min,
    timings: bool = false,
};

pub const EcosystemOutcome = struct {
    name: []const u8,
    status: format.BaseEcoStatus,
    shard_count: u32,
    advisory_count: u32,
    err_name: ?[]const u8 = null,
};

pub const Timings = struct {
    fetch_ns: u64 = 0,
    partition_ns: u64 = 0,
    shard_build_ns: u64 = 0,
    publish_ns: u64 = 0,
    ecosystem_tasks: usize = 0,
    shard_tasks: usize = 0,
};

pub const Result = struct {
    generation: u64,
    outcomes: []const EcosystemOutcome,
    /// `true` when any ecosystem was carried forward after a failure
    /// (FR-016: the CLI maps this to exit 1).
    any_failed: bool,
    timings: ?Timings = null,
};

fn nowNs(io: Io) u64 {
    return @intCast(Io.Clock.real.now(io).nanoseconds);
}

fn elapsedNs(io: Io, start: Io.Timestamp) u64 {
    const d = start.durationTo(Io.Clock.awake.now(io));
    return @intCast(@max(d.nanoseconds, 0));
}

fn ecoSlug(buf: []u8, name: []const u8) []const u8 {
    for (name, 0..) |c, i| {
        buf[i] = switch (c) {
            ' ', ':', '/' => '_',
            else => c,
        };
    }
    return buf[0..name.len];
}

pub const shard_file_name_len = 12; // "sNNN.z2s\0" fits comfortably

fn shardFileName(buf: *[shard_file_name_len]u8, idx: u16) []const u8 {
    return std.fmt.bufPrint(buf, "s{d:0>3}.z2s", .{idx}) catch unreachable;
}

/// One base ecosystem's state carried over from the previous generation
/// (design.md §7.2), looked up once at S0 before any task spawns.
const PrevEco = struct {
    row: format.BaseEcoRow,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
    ecos: []const format.EcoRow,
    shards: []const format.ShardRow,
};

/// Slot a per-ecosystem S1+S2 task writes exclusively (Constitution II).
const EcoSlot = struct {
    arena: std.heap.ArenaAllocator,
    name: []const u8,
    /// Set when the ecosystem's upstream is unchanged or the fetch failed;
    /// `records`/`fetch_ok` describe the fresh-build case instead.
    carry_forward: ?PrevEco = null,
    carry_forward_after_failure: bool = false,
    records: []partition.Record = &.{},
    fetch_result: ?fetch.Downloaded = null,
    stats: partition.Stats = .{},
    err: ?anyerror = null,
};

fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

fn ecosystemTask(
    io: Io,
    gpa_backing: std.mem.Allocator,
    base_url: []const u8,
    cache_dir: Io.Dir,
    prev: ?PrevEco,
    slot: *EcoSlot,
) void {
    ecosystemTaskFallible(io, gpa_backing, base_url, cache_dir, prev, slot) catch |err| {
        slot.err = err;
    };
}

fn ecosystemTaskFallible(
    io: Io,
    gpa_backing: std.mem.Allocator,
    base_url: []const u8,
    cache_dir: Io.Dir,
    prev: ?PrevEco,
    slot: *EcoSlot,
) !void {
    const gpa = slot.arena.allocator();

    const cond: fetch.Cond = if (prev) |p| .{ .etag = p.etag, .last_modified = p.last_modified } else .{};
    const outcome = fetch.fetchEcosystemZip(gpa, io, cache_dir, base_url, slot.name, cond) catch {
        if (prev) |p| {
            slot.carry_forward = p;
            slot.carry_forward_after_failure = true;
        }
        return; // no previous generation and the fetch failed: contributes nothing.
    };

    switch (outcome) {
        .not_modified => {
            slot.carry_forward = prev.?; // a 304 implies a previous manifest existed
        },
        .downloaded => |dl| {
            slot.fetch_result = dl;
            const zip_file = try cache_dir.openFile(io, dl.zip_path, .{ .mode = .read_only });
            defer zip_file.close(io);
            var read_buf: [64 * 1024]u8 = undefined;
            var fr = zip_file.reader(io, &read_buf);
            const entries = try zipcd.list(gpa, &fr);

            var out: std.ArrayList(partition.Record) = .empty;
            try partition.partitionEntries(gpa, gpa_backing, &fr, entries, &out, &slot.stats);
            slot.records = try out.toOwnedSlice(gpa);
        },
    }
}

/// A shard-build task's exclusive slot.
const ShardSlot = struct {
    arena: std.heap.ArenaAllocator,
    row: format.ShardRow = undefined,
    hard_linked: bool = false,
    err: ?anyerror = null,
};

fn shardTask(opts: shard_writer.WriteShardOptions, slot: *ShardSlot) void {
    const result = shard_writer.writeShard(opts) catch |err| {
        slot.err = err;
        return;
    };
    slot.row = result.row;
    slot.hard_linked = result.hard_linked;
}

/// Runs one `db update` from S0 through S6. `db_dir` must be opened with
/// `.{ .iterate = true }` (S6/GC lists it). Acquires and releases
/// `UPDATE.lock` itself; `error.AnotherUpdateRunning` if another `db
/// update` already holds it (the CLI maps this to exit 75, `--wait` is a
/// CLI-level retry loop around this call).
pub fn runUpdate(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, opts: Options) !Result {
    // Everything allocated in this function is scratch except the
    // returned `Result` itself: `outcomes` is duped out of this arena into
    // `gpa` right before returning, and every string a `Result` might
    // reference (`EcosystemOutcome.name`/`.err_name`) is either borrowed
    // from `opts.ecosystems` (caller-owned) or a `@errorName` literal
    // (static), never arena memory. One arena per `runUpdate` call, backed
    // by the caller's `gpa`, matches Constitution II's "own arena" shape
    // for the parent step even though this parent isn't itself a spawned
    // task.
    var work_arena: std.heap.ArenaAllocator = .init(gpa);
    defer work_arena.deinit();
    const wgpa = work_arena.allocator();

    var timings: Timings = .{};
    const t_total_start = Io.Clock.awake.now(io);

    const lock = try publish.acquireUpdateLock(io, db_dir);
    defer publish.releaseUpdateLock(io, lock);

    // S0: read CURRENT + previous manifest, if any.
    const prev_current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => null,
        else => |e| return e,
    };
    var prev_manifest_bytes: ?[]u8 = null;
    var prev_manifest: ?manifest_mod.Manifest = null;
    if (prev_current) |cur| {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, cur.generation), .{ .iterate = true });
        defer gen_dir.close(io);
        prev_manifest_bytes = try gen_dir.readFileAlloc(io, "MANIFEST.z2m", wgpa, .unlimited);
        prev_manifest = try manifest_mod.parse(prev_manifest_bytes.?);
    }

    var prev_by_name: std.StringHashMap(PrevEco) = .init(wgpa);
    defer prev_by_name.deinit();
    if (prev_manifest) |pm| {
        for (pm.base_ecos) |row| {
            const name = try pm.name(row.name_off);
            const etag = if (row.upstream_etag_off != format.absent_offset) try pm.name(row.upstream_etag_off) else null;
            // `BaseEcoRow` only stores `upstream_last_modified_unix` (a
            // parsed timestamp), not the raw `Last-Modified` header text,
            // so a conditional re-fetch after a restart relies on the
            // (always-present-when-the-server-sends-one) ETag alone.
            const last_modified: ?[]const u8 = null;
            try prev_by_name.put(name, .{
                .row = row,
                .etag = etag,
                .last_modified = last_modified,
                .ecos = pm.ecos[row.eco_first..][0..row.eco_count],
                .shards = pm.shards[row.shard_first..][0..row.shard_count],
            });
        }
    }

    const claimed = try publish.claimGeneration(io, db_dir, (if (prev_current) |c| c.generation else 0) + 1);
    var claim_ok = true;
    errdefer if (claim_ok) {
        claimed.building.unlock(io);
        claimed.building.close(io);
        claimed.dir.close(io);
    };

    var cache_dir = try db_dir.createDirPathOpen(io, "cache", .{});
    defer cache_dir.close(io);

    std.debug.print("DEBUG: before S1/S2\n", .{});
    // S1 + S2: one task per base ecosystem.
    const t_fetch_start = Io.Clock.awake.now(io);
    const slots = try wgpa.alloc(EcoSlot, opts.ecosystems.len);
    defer wgpa.free(slots);
    for (slots, opts.ecosystems) |*s, name| s.* = .{ .arena = .init(std.heap.smp_allocator), .name = name };
    defer for (slots) |*s| s.arena.deinit();

    {
        var group: Io.Group = .init;
        for (slots, opts.ecosystems) |*s, name| {
            spawn(&group, io, ecosystemTask, .{ io, std.heap.smp_allocator, opts.base_url, cache_dir, prev_by_name.get(name), s });
        }
        try group.await(io);
    }
    timings.fetch_ns = elapsedNs(io, t_fetch_start);
    timings.ecosystem_tasks = slots.len;

    std.debug.print("DEBUG: after S1/S2, before S3\n", .{});
    // S3: assign global eco ids + plan shards (parent, serial).
    const t_plan_start = Io.Clock.awake.now(io);
    const EcoPlan = struct {
        base_eco_id: u16,
        name: []const u8,
        eco_table: []shard_writer.EcoEntry,
        plans: []shard_writer.ShardPlan,
    };
    var eco_plans = try wgpa.alloc(?EcoPlan, slots.len);
    defer wgpa.free(eco_plans);
    @memset(eco_plans, null);
    var next_eco_id: u16 = blk: {
        var max_id: u32 = 0;
        var it = prev_by_name.valueIterator();
        while (it.next()) |pe| for (pe.ecos) |e| {
            max_id = @max(max_id, @as(u32, e.eco_id) + 1);
        };
        break :blk @intCast(max_id);
    };

    var total_shard_tasks: usize = 0;
    for (slots, 0..) |*s, i| {
        if (s.err != null or s.carry_forward != null) continue;
        const eco_result = try shard_writer.buildEcoTable(wgpa, @intCast(i), s.records, next_eco_id);
        next_eco_id = eco_result.next_eco_id;
        const plans = try shard_writer.planShards(wgpa, s.records, .{ .shard_bytes = opts.shard_bytes, .cpu_count = opts.parallel });
        eco_plans[i] = .{ .base_eco_id = @intCast(i), .name = s.name, .eco_table = eco_result.entries, .plans = plans };
        total_shard_tasks += plans.len;
    }

    std.debug.print("DEBUG: after S3, before S4\n", .{});
    // S4: one task per shard, across every changed ecosystem.
    const t_shard_start = Io.Clock.awake.now(io);
    var shard_slots = try wgpa.alloc(ShardSlot, total_shard_tasks);
    defer wgpa.free(shard_slots);
    for (shard_slots) |*sl| sl.* = .{ .arena = .init(std.heap.smp_allocator) };
    defer for (shard_slots) |*sl| sl.arena.deinit();

    // Deviation note: the within-rebuild hard-link dedup
    // (`shard_writer.WriteShardOptions.previous`, design.md §7.2 case 2 —
    // a rebuilt shard that comes out byte-identical to the previous
    // generation's) is not wired up at this orchestration level; every
    // changed ecosystem's shards are always written fresh. This only
    // costs a few redundant bytes on an unchanged-but-rebuilt shard (rare:
    // most unchanged ecosystems never reach S2 at all, since S1 already
    // detected them as unchanged via `fetch.Outcome.not_modified` and
    // carries the whole ecosystem forward without rebuilding anything —
    // see the `carry_forward` branch below); it never affects correctness.
    var eco_dirs = try wgpa.alloc(?Io.Dir, slots.len);
    defer wgpa.free(eco_dirs);
    @memset(eco_dirs, null);
    defer for (eco_dirs) |d| if (d) |dd| dd.close(io);

    {
        var group: Io.Group = .init;
        var slot_idx: usize = 0;
        for (slots, 0..) |*s, i| {
            const plan = eco_plans[i] orelse continue;
            var slug_buf: [names.max_name_len]u8 = undefined;
            const slug = ecoSlug(&slug_buf, s.name);
            const eco_dir = try claimed.dir.createDirPathOpen(io, slug, .{});
            eco_dirs[i] = eco_dir;

            for (plan.plans, 0..) |sp, shard_index| {
                var file_name_buf: [shard_file_name_len]u8 = undefined;
                const file_name = shardFileName(&file_name_buf, @intCast(shard_index));

                const shard_opts: shard_writer.WriteShardOptions = .{
                    .gpa = std.heap.smp_allocator,
                    .io = io,
                    .dir = eco_dir,
                    .file_name = try wgpa.dupe(u8, file_name),
                    .base_eco_id = plan.base_eco_id,
                    .shard_index = @intCast(shard_index),
                    .plan = sp,
                    .records = s.records,
                    .eco_table = plan.eco_table,
                    .default_scheme = partition.nativeSchemeForBase(s.name),
                    .name_norm = @bitCast(names.normFor(s.name)),
                    .built_generation = claimed.generation,
                    .built_unix_ns = nowNs(io),
                    .upstream_zip_blake3 = if (s.fetch_result) |fr| fr.blake3 else [_]u8{0} ** 32,
                };
                spawn(&group, io, shardTask, .{ shard_opts, &shard_slots[slot_idx] });
                slot_idx += 1;
            }
        }
        try group.await(io);
    }
    timings.shard_build_ns = elapsedNs(io, t_shard_start);
    timings.shard_tasks = total_shard_tasks;
    timings.partition_ns = elapsedNs(io, t_fetch_start) -| timings.fetch_ns -| timings.shard_build_ns;

    std.debug.print("DEBUG: after S4, before assemble\n", .{});
    // Assemble BASE_ECO/ECO/SHARD inputs and hard-link carried-forward
    // ecosystems' previous shards into the new generation (design.md
    // §7.2 case 1/3).
    var bases: std.ArrayList(publish.BaseEcoInput) = .empty;
    defer bases.deinit(wgpa);
    var outcomes: std.ArrayList(EcosystemOutcome) = .empty;
    defer outcomes.deinit(wgpa);
    var any_failed = false;
    var shard_cursor: usize = 0;

    for (slots, 0..) |*s, i| {
        if (s.carry_forward) |pe| {
            const status: format.BaseEcoStatus = if (s.carry_forward_after_failure) .carried_forward_after_failure else .carried_forward;
            if (s.carry_forward_after_failure) any_failed = true;

            var slug_buf: [names.max_name_len]u8 = undefined;
            const slug = ecoSlug(&slug_buf, s.name);
            const eco_dir = try claimed.dir.createDirPathOpen(io, slug, .{});
            defer @constCast(&eco_dir).close(io);
            if (prev_current) |cur| {
                var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
                var prev_gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, cur.generation), .{});
                defer prev_gen_dir.close(io);
                var prev_eco_dir = try prev_gen_dir.openDir(io, slug, .{});
                defer prev_eco_dir.close(io);
                for (pe.shards) |srow| {
                    var fbuf: [shard_file_name_len]u8 = undefined;
                    const fname = shardFileName(&fbuf, srow.shard_index);
                    try prev_eco_dir.hardLink(fname, eco_dir, fname, io, .{});
                }
            }

            const eco_inputs = try wgpa.alloc(publish.EcoInput, pe.ecos.len);
            for (pe.ecos, eco_inputs) |er, *out| {
                out.* = .{ .name = try prev_manifest.?.name(er.name_off), .eco_id = er.eco_id, .scheme = try scheme_mod.fromByte(er.scheme), .advisory_count = er.advisory_count };
            }

            try bases.append(wgpa, .{
                .name = s.name,
                .default_scheme = try scheme_mod.fromByte(pe.row.default_scheme),
                .name_norm = pe.row.name_norm,
                .status = status,
                .upstream_last_modified_unix = pe.row.upstream_last_modified_unix,
                .upstream_zip_len = pe.row.upstream_zip_len,
                .built_generation = pe.row.built_generation,
                .built_unix_ns = pe.row.built_unix_ns,
                .upstream_zip_blake3 = pe.row.upstream_zip_blake3,
                .upstream_url = if (pe.row.upstream_url_off != format.absent_offset) try prev_manifest.?.name(pe.row.upstream_url_off) else null,
                .upstream_etag = pe.etag,
                .zip_entry_count = pe.row.zip_entry_count,
                .dropped_git_ranges = pe.row.dropped_git_ranges,
                .raw_fallback_rows = pe.row.raw_fallback_rows,
                .ecos = eco_inputs,
                .shards = pe.shards,
            });
            try outcomes.append(wgpa, .{ .name = s.name, .status = status, .shard_count = @intCast(pe.shards.len), .advisory_count = pe.row.advisory_count });
            continue;
        }

        if (s.err) |err| {
            any_failed = true;
            try outcomes.append(wgpa, .{ .name = s.name, .status = .carried_forward_after_failure, .shard_count = 0, .advisory_count = 0, .err_name = @errorName(err) });
            continue;
        }

        const plan = eco_plans[i].?;
        const n_shards = plan.plans.len;
        var shard_rows = try wgpa.alloc(format.ShardRow, n_shards);
        var task_failed = false;
        var total_adv: u32 = 0;
        for (0..n_shards) |k| {
            const sl = &shard_slots[shard_cursor + k];
            if (sl.err) |_| {
                task_failed = true;
                continue;
            }
            shard_rows[k] = sl.row;
            total_adv += sl.row.advisory_count;
        }
        shard_cursor += n_shards;

        if (task_failed) {
            any_failed = true;
            try outcomes.append(wgpa, .{ .name = s.name, .status = .carried_forward_after_failure, .shard_count = 0, .advisory_count = 0, .err_name = "ShardBuildFailed" });
            continue;
        }

        const eco_inputs = try wgpa.alloc(publish.EcoInput, plan.eco_table.len);
        for (plan.eco_table, eco_inputs) |e, *out| {
            out.* = .{ .name = e.name, .eco_id = e.eco_id, .scheme = e.scheme, .advisory_count = e.advisory_count };
        }

        const dl = s.fetch_result.?;
        try bases.append(wgpa, .{
            .name = s.name,
            .default_scheme = partition.nativeSchemeForBase(s.name),
            .name_norm = @bitCast(names.normFor(s.name)),
            .status = .fresh,
            .upstream_last_modified_unix = @intCast(dl.last_modified_unix orelse 0),
            .upstream_zip_len = dl.len,
            .built_generation = claimed.generation,
            .built_unix_ns = nowNs(io),
            .upstream_zip_blake3 = dl.blake3,
            .upstream_url = null,
            .upstream_etag = dl.etag,
            .zip_entry_count = 0,
            .dropped_git_ranges = s.stats.dropped_git_ranges,
            .raw_fallback_rows = s.stats.raw_fallback_rows,
            .ecos = eco_inputs,
            .shards = shard_rows,
        });
        try outcomes.append(wgpa, .{ .name = s.name, .status = .fresh, .shard_count = @intCast(n_shards), .advisory_count = total_adv });
    }

    std.debug.print("DEBUG: before buildManifestBytes\n", .{});
    const manifest_bytes = try publish.buildManifestBytes(wgpa, .{
        .generation = claimed.generation,
        .previous_generation = if (prev_current) |c| c.generation else 0,
        .built_unix_ns = nowNs(io),
        .bases = bases.items,
    });
    defer wgpa.free(manifest_bytes);

    const t_publish_start = Io.Clock.awake.now(io);
    std.debug.print("DEBUG: before publish.publish\n", .{});
    claim_ok = false; // `publish` consumes/releases `claimed.building` itself from here
    try publish.publish(io, db_dir, claimed, manifest_bytes);
    std.debug.print("DEBUG: before gc\n", .{});
    try publish.gc(wgpa, io, db_dir, .{ .grace_ns = opts.gc_grace_ns });
    timings.publish_ns = elapsedNs(io, t_publish_start);

    return .{
        .generation = claimed.generation,
        .outcomes = try gpa.dupe(EcosystemOutcome, outcomes.items),
        .any_failed = any_failed,
        .timings = if (opts.timings) blk: {
            timings.fetch_ns = elapsedNs(io, t_fetch_start) -| (timings.shard_build_ns);
            _ = t_plan_start;
            _ = t_total_start;
            break :blk timings;
        } else null,
    };
}

// --- tests ---------------------------------------------------------------
//
// Fixture corpus: `testdata/osv-corpus/<Eco>/*.json` (design.md §11 item 4;
// tasks.md T025), covering a simple fixed range, multiple introduced/fixed
// pairs, `last_affected`, `versions[]` enumeration, a withdrawn advisory,
// a GIT range and a multi-ecosystem advisory (see testdata/README.md's
// "OSV advisory corpus" section). Packaged here into fake `all.zip`
// archives via `zipcd.buildZip` and served from a loopback
// `std.http.Server`, routed by path (`/<Eco>/all.zip`) so several
// ecosystems' concurrent fetch tasks can be served in any arrival order —
// unlike `fetch.zig`'s/`osv.zig`'s single-endpoint scripted-sequence
// server, this one is a stateless per-request table lookup, so it composes
// correctly across any number of `runUpdate` calls (idempotency, retries,
// crash-recovery re-runs) without tracking "which round" a request belongs
// to.

const testing = std.testing;
const net = Io.net;

const debian_names = [_][]const u8{ "DSA-1234-1.json", "DSA-9999-1.json", "GHSA-multi-eco.json" };
const alpine_names = [_][]const u8{ "GHSA-multi-eco.json", "GHSA-alpine-multi.json", "GHSA-alpine-last.json" };

/// Reads `testdata/osv-corpus/<eco_dir>/<name>` for each of `names_`
/// (relative to the project root, the convention this codebase's other
/// fixture-reading tests already use — e.g. `lang/npm.zig`'s
/// `readFixture`, `version/apk.zig`'s vendored vectors — rather than
/// `@embedFile`, which cannot reach outside `src/`'s module root) and
/// packages them into a fake `all.zip` via `zipcd.buildZip`.
fn buildEcoZip(gpa: std.mem.Allocator, io: Io, eco_dir: []const u8, names_: []const []const u8) ![]u8 {
    const entries = try gpa.alloc(zipcd.ZipEntrySource, names_.len);
    defer gpa.free(entries);
    var path_buf: [256]u8 = undefined;
    for (entries, names_) |*e, n| {
        const path = try std.fmt.bufPrint(&path_buf, "testdata/osv-corpus/{s}/{s}", .{ eco_dir, n });
        e.* = .{ .name = n, .data = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) };
    }
    return zipcd.buildZip(gpa, entries);
}

const RouteResponse = struct {
    path: []const u8,
    zip: []const u8,
    etag: []const u8,
};

const ServerSlot = struct {
    err: ?anyerror = null,
};

/// Fails (via `not_found`) any request for an ecosystem not in `routes`,
/// matching how a real `db update --ecosystems` scope that omits an
/// ecosystem would never even request its URL — this server only needs to
/// answer for the ecosystems a given test actually configured.
fn serveRouted(io: Io, server: *net.Server, routes: []const RouteResponse, fail_paths: []const []const u8, total_requests: usize, slot: *ServerSlot) void {
    var served: usize = 0;
    while (served < total_requests) : (served += 1) {
        serveOneRouted(io, server, routes, fail_paths) catch |err| {
            slot.err = err;
            return;
        };
    }
}

fn serveOneRouted(io: Io, server: *net.Server, routes: []const RouteResponse, fail_paths: []const []const u8) !void {
    var stream = try server.accept(io);
    defer stream.close(io);

    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);

    var request = try http_server.receiveHead();

    for (fail_paths) |p| {
        if (std.mem.eql(u8, request.head.target, p)) {
            try request.respond("", .{ .status = .internal_server_error });
            return;
        }
    }

    var if_none_match: ?[]const u8 = null;
    {
        var it = request.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "if-none-match")) if_none_match = h.value;
        }
    }

    for (routes) |r| {
        if (!std.mem.eql(u8, request.head.target, r.path)) continue;
        if (if_none_match) |inm| {
            if (std.mem.eql(u8, inm, r.etag)) {
                try request.respond("", .{ .status = .not_modified });
                return;
            }
        }
        try request.respond(r.zip, .{ .status = .ok, .extra_headers = &.{.{ .name = "ETag", .value = r.etag }} });
        return;
    }
    try request.respond("", .{ .status = .not_found });
}

const TestServer = struct {
    server: net.Server,
    group: Io.Group,
    slot: ServerSlot,
    base_url: []const u8,

    fn start(arena: std.mem.Allocator, io: Io) !TestServer {
        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        const base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});
        return .{ .server = server, .group = .init, .slot = .{}, .base_url = base_url };
    }

    fn serve(self: *TestServer, io: Io, routes: []const RouteResponse, fail_paths: []const []const u8, total_requests: usize) void {
        self.group.concurrent(io, serveRouted, .{ io, &self.server, routes, fail_paths, total_requests, &self.slot }) catch
            self.group.async(io, serveRouted, .{ io, &self.server, routes, fail_paths, total_requests, &self.slot });
    }

    fn finish(self: *TestServer, io: Io) !void {
        try self.group.await(io);
        self.server.deinit(io);
        if (self.slot.err) |err| return err;
    }
};

fn shardFileOf(io: Io, db_dir: Io.Dir, generation: u64, eco_name: []const u8, shard_index: u16) !Io.File.Stat {
    var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
    var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, generation), .{});
    defer gen_dir.close(io);
    var slug_buf: [names.max_name_len]u8 = undefined;
    var eco_dir = try gen_dir.openDir(io, ecoSlug(&slug_buf, eco_name), .{});
    defer eco_dir.close(io);
    var fbuf: [shard_file_name_len]u8 = undefined;
    return eco_dir.statFile(io, shardFileName(&fbuf, shard_index), .{});
}

test "runUpdate: idempotent second run carries every ecosystem forward via hard-link" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const alpine_zip = try buildEcoZip(arena, io, "Alpine", &alpine_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    };

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &routes, &.{}, 4); // 2 ecosystems x 2 runs

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result1.outcomes);
    try testing.expectEqual(@as(u64, 1), result1.generation);
    try testing.expect(!result1.any_failed);
    for (result1.outcomes) |o| try testing.expectEqual(format.BaseEcoStatus.fresh, o.status);

    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result2.outcomes);
    try testing.expectEqual(@as(u64, 2), result2.generation);
    try testing.expect(!result2.any_failed);
    for (result2.outcomes) |o| try testing.expectEqual(format.BaseEcoStatus.carried_forward, o.status);

    try srv.finish(io);

    // Every ecosystem's shard 0 in generation 2 is the *same inode* as
    // generation 1's — a hard-link, not a re-write (no re-download or
    // re-parse happened on the unchanged second run).
    const debian1 = try shardFileOf(io, db_dir, 1, "Debian", 0);
    const debian2 = try shardFileOf(io, db_dir, 2, "Debian", 0);
    try testing.expectEqual(debian1.inode, debian2.inode);
    const alpine1 = try shardFileOf(io, db_dir, 1, "Alpine", 0);
    const alpine2 = try shardFileOf(io, db_dir, 2, "Alpine", 0);
    try testing.expectEqual(alpine1.inode, alpine2.inode);
}

test "runUpdate: a failing ecosystem keeps its previous shards, exit reflects the partial failure" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const alpine_zip = try buildEcoZip(arena, io, "Alpine", &alpine_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    };

    var srv = try TestServer.start(arena, io);
    // Round 1: both succeed (2 requests). Round 2: Alpine fails every
    // request the retrying fetch makes (3 attempts, `fetch.zig`'s own
    // `max_attempts`), Debian succeeds once (304).
    srv.serve(io, &routes, &.{"/Alpine/all.zip"}, 2 + 1 + 3);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result1.outcomes);
    try testing.expect(!result1.any_failed);

    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result2.outcomes);
    try srv.finish(io);

    try testing.expect(result2.any_failed);
    for (result2.outcomes) |o| {
        if (std.mem.eql(u8, o.name, "Alpine")) {
            try testing.expectEqual(format.BaseEcoStatus.carried_forward_after_failure, o.status);
        } else {
            try testing.expectEqual(format.BaseEcoStatus.carried_forward, o.status);
        }
    }

    // Alpine's shard from generation 1 is still there (carried forward),
    // hard-linked, not lost.
    const alpine1 = try shardFileOf(io, db_dir, 1, "Alpine", 0);
    const alpine2 = try shardFileOf(io, db_dir, 2, "Alpine", 0);
    try testing.expectEqual(alpine1.inode, alpine2.inode);
}

test "runUpdate: crash injection at the publish step leaves the previous generation intact, next update recovers" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
    };

    var srv = try TestServer.start(arena, io);
    // 3 runUpdate calls total: initial build, the faulting attempt, the
    // recovery run — each makes exactly one request (304 after the first).
    srv.serve(io, &routes, &.{}, 3);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result1.outcomes);

    publish.fault_point = .before_current_replace;
    const faulted = runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    publish.fault_point = null;
    try testing.expectError(error.InjectedFault, faulted);

    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(result1.generation, current.generation);

    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result3.outcomes);
    try srv.finish(io);

    try testing.expect(result3.generation > result1.generation);
    const current3 = try current_mod.read(io, db_dir);
    try testing.expectEqual(result3.generation, current3.generation);
}
