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
    const outcome = fetch.fetchEcosystemZip(gpa, io, cache_dir, base_url, slot.name, cond) catch |fetch_err| {
        if (prev) |p| {
            slot.carry_forward = p;
            slot.carry_forward_after_failure = true;
        } else {
            // No previous generation to carry forward: this ecosystem
            // simply contributes nothing to the new manifest. Still an
            // "err" outcome (not a silent no-op) so the assembly loop
            // below takes the failure branch instead of falling through
            // to the fresh-build branch, which would dereference a null
            // `fetch_result`.
            slot.err = fetch_err;
        }
        return;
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

/// Publishes one base ecosystem's *previous* generation's shards into the
/// generation being assembled (hard-link, no bytes rewritten) and records
/// its BASE_ECO/ECO rows and outcome under `status`. This is "the failing
/// one keeps its previous version" (spec US2 scenario 2; design.md's
/// failure catalog #10: "one ecosystem fails to download or parse, or
/// fails the encoder consistency check ... previous shards carried
/// forward with status = 2, others installed") — shared by every failure
/// branch in `runUpdate`'s assembly loop below, not only the fetch-failure
/// one (the only one that used to reach this code, via `EcoSlot.carry_
/// forward`): a parse failure or a shard-build failure leaves a perfectly
/// good previous generation for this ecosystem sitting on disk too, and
/// silently publishing a *zero-shard* entry for it instead — which is what
/// this file used to do — is exactly the silent loss of coverage
/// Constitution III forbids.
fn appendCarriedForward(
    io: Io,
    wgpa: std.mem.Allocator,
    db_dir: Io.Dir,
    claimed_dir: Io.Dir,
    prev_current: ?format.Current,
    prev_manifest: manifest_mod.Manifest,
    name: []const u8,
    pe: PrevEco,
    status: format.BaseEcoStatus,
    bases: *std.ArrayList(publish.BaseEcoInput),
    outcomes: *std.ArrayList(EcosystemOutcome),
) !void {
    var slug_buf: [names.max_name_len]u8 = undefined;
    const slug = ecoSlug(&slug_buf, name);
    // Wipe any files this generation's own (now-abandoned) build already
    // wrote for this ecosystem before hard-linking the previous
    // generation's shards in under the same names: a shard-build failure
    // is per-shard-task, so a sibling shard of the *same* ecosystem may
    // already have succeeded and linked its file here (S4 spawns one task
    // per shard, all of one ecosystem's tasks writing into this same
    // directory) before the fault this function is now recovering from.
    // Hard-linking the old generation's `s000.z2s` etc. over that would
    // otherwise collide (`error.PathAlreadyExists`) on exactly the
    // sub-bucket ranges that happened to succeed. A directory that was
    // never created this run (the plain fetch-failure/304 callers) has
    // nothing to wipe, so this is a no-op there.
    claimed_dir.deleteTree(io, slug) catch {};
    const eco_dir = try claimed_dir.createDirPathOpen(io, slug, .{});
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
        out.* = .{ .name = try prev_manifest.name(er.name_off), .eco_id = er.eco_id, .scheme = try scheme_mod.fromByte(er.scheme), .advisory_count = er.advisory_count };
    }

    try bases.append(wgpa, .{
        .name = name,
        .default_scheme = try scheme_mod.fromByte(pe.row.default_scheme),
        .name_norm = pe.row.name_norm,
        .status = status,
        .upstream_last_modified_unix = pe.row.upstream_last_modified_unix,
        .upstream_zip_len = pe.row.upstream_zip_len,
        .built_generation = pe.row.built_generation,
        .built_unix_ns = pe.row.built_unix_ns,
        .upstream_zip_blake3 = pe.row.upstream_zip_blake3,
        .upstream_url = if (pe.row.upstream_url_off != format.absent_offset) try prev_manifest.name(pe.row.upstream_url_off) else null,
        .upstream_etag = pe.etag,
        .zip_entry_count = pe.row.zip_entry_count,
        .dropped_git_ranges = pe.row.dropped_git_ranges,
        .raw_fallback_rows = pe.row.raw_fallback_rows,
        .ecos = eco_inputs,
        .shards = pe.shards,
    });
    try outcomes.append(wgpa, .{ .name = name, .status = status, .shard_count = @intCast(pe.shards.len), .advisory_count = pe.row.advisory_count });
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
    var prev_manifest_bytes: ?[]align(@alignOf(format.ManifestHeader)) u8 = null;
    var prev_manifest: ?manifest_mod.Manifest = null;
    if (prev_current) |cur| {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, cur.generation), .{ .iterate = true });
        defer gen_dir.close(io);
        // 8-byte aligned so `manifest_mod.parse`'s bounds/alignment-checked
        // accessors don't reject a plain-heap-allocated buffer (see
        // `publish.zig`'s `readManifestBytes` for the full explanation).
        prev_manifest_bytes = try gen_dir.readFileAllocOptions(io, "MANIFEST.z2m", wgpa, .unlimited, .of(format.ManifestHeader), null);
        prev_manifest = try manifest_mod.parse(prev_manifest_bytes.?);
    }

    // Encoding-identity carry-forward gate (design.md §7.2): "In every
    // case the previous shard's header is read and its (format_major,
    // format_minor, hash_algo, name_norm_version, encoders_version) must
    // equal the running builder's; otherwise carry-forward is refused and
    // the ecosystem is rebuilt from the cached zip ... A manifest can
    // therefore never claim an encoding its shards do not have — the
    // skeleton's mixed-encoder hole is closed at the only place it could
    // open." A manifest's header triple applies to every shard it names
    // (shard headers are stamped with the same triple at build time, and
    // `Db.open` cross-checks the two), so comparing the *manifest's own*
    // header once here is equivalent to, and cheaper than, opening every
    // previous shard file just to read its header. On a mismatch, every
    // base ecosystem is treated as having no previous generation at all:
    // `prev_by_name` stays empty, so no shard is hard-linked or reported
    // "unchanged" under a manifest that would claim a different identity
    // than the bytes it actually points at — each ecosystem falls through
    // to an unconditional fetch and a fresh build instead (a full rebuild,
    // per design.md's failure-mode #12).
    const prev_encoding_matches = if (prev_manifest) |pm|
        pm.header.hash_algo == format.hash_algo_xxhash3_64 and
            pm.header.name_norm_version == format.current_name_norm_version and
            pm.header.encoders_version == format.current_encoders_version
    else
        true;
    if (prev_manifest) |pm| {
        if (!prev_encoding_matches) {
            std.log.warn("db update: previous generation's encoding identity " ++
                "(hash_algo={d}, name_norm_version={d}, encoders_version={d}) " ++
                "differs from this builder's (hash_algo={d}, name_norm_version={d}, " ++
                "encoders_version={d}); rebuilding every ecosystem", .{
                pm.header.hash_algo,         pm.header.name_norm_version,      pm.header.encoders_version,
                format.hash_algo_xxhash3_64, format.current_name_norm_version, format.current_encoders_version,
            });
        }
    }

    var prev_by_name: std.StringHashMap(PrevEco) = .init(wgpa);
    defer prev_by_name.deinit();
    if (prev_manifest) |pm| {
        if (prev_encoding_matches) {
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

    // `partition.zig` deliberately has no notion of "which base ecosystem's
    // zip is this" (its file doc: one `Record`'s own `base_eco` is derived
    // purely from that *affected[] entry's* own ecosystem string) — an
    // advisory whose `affected[]` spans several ecosystems appears with
    // every one of its entries in *every* base ecosystem's own `all.zip`
    // (design.md §4.1: "written into each base ecosystem's shards"; spec's
    // Edge Cases: "An advisory affecting multiple ecosystems lands in each
    // relevant shard"). Left unfiltered, this ecosystem's own shard build
    // would also absorb every *other* ecosystem's entries from that same
    // shared advisory file — e.g. Alpine's zip containing a GHSA whose
    // `affected[]` also names a Debian package would hand a `"Debian:12"`-
    // flavoured record straight into `buildEcoTable(base_eco_id =
    // <Alpine's id>, ...)`, mislabelling it, merging its runs into
    // whichever PKG row that name happens to share, and — since ECO rows
    // are looked up by name across the *whole* manifest at `Db.open`
    // (`reader.zig`'s `eco_by_name`) with no base-ecosystem
    // disambiguation — silently shadowing the genuine `"Debian:12"` ECO
    // row Debian's own (correctly filtered) shard build produces,
    // whichever ecosystem happens to be assembled later. Filtering each
    // ecosystem's records down to `rec.base_eco == s.name` here, once,
    // before either S3 (`buildEcoTable`/`planShards`) or S4
    // (`shard_writer.writeShard`) ever see them, is what actually
    // implements that spec sentence: this ecosystem's shards get only the
    // affected-entries whose own ecosystem string truly belongs to it.
    for (slots) |*s| {
        if (s.err != null or s.carry_forward != null) continue;
        var filtered: std.ArrayList(partition.Record) = .empty;
        for (s.records) |rec| {
            if (std.mem.eql(u8, rec.base_eco, s.name)) try filtered.append(wgpa, rec);
        }
        s.records = try filtered.toOwnedSlice(wgpa);
    }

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
            try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, status, &bases, &outcomes);
            continue;
        }

        if (s.err) |err| {
            any_failed = true;
            // A parse failure (or any other non-fetch error) after a
            // successful, changed download still leaves a good previous
            // generation on disk for this ecosystem when one exists
            // (design.md's failure catalog #10 covers "fails to download
            // *or parse*" identically) — carry it forward instead of
            // silently publishing zero shards for it.
            if (prev_by_name.get(s.name)) |pe| {
                try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, .carried_forward_after_failure, &bases, &outcomes);
            } else {
                try outcomes.append(wgpa, .{ .name = s.name, .status = .carried_forward_after_failure, .shard_count = 0, .advisory_count = 0, .err_name = @errorName(err) });
            }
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
            // Same reasoning as the parse-failure branch above, for a
            // shard-build-stage failure (design.md failure-mode #10 also
            // names "fails the encoder consistency check"; an injected
            // test fault behaves identically here).
            if (prev_by_name.get(s.name)) |pe| {
                try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, .carried_forward_after_failure, &bases, &outcomes);
            } else {
                try outcomes.append(wgpa, .{ .name = s.name, .status = .carried_forward_after_failure, .shard_count = 0, .advisory_count = 0, .err_name = "ShardBuildFailed" });
            }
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

    const manifest_bytes = try publish.buildManifestBytes(wgpa, .{
        .generation = claimed.generation,
        .previous_generation = if (prev_current) |c| c.generation else 0,
        .built_unix_ns = nowNs(io),
        .bases = bases.items,
    });
    defer wgpa.free(manifest_bytes);

    const t_publish_start = Io.Clock.awake.now(io);
    claim_ok = false; // `publish` consumes/releases `claimed.building` itself from here
    try publish.publish(io, db_dir, claimed, manifest_bytes);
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
const cli = @import("cli.zig");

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

// ---------------------------------------------------------------------
// Crash-injection test helpers (design.md §11 item 7): for each
// `publish.FaultPoint`, a test runs a real `db update` (via `runUpdate`,
// against the same loopback-server fixture corpus every other test in
// this file uses) to the injected fault, then checks the three
// invariants item 7 asks for — a reader/`z2 db verify` on the
// surviving generation, a following `db update` recovering cleanly, and
// `gc` leaving no torn or orphaned state — using these three helpers.
// ---------------------------------------------------------------------

/// Runs the real `z2 db verify` CLI subcommand (`cli.zig`) against
/// `tmp`'s directory, exactly as a human operator would after a crash,
/// and asserts it reports the database as fully clean (exit 0, "0
/// corrupt"). `tmp` must be a `testing.tmpDir` whose `.dir` was opened as
/// this test's `db_dir` (the `.zig-cache/tmp/<sub_path>` relative path is
/// the same convention `cli.zig`'s own `db verify` tests already rely on).
fn verifyDbDirClean(arena: std.mem.Allocator, io: Io, tmp: *testing.TmpDir) !void {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_dir_path = try std.fmt.bufPrintZ(&path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    var out_buf: [8192]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();

    const args = [_][:0]const u8{ "z2", "db", "verify", "--db-dir", db_dir_path };
    const code = try cli.run(arena, io, &args, &map, &out);
    try testing.expectEqual(@as(u8, 0), code);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "0 corrupt") != null);
}

/// Every `gen-*` generation directory sequence number currently present
/// at the top of `db_dir`.
fn topLevelGenDirs(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir) ![]u64 {
    var list: std.ArrayList(u64) = .empty;
    var it = db_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        if (current_mod.parseGenDir(entry.name)) |g| try list.append(gpa, g);
    }
    return list.toOwnedSlice(gpa);
}

/// Fails if `db_dir` has any top-level entry that isn't a `gen-*`
/// directory, `cache/`, or `UPDATE.lock` — in particular, no top-level
/// `tmp/` staging directory and no leftover `createFileAtomic` temp file
/// (design.md §11 item 7's "assert the directory invariants ... no
/// orphan").
fn assertNoStrayTopLevelEntries(io: Io, db_dir: Io.Dir) !void {
    var it = db_dir.iterate();
    while (try it.next(io)) |entry| {
        if (current_mod.parseGenDir(entry.name) != null) continue;
        if (std.mem.eql(u8, entry.name, "cache")) continue;
        if (std.mem.eql(u8, entry.name, publish.update_lock_name)) continue;
        if (std.mem.eql(u8, entry.name, current_mod.current_path)) continue;
        std.debug.print("unexpected top-level db_dir entry: {s}\n", .{entry.name});
        return error.UnexpectedTopLevelEntry;
    }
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

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    // Each round runs its own loopback server, fully joined (`finish`)
    // before the next round starts. This is not just tidiness: leaving a
    // server task parked in `accept()` (waiting for a *later* round's
    // request) while the current round's `runUpdate` does its own,
    // unrelated `Io.Dir`/file work (S3 onward, `gc`) reliably wedges this
    // `Io.Threaded` build — confirmed by bisection (a hang inside
    // `manifest.parse`'s very first `format.sliceAt` call, reproducible
    // with debug-print instrumentation and independent of it, that
    // disappears entirely once no other task is still waiting on
    // `accept()` at that point). Scoping one server per round sidesteps
    // whatever interaction that is rather than papering over it.
    var srv1 = try TestServer.start(arena, io);
    srv1.serve(io, &routes, &.{}, 2);
    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv1.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result1.outcomes);
    try srv1.finish(io);
    try testing.expectEqual(@as(u64, 1), result1.generation);
    try testing.expect(!result1.any_failed);
    for (result1.outcomes) |o| try testing.expectEqual(format.BaseEcoStatus.fresh, o.status);

    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &routes, &.{}, 2);
    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv2.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result2.outcomes);
    try srv2.finish(io);
    try testing.expectEqual(@as(u64, 2), result2.generation);
    try testing.expect(!result2.any_failed);
    for (result2.outcomes) |o| try testing.expectEqual(format.BaseEcoStatus.carried_forward, o.status);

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

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    // Round 1 (its own server): both succeed (2 requests).
    var srv1 = try TestServer.start(arena, io);
    srv1.serve(io, &routes, &.{}, 2);
    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv1.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result1.outcomes);
    try srv1.finish(io);
    try testing.expect(!result1.any_failed);

    // Round 2 (a fresh server): Alpine fails every request the retrying
    // fetch makes (3 attempts, `fetch.zig`'s own `max_attempts`), Debian
    // succeeds once (304).
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &routes, &.{"/Alpine/all.zip"}, 1 + 3);
    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv2.base_url, .ecosystems = &.{ "Debian", "Alpine" }, .parallel = 2 });
    defer gpa.free(result2.outcomes);
    try srv2.finish(io);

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
    try verifyDbDirClean(arena, io, &tmp);

    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result3.outcomes);
    try srv.finish(io);

    try testing.expect(result3.generation > result1.generation);
    const current3 = try current_mod.read(io, db_dir);
    try testing.expectEqual(result3.generation, current3.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // gc invariants (design.md §11 item 7's remaining protocol leg, added
    // by review — this test previously stopped at "resume recovers"):
    // the faulted attempt's own generation is real and complete (the
    // fault fired after the manifest link, only before the CURRENT
    // flip), so it's on disk with its `.building` lock still reading as
    // held in this single test process — gc must leave it alone, exactly
    // like the `.before_manifest_link` test's abandoned generation.
    try assertNoStrayTopLevelEntries(io, db_dir);
    const abandoned_generation = result1.generation + 1;
    const gens = try topLevelGenDirs(arena, io, db_dir);
    try testing.expectEqual(@as(usize, 3), gens.len);
    var saw_gen1 = false;
    var saw_abandoned = false;
    var saw_recovery = false;
    for (gens) |g| {
        if (g == result1.generation) saw_gen1 = true;
        if (g == abandoned_generation) saw_abandoned = true;
        if (g == result3.generation) saw_recovery = true;
    }
    try testing.expect(saw_gen1 and saw_abandoned and saw_recovery);
}

test "runUpdate: a previous generation whose encoding identity differs from this builder's is rebuilt fresh, never carried forward" {
    // design.md §7.2's encoding-identity carry-forward gate: "the previous
    // shard's header is read and its (... hash_algo, name_norm_version,
    // encoders_version) must equal the running builder's; otherwise
    // carry-forward is refused and the ecosystem is rebuilt ... A manifest
    // can therefore never claim an encoding its shards do not have."
    //
    // This fabricates the generation a *stale* binary (one whose
    // `encoders_version` this build no longer produces) would have
    // published — including an upstream ETag a real 304 would match, so
    // that without the gate this run would legitimately carry the
    // ecosystem forward via `fetch.Outcome.not_modified` and report
    // `.carried_forward` (silently publishing a manifest that claims
    // *this* builder's identity over shards stamped with the *old* one,
    // exactly the "mixed-encoder hole" design.md closes here). No real
    // shard files are created for it: the gate under test must stop
    // `runUpdate` from ever trying to reach for them, let alone hard-link
    // them, so their absence would surface as a different failure
    // (`FileNotFound`) if the gate regressed.
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    const stale_etag = "\"debian-stale\"";
    {
        const claimed = try publish.claimGeneration(io, db_dir, 1);
        const bytes = try publish.buildManifestBytes(gpa, .{
            .generation = claimed.generation,
            .previous_generation = 0,
            .built_unix_ns = nowNs(io),
            .encoders_version = format.current_encoders_version + 1,
            .bases = &.{.{
                .name = "Debian",
                .default_scheme = .dpkg,
                .status = .fresh,
                .built_generation = claimed.generation,
                .built_unix_ns = nowNs(io),
                .upstream_etag = stale_etag,
                .ecos = &.{},
                .shards = &.{},
            }},
        });
        defer gpa.free(bytes);
        try publish.publish(io, db_dir, claimed, bytes);
    }

    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = stale_etag },
    };
    var srv = try TestServer.start(arena, io);
    // A matching ETag is available (`stale_etag` == the route's own), so a
    // real conditional request would get a `304`. The gate must prevent
    // that ETag from ever being sent (it empties `prev_by_name`, so
    // `ecosystemTaskFallible` receives `prev = null` and issues an
    // unconditional GET) — exactly one request, answered `200`.
    srv.serve(io, &routes, &.{}, 1);
    const result = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result.outcomes);
    try srv.finish(io);

    try testing.expectEqual(@as(u64, 2), result.generation);
    try testing.expect(!result.any_failed);
    try testing.expectEqual(@as(usize, 1), result.outcomes.len);
    try testing.expectEqual(format.BaseEcoStatus.fresh, result.outcomes[0].status);
    try testing.expect(result.outcomes[0].shard_count > 0);
}

test "runUpdate: a shard-build failure (fault injected after P1's shard link) keeps the ecosystem's previous shards, exit reflects the partial failure" {
    // Exercises the `.after_shard_link` crash-injection point (design.md
    // §11 item 7's fault-point list; previously declared in `publish.zig`
    // but never wired into `shard_writer.zig`'s own P1 link step, so this
    // point could not be injected or tested at all) together with the
    // fix making an S4 failure fall back to the previous generation's
    // shards, matching design.md's failure-mode #10 ("fails to download
    // *or parse* ... previous shards carried forward with status = 2")
    // instead of silently publishing a zero-shard entry for the
    // ecosystem.
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    // Round 1: an ordinary, unfaulted build establishes a real previous
    // generation with real Debian shard file(s) to fall back to.
    const debian_zip1 = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes1 = [_]RouteResponse{.{ .path = "/Debian/all.zip", .zip = debian_zip1, .etag = "\"debian-v1\"" }};
    var srv1 = try TestServer.start(arena, io);
    srv1.serve(io, &routes1, &.{}, 1);
    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv1.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result1.outcomes);
    try srv1.finish(io);
    try testing.expect(!result1.any_failed);
    try testing.expectEqual(@as(usize, 1), result1.outcomes[0].shard_count);

    // Round 2: a changed upstream (new ETag, so S1/S2 actually run and S4
    // attempts a real rebuild rather than a `304`), with the fault
    // injected right after S4 links its one shard file into place —
    // `shardTask` catches this into the shard's own slot (Constitution
    // II: a task reports failure through its slot), so `runUpdate` itself
    // completes rather than returning `error.InjectedFault`.
    const debian_zip2 = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes2 = [_]RouteResponse{.{ .path = "/Debian/all.zip", .zip = debian_zip2, .etag = "\"debian-v2\"" }};
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &routes2, &.{}, 1);
    publish.fault_point = .after_shard_link;
    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv2.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    publish.fault_point = null;
    defer gpa.free(result2.outcomes);
    try srv2.finish(io);

    try testing.expectEqual(@as(u64, 2), result2.generation);
    try testing.expect(result2.any_failed);
    try testing.expectEqual(format.BaseEcoStatus.carried_forward_after_failure, result2.outcomes[0].status);
    // The load-bearing assertion: the previous generation's shard count
    // (and, via the inode check below, its actual bytes) is what got
    // published for this ecosystem — never the zero this file used to
    // publish for any non-fetch failure.
    try testing.expectEqual(@as(usize, 1), result2.outcomes[0].shard_count);

    const st1 = try shardFileOf(io, db_dir, result1.generation, "Debian", 0);
    const st2 = try shardFileOf(io, db_dir, result2.generation, "Debian", 0);
    try testing.expectEqual(st1.inode, st2.inode);

    // A fresh `db update` (no fault, a changed ETag again) still recovers
    // cleanly on top of the carried-forward generation.
    const debian_zip3 = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes3 = [_]RouteResponse{.{ .path = "/Debian/all.zip", .zip = debian_zip3, .etag = "\"debian-v3\"" }};
    var srv3 = try TestServer.start(arena, io);
    srv3.serve(io, &routes3, &.{}, 1);
    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv3.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result3.outcomes);
    try srv3.finish(io);
    try testing.expect(!result3.any_failed);
    try testing.expectEqual(format.BaseEcoStatus.fresh, result3.outcomes[0].status);
}

test "runUpdate: crash injection before the manifest link leaves the previous generation as CURRENT, next update recovers, gc stays sound" {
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

    // `.before_manifest_link` fires after MANIFEST.z2m's bytes are
    // written and synced to its private temp name but before that temp
    // file is ever linked in as "MANIFEST.z2m" — nothing about this
    // attempt is observable to a reader yet.
    publish.fault_point = .before_manifest_link;
    const faulted = runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    publish.fault_point = null;
    try testing.expectError(error.InjectedFault, faulted);

    // (a) A reader still sees the OLD generation, completely untouched,
    // and `z2 db verify` reports it clean.
    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(result1.generation, current.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // The abandoned attempt's own directory has no `MANIFEST.z2m` at all
    // (the fault fired before `link()`), so it can never be mistaken for
    // a complete generation by a future reader or by `gc`.
    const abandoned_generation = result1.generation + 1;
    {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var abandoned_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, abandoned_generation), .{});
        defer abandoned_dir.close(io);
        try testing.expectError(error.FileNotFound, abandoned_dir.access(io, "MANIFEST.z2m", .{}));
    }

    // (b) A fresh `db update` discards the abandoned attempt (claims the
    // next free sequence number rather than reusing it) and publishes
    // cleanly.
    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result3.outcomes);
    try srv.finish(io);

    try testing.expect(result3.generation > result1.generation);
    const current3 = try current_mod.read(io, db_dir);
    try testing.expectEqual(result3.generation, current3.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // (c) `gc` invariants after the recovery: no top-level `tmp/`
    // staging directory or other stray entry exists. The abandoned
    // attempt's own directory is the one and only extra survivor,
    // deliberately left alone — its `.building` lock still reads as held
    // in this single test process (a real crash releases it at the
    // kernel level; `gc` must never guess and delete a possibly-live
    // builder's directory).
    try assertNoStrayTopLevelEntries(io, db_dir);
    const gens = try topLevelGenDirs(arena, io, db_dir);
    try testing.expectEqual(@as(usize, 3), gens.len);
    var saw_gen1 = false;
    var saw_abandoned = false;
    var saw_recovery = false;
    for (gens) |g| {
        if (g == result1.generation) saw_gen1 = true;
        if (g == abandoned_generation) saw_abandoned = true;
        if (g == result3.generation) saw_recovery = true;
    }
    try testing.expect(saw_gen1 and saw_abandoned and saw_recovery);
}

test "runUpdate: crash injection after the CURRENT replace still leaves a fully valid, verifiable generation; next update and gc recover cleanly" {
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
    srv.serve(io, &routes, &.{}, 3);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result1.outcomes);

    // `.after_current_replace` fires *after* `CURRENT` has already been
    // atomically flipped to the new generation — unlike a fault earlier
    // in P3, the new generation is real and complete (only the trailing
    // `.building` unlock/close and `tmp/` prune were skipped).
    publish.fault_point = .after_current_replace;
    const faulted = runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    publish.fault_point = null;
    try testing.expectError(error.InjectedFault, faulted);

    // (a) A reader now sees the *new* generation as CURRENT (the publish
    // itself genuinely landed) and `z2 db verify` reports it clean.
    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(result1.generation + 1, current.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // The new generation's own `.building` marker is still on disk
    // (never reached the unlock/close/delete tail of `publish`) — this is
    // exactly why `gc` must decide "is this CURRENT or CURRENT's
    // retained previous?" before it ever looks at building-lock state,
    // not the other way around.
    {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, current.generation), .{});
        defer gen_dir.close(io);
        try gen_dir.access(io, ".building", .{});
    }

    // (b) A fresh `db update` is unaffected by that leftover `.building`
    // file and publishes the next generation normally.
    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result3.outcomes);
    try srv.finish(io);

    try testing.expectEqual(current.generation + 1, result3.generation);
    const current3 = try current_mod.read(io, db_dir);
    try testing.expectEqual(result3.generation, current3.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // (c) `gc` invariants: no top-level `tmp/` staging directory or other
    // stray entry. The default 10-minute grace period means the very
    // first generation (`result1`) is not yet reclaimable within this
    // test's real running time, so all three generations survive: it,
    // CURRENT (`result3`), and CURRENT's retained previous (the
    // generation the fault landed on, still holding its stale
    // `.building` file).
    try assertNoStrayTopLevelEntries(io, db_dir);
    const gens = try topLevelGenDirs(arena, io, db_dir);
    try testing.expectEqual(@as(usize, 3), gens.len);
    var saw_gen1 = false;
    var saw_cur = false;
    var saw_prev = false;
    for (gens) |g| {
        if (g == result1.generation) saw_gen1 = true;
        if (g == result3.generation) saw_cur = true;
        if (g == current.generation) saw_prev = true;
    }
    try testing.expect(saw_gen1 and saw_cur and saw_prev);
}

test "runUpdate: crash injection before gc leaves the just-published generation live; next update's gc pass reclaims the overdue generation cleanly" {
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
    // 4 runUpdate calls: two ordinary builds to get an overdue generation
    // (gen1) behind CURRENT, the faulting third build, and the recovery
    // fourth build — one request each (304 after the first).
    srv.serve(io, &routes, &.{}, 4);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });

    // Zero grace so a superseded generation is reclaimable the moment
    // it's no longer CURRENT or CURRENT's retained previous, matching
    // `publish.zig`'s own gc tests.
    const opts_base: Options = .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"}, .gc_grace_ns = 0 };

    const result1 = try runUpdate(gpa, io, db_dir, opts_base);
    defer gpa.free(result1.outcomes);
    const result2 = try runUpdate(gpa, io, db_dir, opts_base);
    defer gpa.free(result2.outcomes);

    // gen1 is now unretained (gen2's own gc pass only protects CURRENT and
    // CURRENT's *own* retained previous, i.e. gen1 itself at that point)
    // but nothing has run a gc pass that could see it as overdue yet.
    var buf1: [current_mod.gen_dir_name_len]u8 = undefined;
    {
        var still1 = try db_dir.openDir(io, current_mod.formatGenDir(&buf1, result1.generation), .{});
        still1.close(io);
    }

    // `.before_gc` fires inside `gc()` itself, which `runUpdate` only
    // calls *after* `publish` has already fully committed this attempt
    // (CURRENT flipped, `.building` released) — the crash here interrupts
    // only the trailing reclaim of the now-overdue gen1, not the publish.
    publish.fault_point = .before_gc;
    const faulted = runUpdate(gpa, io, db_dir, opts_base);
    publish.fault_point = null;
    try testing.expectError(error.InjectedFault, faulted);

    // (a) A reader sees the new generation (gen3) as CURRENT, complete
    // and clean — this attempt's publish genuinely succeeded.
    const current = try current_mod.read(io, db_dir);
    const gen3 = result2.generation + 1;
    try testing.expectEqual(gen3, current.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // gen1 is still on disk: the fault fired before its reclaim, even
    // though it was already overdue.
    {
        var still1b = try db_dir.openDir(io, current_mod.formatGenDir(&buf1, result1.generation), .{});
        still1b.close(io);
    }

    // (b) A fresh `db update` is unaffected by the interrupted gc pass
    // and publishes a new generation normally.
    const result4 = try runUpdate(gpa, io, db_dir, opts_base);
    defer gpa.free(result4.outcomes);
    try srv.finish(io);

    try testing.expectEqual(gen3 + 1, result4.generation);
    const current4 = try current_mod.read(io, db_dir);
    try testing.expectEqual(result4.generation, current4.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // (c) This update's own trailing `gc` pass (run with the fault
    // cleared) catches up on the reclaim the crash interrupted: both
    // now-overdue generations (gen1, and gen2 — gen3's own retained
    // previous until gen4 superseded it) are gone, and only CURRENT and
    // its retained previous remain. No orphan is left behind by the
    // earlier crash.
    try assertNoStrayTopLevelEntries(io, db_dir);
    const gens = try topLevelGenDirs(arena, io, db_dir);
    try testing.expectEqual(@as(usize, 2), gens.len);
    var saw_cur = false;
    var saw_prev = false;
    for (gens) |g| {
        if (g == result4.generation) saw_cur = true;
        if (g == gen3) saw_prev = true;
    }
    try testing.expect(saw_cur and saw_prev);
    try testing.expectError(error.FileNotFound, db_dir.openDir(io, current_mod.formatGenDir(&buf1, result1.generation), .{}));
    var buf2: [current_mod.gen_dir_name_len]u8 = undefined;
    try testing.expectError(error.FileNotFound, db_dir.openDir(io, current_mod.formatGenDir(&buf2, result2.generation), .{}));
}
