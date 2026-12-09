//! `swivy db update`'s stage orchestration (design.md §8: S0 plan, S1 fetch,
//! S2 partition, S3 shard plan, S4 shard build, then `publish.zig` for
//! S5/S6). Every concurrent fan-out here is one `Io.Group`, one exclusive
//! slot and one private arena per task (Constitution II); the parent
//! sequences stages and merges after each `group.await`.
//!
//! Stage shapes (design.md §8.2–§8.5, §8.9):
//!
//! - S1: one task per base ecosystem — conditional fetch into the zip
//!   cache, then a listing of the zip's central directory (`zipcd.list`,
//!   O(entries), nothing inflated) into an arena that is freed as soon as
//!   S2 is done with it.
//! - S2: each changed ecosystem's listing is split into `K =
//!   clamp(entries / 2000, 1, parallel)` contiguous slices, one parse task
//!   per slice on its own fd, writing its own `tmp/<gen>/<slug>/pKK-NNNN.pack`
//!   files through a fixed pack buffer (`partition.PackWriter`). Slices of
//!   every ecosystem are pooled, largest first, and run through a bounded
//!   pool (`runBounded`, on `Io.Select`) that keeps `W2 = min(parallel,
//!   mem_budget / (pack_buffer + 10 MiB))` tasks in flight with no barrier,
//!   so small ecosystems are batched with big ones and memory is bounded by
//!   the pool width, never by the corpus. The parent merges
//!   each slice's stats, eco counts and pack list after `await` and
//!   assigns the final eco ids (§8.3's "provisional ids the parent
//!   renumbers").
//! - S3 (parent, serial): bytes per sub-bucket summed from the pack
//!   directories; shard plan per ecosystem.
//! - S4: one task per shard, reading only its bucket range from each pack,
//!   through the same bounded pool: shards are sized so that `parallel` of
//!   them fit the budget (`effective_shard_bytes`, see S3), and
//!   `W4 = min(parallel, mem_budget / (8 × effective_shard_bytes))` tasks
//!   at once whose estimated bytes (8 × the larger of the new record bytes
//!   and the previous shard file an incremental merge reads whole) also
//!   sum to at most `mem_budget`, so a hot sub-bucket's oversized task
//!   runs alone instead of beside `W4 - 1` others.
//!
//! A slice that fails takes its whole ecosystem down the same path as a
//! fetch failure: the previous generation's shards are carried forward
//! with `status = 2` (`appendCarriedForward`).
//!
//! Incremental path (design.md §8.7 level 2, spec 008 T004/T005): S1 also
//! builds the zip's central-directory table (`zent.zig`) and writes it as
//! `<slug>/entries.zent` beside the shards. When the previous generation
//! has one for the same ecosystem, S1 diffs the two and, if the diff is
//! trustworthy (`planIncremental`), S2 inflates only the changed and added
//! entries, S3 reuses the previous shard plan verbatim, and S4 runs
//! `incrementalShardTask` per shard: a shard with new records in its
//! bucket range, or holding a changed/removed advisory (found by scanning
//! its ADVISORY table), is rebuilt by merging the previous shard's rows —
//! decoded straight from the shard file, no JSON — minus the dropped
//! advisories with the new pack records; every other shard is hard-linked.
//! Anything untrustworthy (no table, a table for a different zip, a
//! non-reusable plan, too large a diff) falls back to the full parse with
//! a warning. Carry-forward and the encoding-identity gate are unchanged.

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
const zent = @import("zent.zig");
const corail = @import("corail");
const trivydb_bolt = @import("trivydb/bolt.zig");
const trivydb_fetch = @import("trivydb/fetch.zig");
const trivydb_drive = @import("trivydb/drive.zig");
const trivydb_sidecar = @import("trivydb/sidecar.zig");

test {
    _ = zent;
}

/// spec 013 contracts/cli.md's `--source`: which upstream(s) `runUpdate`
/// ingests into this generation. `osv` (the default) is byte-for-byte
/// today's behavior; `trivy_db`/`both` additionally (or exclusively) fetch
/// + ingest `ghcr.io/aquasecurity/trivy-db:2` (`trivydb/fetch.zig` +
/// `trivydb/drive.zig`) into one more `EcoSlot`, named `trivy_db_base_name`
/// below, that flows through the exact same S3 (shard plan) → S4 (shard
/// build) → manifest assembly → `publish.zig` stages every OSV.dev
/// ecosystem already does — no second, parallel publish path (spec 013
/// T014).
pub const Source = enum { osv, trivy_db, both };

/// The synthetic `BASE_ECO` name trivy-db's ingested records are grouped
/// under. Deliberately one aggregate base rather than one per real distro/
/// language ecosystem trivy-db's buckets name (`"Red Hat"`, `"wolfi"`,
/// `"npm::..."`, ...): `shard_writer.buildEcoTable` already resolves each
/// *exact* ecosystem string's own `Scheme` via
/// `nativeSchemeForBase(baseEcoOf(name))` independently of this base's
/// name, so scheme correctness is unaffected; `swivy db status --ecosystems`
/// still lists every real bucket name with its own advisory count (spec
/// 013 quickstart.md's real-artifact check greps for `"Red Hat"`/`"wolfi"`
/// there, not for this base's name). The one known gap this simplification
/// leaves (documented rather than silently accepted): `BASE_ECO.name_norm`
/// is a single value per base, and `names.normFor` special-cases exactly
/// four upstream ecosystem name strings (`"PyPI"`, `"NuGet"`,
/// `"Packagist"`, `"crates.io"`) for case-folding/separator-collapsing
/// normalization; a trivy-db language-ecosystem record sourced from one of
/// those four (routed here under `"trivy-db"`, not under e.g. `"PyPI"`)
/// will not get that fold applied at scan-match time
/// (`match.zig`'s `names_mod.normalise(base_name, ...)` recomputes
/// `normFor` from the literal `BASE_ECO` name), so an exact-case mismatch
/// between a query package name and its stored trivy-db-sourced advisory
/// could miss. Every OS-distro ecosystem (this wave's actual motivating
/// gap — Red Hat, wolfi, etc.) is unaffected: `normFor` returns `.{}` (no
/// folding) for every name other than those four, `"trivy-db"` included,
/// so the aggregate base's normalization is identical to what a per-real-
/// base scheme would have produced for every OS package.
pub const trivy_db_base_name = "trivy-db";

pub const Options = struct {
    base_url: []const u8 = fetch.default_base_url,
    /// Base ecosystem names to update this run (design.md §13 Q4: default
    /// scope is a product decision left to the caller — `cli.zig`, not
    /// this file). Ignored entirely when `source == .trivy_db` (contracts/
    /// cli.md: `--ecosystems` applies only to the `osv` source).
    ecosystems: []const []const u8,
    /// spec 013: which upstream(s) to ingest this run. Default `.osv` is
    /// unchanged, existing behavior.
    source: Source = .osv,
    /// The `db update --db-dir` path string (not an `Io.Dir`), needed only
    /// when `source != .osv`: `trivydb/fetch.zig`'s `fetchTrivyDb`/
    /// `extractDbTarGz` open files by path string
    /// (`Io.Dir.cwd().openFile`/`createFile`), not through an `Io.Dir`
    /// handle, so trivy-db's scratch directory
    /// (`<db_dir_path>/cache/trivydb`) needs a real path string to hand
    /// them, unlike every OSV.dev path in this file which goes through
    /// `cache_dir`/`db_dir` handles instead. `runUpdate` fails fast
    /// (`error.MissingDbDirPathForTrivyDb`) if this is left null while
    /// `source != .osv`.
    db_dir_path: ?[]const u8 = null,
    parallel: u32 = 4,
    shard_bytes: u64 = 16 * 1024 * 1024,
    /// design.md §8.4/§8.9 `--mem-budget`: caps how many S2 parse tasks
    /// (each `pack_buffer_bytes` + ~10 MiB) and S4 shard tasks (each ~3 ×
    /// `shard_bytes`) run at once, before `parallel` does.
    mem_budget: u64 = 384 * 1024 * 1024,
    /// design.md §8.3 `--pack-buffer`: the fixed per-parse-task record
    /// buffer; a full buffer becomes one pack file.
    pack_buffer_bytes: u64 = partition.default_pack_buffer_bytes,
    gc_grace_ns: u64 = 10 * std.time.ns_per_min,
    timings: bool = false,
    /// `shard_writer.PlanOptions.shards_override`: force this many shards
    /// per freshly planned ecosystem (tests; an incremental update reuses
    /// the previous plan regardless).
    shards: ?u32 = null,
    /// Allow the per-advisory incremental path (design.md §8.7 level 2)
    /// when the previous generation recorded a central-directory table.
    incremental: bool = true,
    /// Above this fraction of touched entries (changed + added + removed
    /// over the larger listing) an ecosystem is parsed in full instead —
    /// design.md §8.7's "changed > 30 %" rule; the merge would read and
    /// rewrite nearly every shard anyway.
    incremental_max_change_ratio: f32 = 0.30,
    /// Test-only override for the OCI image reference `trivyDbEcoTaskFallible`
    /// fetches, mirroring `base_url`'s own test override for the OSV.dev
    /// path: `null` (the default, real behavior) fetches the real
    /// `ghcr.io/aquasecurity/trivy-db:2`; a test sets this to a loopback
    /// `corail.registry.TestRegistry` reference (e.g.
    /// `"127.0.0.1:<port>/test/repo:latest"`) so `--source trivy-db`/`both`
    /// can be exercised end-to-end through `runUpdate` with no real network
    /// access (Constitution IV) — the same loopback fixture
    /// `trivydb/fetch.zig`'s own `fetchTrivyDb` test already uses.
    trivy_db_image_ref_override: ?[]const u8 = null,
};

/// design.md §8.3: `K = clamp(entries / 2000, 1, parallel)`.
pub const entries_per_parse_slice: usize = 2000;
/// design.md §8.9's per-task allowance beyond the pack buffer (index, one
/// inflated advisory and its JSON tree, the flate window, read buffers).
const parse_task_overhead_bytes: u64 = 10 * 1024 * 1024;
/// A shard task's peak memory as a multiple of the record bytes in its
/// bucket range — measured, not design.md §8.5's `3 ×`: pack bytes, the
/// decoded records, the build maps/rows, the in-memory body and the
/// interning tables each hold a copy of most of the data, and the scratch
/// arena grows geometrically on top (T032: ~18 MB for a 2.2 MB shard).
const shard_task_bytes_factor: u64 = 8;
/// The smallest shard size the memory budget may shrink `--shard-bytes`
/// to before it starts capping S4's width instead (design.md §8.9: "the
/// wave scheduler caps W and K by the budget before it caps them by core
/// count").
const min_effective_shard_bytes: u64 = 4 * 1024 * 1024;

pub const EcosystemOutcome = struct {
    name: []const u8,
    status: format.BaseEcoStatus,
    shard_count: u32,
    advisory_count: u32,
    err_name: ?[]const u8 = null,
    /// True when this ecosystem went through the incremental path.
    incremental: bool = false,
    /// `zent.diff` counts (incremental only).
    changed: u32 = 0,
    added: u32 = 0,
    removed: u32 = 0,
    /// Zip entries this run inflated and parsed for this ecosystem: every
    /// entry on the full path, `changed + added` on the incremental one.
    entries_inflated: u32 = 0,
    /// Shard files written this run (including a rebuild that came out
    /// byte-identical and was hard-linked by `shard_writer`).
    shards_rebuilt: u32 = 0,
    /// Previous shards hard-linked without a rebuild (incremental only).
    shards_linked: u32 = 0,
    /// Shards whose ADVISORY table was scanned for dropped ids to decide
    /// between the two (incremental only).
    shards_scanned: u32 = 0,
    /// Shards a sub-bucket hint ruled out without reading them at all
    /// (spec 008 F002; incremental only, disjoint from `shards_scanned`).
    shards_hint_ruled_out: u32 = 0,
};

/// Run-wide work counters summed over every ecosystem that was fetched
/// and built this run (carried-forward ecosystems do no work). These are
/// what spec 008 SC-002 ("0.1 % changed advisories does under 5 % of a
/// full build's work") is measured against.
pub const Work = struct {
    /// Central-directory entries listed (every entry of every changed zip).
    zip_entries: u64 = 0,
    entries_inflated: u64 = 0,
    shards_rebuilt: u64 = 0,
    shards_linked: u64 = 0,
    shards_scanned: u64 = 0,
    shards_hint_ruled_out: u64 = 0,
    incremental_ecosystems: u32 = 0,
};

pub const Timings = struct {
    fetch_ns: u64 = 0,
    partition_ns: u64 = 0,
    shard_build_ns: u64 = 0,
    publish_ns: u64 = 0,
    ecosystem_tasks: usize = 0,
    parse_tasks: usize = 0,
    shard_tasks: usize = 0,
};

pub const Result = struct {
    generation: u64,
    outcomes: []const EcosystemOutcome,
    /// `true` when any ecosystem was carried forward after a failure
    /// (FR-016: the CLI maps this to exit 1).
    any_failed: bool,
    timings: ?Timings = null,
    work: Work = .{},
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

pub const shard_file_name_len = 16; // "sNNN.swivys"

fn shardFileName(buf: *[shard_file_name_len]u8, idx: u16) []const u8 {
    return std.fmt.bufPrint(buf, "s{d:0>3}.swivys", .{idx}) catch unreachable;
}

/// One base ecosystem's state carried over from the previous generation
/// (design.md §7.2), looked up once at S0 before any task spawns.
const PrevEco = struct {
    row: format.BaseEcoRow,
    etag: ?[]const u8,
    last_modified: ?[]const u8,
    ecos: []const format.EcoRow,
    shards: []const format.ShardRow,
    /// `BASE_ECO.zent_len`: bytes of `<slug>/entries.zent`, 0 when the
    /// previous generation (or an older swivy) wrote none.
    zent_len: u32 = 0,
    /// Whether the previous shard plan can be reused as-is by an
    /// incremental update (`planReusable`), decided by the parent at S0.
    plan_reusable: bool = false,
};

/// The incremental path reuses the previous generation's shard files
/// under their own names, so their headers must already describe the
/// rows the new manifest will carry: the same base ecosystem id (headers
/// and manifest rows are cross-checked by `reader.zig` at open), shard
/// indices equal to their positions, and bucket ranges that tile
/// `0..1023` in order.
fn planReusable(pe: PrevEco, base_eco_id: usize) bool {
    if (pe.row.base_eco_id != base_eco_id or pe.shards.len == 0) return false;
    var expect_lo: u32 = 0;
    for (pe.shards, 0..) |srow, k| {
        if (srow.base_eco_id != base_eco_id or srow.shard_index != k) return false;
        if (srow.bucket_lo != expect_lo or srow.bucket_hi < srow.bucket_lo) return false;
        expect_lo = @as(u32, srow.bucket_hi) + 1;
    }
    if (expect_lo != partition.sub_bucket_count) return false;
    for (pe.ecos) |e| if (e.base_eco_id != base_eco_id) return false;
    return true;
}

/// What S1 decided for an ecosystem that takes the incremental path.
const Incremental = struct {
    prev: PrevEco,
    /// Ascending id hashes whose previous rows must go: changed + removed
    /// (`drop_hashes[0..changed]` are the changed ones, in step with
    /// `drop_hints`; the rest are removed).
    drop_hashes: []const u64,
    /// Parallel to `drop_hashes`: each one's sub-bucket routing hint,
    /// initially from the previous `entries.zent` (spec 008 F002), so S4
    /// can rule a shard out without reading it. `zent.sub_buckets_overflow`
    /// means the previous table had no hint for that id (an old-format
    /// table, or an advisory affecting more than `zent.max_sub_bucket_hints`
    /// packages). Mutable: the post-S2 merge step upgrades a *changed*
    /// entry's hint from this run's own freshly parsed records when they
    /// resolve what the previous table couldn't — a removed entry has no
    /// fresh data to upgrade from, so it keeps whatever the previous table
    /// had.
    drop_hints: []zent.SubBuckets,
    changed: u32,
    added: u32,
    removed: u32,
};

/// Slot a per-ecosystem S1 task writes exclusively (Constitution II).
const EcoSlot = struct {
    arena: std.heap.ArenaAllocator,
    /// The central-directory listing's own arena: ~100 bytes per entry,
    /// only needed until S2 has sliced it, freed right after.
    entries_arena: std.heap.ArenaAllocator,
    name: []const u8,
    /// Set when the ecosystem's upstream is unchanged or the fetch failed;
    /// `fetch_result`/`entries` describe the fresh-build case instead.
    carry_forward: ?PrevEco = null,
    carry_forward_after_failure: bool = false,
    fetch_result: ?fetch.Downloaded = null,
    /// Set only for the synthetic `trivy_db_base_name` slot (spec 013
    /// T014): owns every arena `s.packs`/`s.eco_counts`/`s.stats` alias
    /// (`trivydb_drive.IngestResult`'s own doc comment), kept alive
    /// exactly as long as this slot's own `arena` is (both are freed in
    /// the same `defer` loop, after S4 no longer needs the packs).
    trivy_ingest: ?trivydb_drive.IngestResult = null,
    /// Set only for the synthetic `trivy_db_base_name` slot, alongside
    /// `trivy_ingest`: trivy-db's own `metadata.json` freshness fields
    /// (spec 013 T019), copied onto `slot.arena` before
    /// `trivyDbEcoTaskFallible` frees its own `smp`-backed fetch of them —
    /// this is what `runUpdate` writes into the `TRIVYDB` sidecar
    /// (`trivydb/sidecar.zig`) right before `publish.publish`, since this
    /// process exits before a later `db status` invocation could ever read
    /// it back out of memory.
    trivy_metadata: ?trivydb_fetch.Metadata = null,
    /// The entries S2 inflates: the whole listing on the full path, the
    /// changed + added subset on the incremental one.
    entries: []const zipcd.Entry = &.{},
    /// The whole listing's size (`BASE_ECO.zip_entry_count`).
    entry_count: u32 = 0,
    /// `entries.len` as recorded before the listing arena is freed.
    inflated: u32 = 0,
    /// Bytes of the `entries.zent` written for this run's listing into the
    /// claimed generation (0 when none could be written); set once the
    /// file is actually written, after S2 (sub-bucket hints need this
    /// run's decoded records first), not by S1 itself any more.
    zent_len: u32 = 0,
    /// This run's `.zent` rows (id/crc/size/offset), built by S1 from the
    /// new zip's central directory, `slot.arena`-owned; `sub_buckets` in
    /// each one is still whatever `zent.build` defaulted it to
    /// (`sub_buckets_overflow`) until the post-S2 merge step fills it in
    /// from this run's fresh records or the previous table. Empty when the
    /// listing wasn't diffable (no table this run either).
    zent_entries: []zent.Entry = &.{},
    /// The previous generation's `.zent` rows (ascending by `id_hash`),
    /// `slot.arena`-owned, kept only long enough to carry sub-bucket hints
    /// forward for ids this run didn't re-parse (incremental path only).
    prev_zent_entries: []const zent.Entry = &.{},
    incremental: ?Incremental = null,
    /// Merged by the parent from this ecosystem's parse slots after S2.
    stats: partition.Stats = .{},
    packs: []const partition.PackInfo = &.{},
    eco_counts: []const shard_writer.EcoCount = &.{},
    err: ?anyerror = null,
};

fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Everything the trivy-db task (spec 013 T014) needs besides its slot.
/// Runs alongside S1's per-OSV-ecosystem `Io.Group` (its own, separate
/// group — see `runUpdate`), so the `ghcr.io` fetch overlaps OSV.dev's own
/// zip fetches instead of serializing after them.
const TrivyDbCtx = struct {
    /// `<db_dir_path>/cache/trivydb` as a real path string — see
    /// `Options.db_dir_path`'s doc comment for why a string, not a
    /// handle, is needed here.
    scratch_dir_path: []const u8,
    /// Already created (`db_dir.createDirPathOpen`) under this
    /// generation's `tmp/<gen>/` tree, so the existing post-S4
    /// `db_dir.deleteTree(io, tmp_gen_path)` cleans it up too — no
    /// special-cased cleanup needed for this source.
    pack_dir: Io.Dir,
    pack_buffer_bytes: u64,
    /// `Options.trivy_db_image_ref_override`, threaded through unchanged.
    image_ref_override: ?[]const u8 = null,
};

fn trivyDbEcoTask(io: Io, ctx: TrivyDbCtx, slot: *EcoSlot) void {
    trivyDbEcoTaskFallible(io, ctx, slot) catch |err| {
        slot.err = err;
    };
}

/// Fetch (`trivydb/fetch.zig`) + full-database ingest (`trivydb/drive.zig`)
/// into `slot`, in the same shape every other `EcoSlot`-writing task uses
/// (Constitution II: this task's own arena, merged by the parent only
/// after its group's `await`). Ephemeral fetch plumbing (the HTTP client,
/// the parsed `Reference`, path strings) is freed within this function via
/// `std.heap.smp_allocator`, exactly like S1's own `ecosystemTaskFallible`
/// frees its zip listing; only `trivydb_drive.IngestResult` (the packs and
/// everything they alias) is kept alive past this task's return, in
/// `slot.trivy_ingest`, on `slot.arena`. `slot.trivy_metadata` is kept the
/// same way (spec 013 T019): copied onto `slot.arena` before this
/// function's own `defer metadata.deinit(smp)` runs.
fn trivyDbEcoTaskFallible(io: Io, ctx: TrivyDbCtx, slot: *EcoSlot) !void {
    const smp = std.heap.smp_allocator;

    const image_ref = if (ctx.image_ref_override) |r|
        try smp.dupe(u8, r)
    else
        try std.fmt.allocPrint(smp, "ghcr.io/{s}:{s}", .{ trivydb_fetch.repo, trivydb_fetch.tag });
    defer smp.free(image_ref);
    const ref = try corail.registry.parseReference(smp, image_ref);
    defer ref.deinit(smp);

    var policy: corail.netpolicy.Policy = undefined;
    policy.install(io);
    defer policy.uninstall();
    var client: std.http.Client = .{ .allocator = smp, .io = policy.io() };
    defer client.deinit();

    const insecure = corail.registry.isLoopbackHost(ref.apiHost());
    var session = try corail.registry.Session.init(&client, smp, ref, .{ .insecure = insecure });
    defer session.deinit();

    const metadata = try trivydb_fetch.fetchTrivyDb(smp, io, &session, ref.manifestRef(), ctx.scratch_dir_path);
    defer metadata.deinit(smp);
    const arena_gpa = slot.arena.allocator();
    slot.trivy_metadata = .{
        .version = metadata.version,
        .updated_at = try arena_gpa.dupe(u8, metadata.updated_at),
        .next_update = try arena_gpa.dupe(u8, metadata.next_update),
        .downloaded_at = try arena_gpa.dupe(u8, metadata.downloaded_at),
    };

    const db_path = try std.fmt.allocPrint(smp, "{s}/{s}", .{ ctx.scratch_dir_path, trivydb_fetch.trivy_db_file_name });
    defer smp.free(db_path);

    var bolt_db = try trivydb_bolt.BoltDb.open(io, db_path);
    defer bolt_db.close();

    const result = try trivydb_drive.ingestDatabase(slot.arena.allocator(), io, &bolt_db, ctx.pack_dir, ctx.pack_buffer_bytes);
    slot.trivy_ingest = result;
    slot.packs = result.packs;
    slot.eco_counts = result.eco_counts;
    slot.stats = result.stats;
}

/// Everything an S1 task needs besides its slot (all read-only, shared
/// handles are fine to use from several tasks).
const S1Ctx = struct {
    base_url: []const u8,
    cache_dir: Io.Dir,
    /// The generation being built: `<slug>/entries.zent` is written here.
    claimed_dir: Io.Dir,
    /// The previous generation, for its `<slug>/entries.zent`.
    prev_gen_dir: ?Io.Dir,
    incremental: bool,
    max_change_ratio: f32,
};

fn ecosystemTask(io: Io, ctx: S1Ctx, prev: ?PrevEco, slot: *EcoSlot) void {
    ecosystemTaskFallible(io, ctx, prev, slot) catch |err| {
        slot.err = err;
    };
}

/// S1 (design.md §8.2) plus the central-directory listing S2 slices
/// (§8.3's "the parent lists the zip's central directory once" — done in
/// this task so the nine listings overlap instead of serialising in the
/// parent; nothing is inflated here), plus the `.zent` table for the next
/// update and the diff against the previous one (§8.7 level 2).
fn ecosystemTaskFallible(io: Io, ctx: S1Ctx, prev: ?PrevEco, slot: *EcoSlot) !void {
    const gpa = slot.arena.allocator();

    const cond: fetch.Cond = if (prev) |p| .{ .etag = p.etag, .last_modified = p.last_modified } else .{};
    const outcome = fetch.fetchEcosystemZip(gpa, io, ctx.cache_dir, ctx.base_url, slot.name, cond) catch |fetch_err| {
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
            const zip_file = try ctx.cache_dir.openFile(io, dl.zip_path, .{ .mode = .read_only });
            defer zip_file.close(io);
            var read_buf: [64 * 1024]u8 = undefined;
            var fr = zip_file.reader(io, &read_buf);
            // List through a real allocator (the growing list frees as it
            // grows), then keep one exactly-sized copy without the names:
            // S2 inflates by `raw` offsets alone, and at 400k entries the
            // listing's names plus list-doubling waste cost ~100 MB across
            // the nine ecosystems held through S2 — the compact copy is
            // ~29 MB (`@sizeOf(zipcd.Entry)` per entry).
            const listed = try zipcd.list(std.heap.smp_allocator, &fr);
            defer {
                for (listed) |e| std.heap.smp_allocator.free(e.name);
                std.heap.smp_allocator.free(listed);
            }
            const compact = try slot.entries_arena.allocator().alloc(zipcd.Entry, listed.len);
            for (listed, compact) |e, *c| c.* = .{ .name = "", .raw = e.raw };
            slot.entries = compact;
            slot.entry_count = @intCast(compact.len);

            // The table for the *next* update, built while the names are
            // still around; a listing that cannot be tabled (two entries
            // with one id hash, an entry over 4 GiB) simply gets no table
            // and the next update parses in full. Writing it is deferred
            // to the post-S2 merge step (parent, after `await`): its rows'
            // sub-bucket hints (spec 008 F002) need this run's decoded
            // records, which don't exist yet here — only a copy of the
            // rows themselves (owned by `slot.arena`, so it outlives this
            // task) is kept.
            const table: ?zent.Table = zent.build(std.heap.smp_allocator, listed) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => blk: {
                    std.log.warn("db update: {s}: central directory is not diffable ({s}); no entries.zent written", .{ slot.name, @errorName(err) });
                    break :blk null;
                },
            };
            defer if (table) |t| {
                std.heap.smp_allocator.free(t.entries);
                std.heap.smp_allocator.free(t.order);
            };
            if (table) |t| slot.zent_entries = try slot.arena.allocator().dupe(zent.Entry, t.entries);
            if (ctx.incremental) if (prev) |p| try planIncremental(io, ctx, p, slot, table, compact);
        },
    }
}

/// Decides whether `slot`'s ecosystem can take the incremental path
/// (design.md §8.7 level 2) and, if so, narrows `slot.entries` to the
/// changed + added entries and records the drop set. Every reason to
/// refuse is logged as a warning and leaves the slot on the full path.
fn planIncremental(io: Io, ctx: S1Ctx, p: PrevEco, slot: *EcoSlot, table: ?zent.Table, compact: []const zipcd.Entry) !void {
    const smp = std.heap.smp_allocator;
    var slug_buf: [names.max_name_len]u8 = undefined;
    const slug = ecoSlug(&slug_buf, slot.name);

    const reason: []const u8 = blk: {
        if (!p.plan_reusable) break :blk "previous shard plan is not reusable";
        if (p.zent_len == 0) break :blk "previous generation has no entries.zent";
        const t = table orelse break :blk "new central directory is not diffable";
        const prev_gen_dir = ctx.prev_gen_dir orelse break :blk "previous generation directory is unavailable";
        var prev_eco_dir = prev_gen_dir.openDir(io, slug, .{}) catch break :blk "previous entries.zent cannot be opened";
        defer prev_eco_dir.close(io);
        const bytes = prev_eco_dir.readFileAllocOptions(io, zent.file_name, smp, .unlimited, .of(zent.Entry), null) catch break :blk "previous entries.zent cannot be read";
        defer smp.free(bytes);
        if (bytes.len != p.zent_len) break :blk "previous entries.zent length differs from the manifest";
        const parsed = zent.parse(bytes) catch break :blk "previous entries.zent is corrupt";
        if (!std.mem.eql(u8, &parsed.header.upstream_zip_blake3, &p.row.upstream_zip_blake3)) break :blk "previous entries.zent was built from a different zip";

        const d = try zent.diff(smp, parsed.entries, t.entries);
        defer {
            smp.free(d.changed);
            smp.free(d.added);
            smp.free(d.removed);
        }
        const denom: u64 = @max(@max(parsed.entries.len, t.entries.len), 1);
        const limit = @as(f64, ctx.max_change_ratio) * @as(f64, @floatFromInt(denom));
        if (@as(f64, @floatFromInt(d.touched())) > limit) {
            std.log.warn("db update: {s}: incremental update unavailable ({d} of {d} entries changed, above the {d:.0} % limit); parsing every entry", .{ slot.name, d.touched(), denom, @as(f64, ctx.max_change_ratio) * 100 });
            return;
        }

        // The subset to inflate, in listing (zip) order for locality; it
        // lives in the listing arena like the full listing does.
        const ea = slot.entries_arena.allocator();
        const idx = try ea.alloc(u32, d.changed.len + d.added.len);
        for (d.changed, idx[0..d.changed.len]) |k, *o| o.* = t.order[k];
        for (d.added, idx[d.changed.len..]) |k, *o| o.* = t.order[k];
        std.mem.sort(u32, idx, {}, std.sort.asc(u32));
        const subset = try ea.alloc(zipcd.Entry, idx.len);
        for (idx, subset) |k, *e| e.* = compact[k];

        // The drop set outlives S2 (S4 needs it): the slot's own arena.
        const gpa = slot.arena.allocator();
        const drop = try gpa.alloc(u64, d.changed.len + d.removed.len);
        for (d.changed, drop[0..d.changed.len]) |k, *h| h.* = t.entries[k].id_hash;
        @memcpy(drop[d.changed.len..], d.removed);
        std.mem.sort(u64, drop, {}, std.sort.asc(u64));

        // Each drop hash's sub-bucket routing hint from the *previous*
        // table (spec 008 F002): every one of them, changed or removed,
        // was necessarily in `parsed.entries` (that's how `diff` found
        // it), so this is an exact lookup, not a fallback. `parsed`
        // aliases `bytes`, freed when this function returns, so both the
        // hints (copied per-value below) and a duped copy of the whole
        // previous table (for the post-S2 merge step to carry forward
        // hints of ids this run isn't re-parsing) must be taken now.
        const drop_hints = try gpa.alloc(zent.SubBuckets, drop.len);
        for (drop, drop_hints) |h, *hint| hint.* = zent.subBucketsOf(parsed.entries, h);
        slot.prev_zent_entries = try gpa.dupe(zent.Entry, parsed.entries);

        slot.entries = subset;
        slot.incremental = .{
            .prev = p,
            .drop_hashes = drop,
            .drop_hints = drop_hints,
            .changed = @intCast(d.changed.len),
            .added = @intCast(d.added.len),
            .removed = @intCast(d.removed.len),
        };
        return;
    };
    std.log.warn("db update: {s}: incremental update unavailable ({s}); parsing every entry", .{ slot.name, reason });
}

/// One S2 parse task's exclusive slot: one contiguous slice of one
/// ecosystem's central directory, its own packs and counts.
const ParseSlot = struct {
    /// Owns what outlives the task: pack infos and eco-count keys.
    arena: std.heap.ArenaAllocator,
    eco_index: usize,
    slice_index: u16,
    entries: []const zipcd.Entry,
    packs: []const partition.PackInfo = &.{},
    eco_counts: []const shard_writer.EcoCount = &.{},
    stats: partition.Stats = .{},
    err: ?anyerror = null,
};

fn parseTask(
    io: Io,
    gpa_backing: std.mem.Allocator,
    cache_dir: Io.Dir,
    pack_dir: Io.Dir,
    zip_path: []const u8,
    base_eco: []const u8,
    pack_buffer_bytes: usize,
    slot: *ParseSlot,
) void {
    parseTaskFallible(io, gpa_backing, cache_dir, pack_dir, zip_path, base_eco, pack_buffer_bytes, slot) catch |err| {
        slot.err = err;
    };
}

/// design.md §8.3: own fd, own pack buffer (from `gpa_backing`, freed
/// here — never from the slot arena, which outlives the task), own
/// output files. Peak memory: pack buffer + index + one advisory.
fn parseTaskFallible(
    io: Io,
    gpa_backing: std.mem.Allocator,
    cache_dir: Io.Dir,
    pack_dir: Io.Dir,
    zip_path: []const u8,
    base_eco: []const u8,
    pack_buffer_bytes: usize,
    slot: *ParseSlot,
) !void {
    const gpa = slot.arena.allocator();
    const zip_file = try cache_dir.openFile(io, zip_path, .{ .mode = .read_only });
    defer zip_file.close(io);
    var read_buf: [64 * 1024]u8 = undefined;
    var fr = zip_file.reader(io, &read_buf);

    var writer = try partition.PackWriter.init(gpa_backing, gpa, io, pack_dir, slot.slice_index, pack_buffer_bytes);
    defer writer.deinit();
    var counts: partition.EcoCounts = .init(gpa);
    try partition.partitionSliceToPacks(gpa_backing, &fr, slot.entries, base_eco, &writer, &counts, &slot.stats);
    slot.packs = try writer.toOwnedPacks();

    const list = try gpa.alloc(shard_writer.EcoCount, counts.count());
    var it = counts.iterator();
    var i: usize = 0;
    while (it.next()) |kv| : (i += 1) list[i] = .{ .name = kv.key_ptr.*, .count = kv.value_ptr.* };
    slot.eco_counts = list;
}

/// A shard-build task's exclusive slot. `shard_writer.writeShard` keeps
/// every byte of scratch in an arena of its own that dies with the call,
/// so the slot holds only the result.
const ShardSlot = struct {
    row: format.ShardRow = undefined,
    hard_linked: bool = false,
    err: ?anyerror = null,
    /// Incremental path: the shard was merged and written (`false` when
    /// the previous file was hard-linked untouched).
    rebuilt: bool = false,
    /// Incremental path: the previous shard's ADVISORY table was scanned
    /// (read from disk) for dropped ids because at least one drop hash's
    /// sub-bucket hint could not rule this shard out.
    scanned: bool = false,
    /// Incremental path (spec 008 F002): every drop hash's sub-bucket hint
    /// proved it cannot be in this shard's range, so the scan above was
    /// skipped entirely — no file read at all for this shard.
    hint_ruled_out: bool = false,
    /// Incremental path: previous records dropped per position in the
    /// ecosystem's eco table (parent-allocated, task-written), so the
    /// parent can keep `ECO.advisory_count` exact.
    dropped_by_eco: []u32 = &.{},
};

fn shardTask(opts: shard_writer.WriteShardOptions, slot: *ShardSlot) void {
    const result = shard_writer.writeShard(opts) catch |err| {
        slot.err = err;
        return;
    };
    slot.row = result.row;
    slot.hard_linked = result.hard_linked;
}

/// One incremental S4 task's inputs (design.md §8.7 level 2's "each S4
/// task additionally reads the previous shard for its bucket range").
const IncrementalShardArgs = struct {
    io: Io,
    /// Backs the task's scratch arena.
    gpa: std.mem.Allocator,
    prev_eco_dir: Io.Dir,
    prev_row: format.ShardRow,
    drop_hashes: []const u64,
    /// Parallel to `drop_hashes` (spec 008 F002): each dropped advisory's
    /// sub-bucket routing hint from the previous `entries.zent`.
    drop_hints: []const zent.SubBuckets,
    packs: shard_writer.PackSource,
    /// New record bytes in this shard's bucket range (from the pack
    /// directories); zero means only a dropped advisory can touch it.
    new_bytes: u64,
    /// The write options of a fresh build of this shard; `source` is
    /// replaced with the merged records here.
    write: shard_writer.WriteShardOptions,
};

fn incrementalShardTask(a: IncrementalShardArgs, slot: *ShardSlot) void {
    incrementalShardTaskFallible(a, slot) catch |err| {
        slot.err = err;
    };
}

/// Link or rebuild one shard. Rebuild when the packs have records in its
/// range or its ADVISORY table holds a dropped id; otherwise hard-link
/// the previous file and report its manifest row unchanged. A rebuild
/// merges the previous shard's rows (decoded from the file, minus dropped
/// advisories and minus any advisory the new packs carry — belt and
/// braces for an entry whose JSON id differs from its file name) with the
/// new pack records, through the ordinary `writeShard`, whose own
/// byte-identical dedup then hard-links when nothing actually changed.
fn incrementalShardTaskFallible(a: IncrementalShardArgs, slot: *ShardSlot) !void {
    var scratch: std.heap.ArenaAllocator = .init(a.gpa);
    defer scratch.deinit();
    const sa = scratch.allocator();
    const file_name = a.write.file_name;

    var rebuild = a.new_bytes > 0;
    if (!rebuild and a.drop_hashes.len > 0) {
        // spec 008 F002: skip the scan entirely when every drop hash's
        // sub-bucket hint proves none of them can be in this shard's
        // range — the common case on the real Debian corpus (over 99.9%
        // of advisories affect <= 4 distinct package names, so almost
        // every hint is exact, not an overflow). Any single unknown or
        // overlapping hint falls back to the same file scan as before
        // (`shardHasDroppedAdvisory` is otherwise unchanged and remains
        // the sole source of truth for correctness).
        var maybe_here = false;
        for (a.drop_hints) |h| {
            if (!zent.hintRulesOutRange(h, a.write.plan.bucket_lo, a.write.plan.bucket_hi)) {
                maybe_here = true;
                break;
            }
        }
        if (maybe_here) {
            slot.scanned = true;
            rebuild = try shardHasDroppedAdvisory(sa, a.io, a.prev_eco_dir, file_name, a.prev_row, a.drop_hashes);
        } else {
            slot.hint_ruled_out = true;
        }
    }
    if (!rebuild) {
        try a.prev_eco_dir.hardLink(file_name, a.write.dir, file_name, a.io, .{});
        slot.row = a.prev_row;
        slot.hard_linked = true;
        return;
    }

    slot.rebuilt = true;
    var records: std.ArrayList(partition.Record) = .empty;
    try readPackRecords(sa, a.io, a.packs, a.write.plan, &records);
    var new_ids: std.StringHashMap(void) = .init(sa);
    for (records.items) |r| try new_ids.put(r.advisory_id, {});

    const bytes = try a.prev_eco_dir.readFileAllocOptions(a.io, file_name, sa, .unlimited, .of(format.ShardHeader), null);
    const view = try ShardBytes.open(bytes, a.prev_row);
    try decodeShardRecords(sa, view, a.write.eco_table, a.drop_hashes, &new_ids, &records, slot.dropped_by_eco);

    var opts = a.write;
    opts.source = .{ .records = records.items };
    const result = try shard_writer.writeShard(opts);
    slot.row = result.row;
    slot.hard_linked = result.hard_linked;
}

/// Decodes every record this run's packs hold (design.md §4.1's whole
/// sub-bucket range, not one shard's slice — this runs once per ecosystem,
/// in the parent, not per shard task) purely to learn which sub-buckets
/// each advisory id's rows touched, for `entries.zent`'s hints (spec 008
/// F002). Scratch-only: nothing here outlives the call except the
/// returned map, which the caller owns.
fn buildFreshSubBucketHints(gpa: std.mem.Allocator, io: Io, pack_dir: Io.Dir, packs: []const partition.PackInfo) !std.AutoHashMap(u64, zent.SubBuckets) {
    var out: std.AutoHashMap(u64, zent.SubBuckets) = .init(gpa);
    errdefer out.deinit();
    // One pack at a time, folding straight into `out` and resetting the
    // scratch arena between packs (peak <= one pack's decoded records, the
    // same 16 MiB-ish bound design.md §8.3/§8.9 already holds S2 to) —
    // *not* `readPackRecords` over the whole ecosystem's bucket range into
    // one `std.ArrayList(Record)`, which held every decoded record for the
    // whole ecosystem in memory at once (measured ~1 GB extra peak RSS on
    // the real Debian corpus alone, reproducing exactly the whole-ecosystem
    // buffering wave 4's FR-000b/§8.3 streaming packs, and F001, eliminated
    // — spec 008 review). `zent.idHash` only needs each record's bytes
    // transiently to fold one `(id_hash, sub_bucket)` pair into `out`;
    // nothing about the merged hints depends on any pack's buffer, or any
    // individual record, surviving past its own fold.
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const bucket_hi: u16 = @intCast(partition.sub_bucket_count - 1);
    for (packs) |p| {
        const r = p.range(0, bucket_hi);
        if (r.len == 0) continue;
        const sa = scratch.allocator();
        const buf = try sa.alloc(u8, @intCast(r.len));
        const file = try pack_dir.openFile(io, p.name, .{ .mode = .read_only });
        defer file.close(io);
        const n = try file.readPositionalAll(io, buf, partition.pack_data_off + r.off);
        if (n != buf.len) return error.CorruptPack;
        var pos: usize = 0;
        while (pos < buf.len) {
            const dec = try partition.decodeRecord(sa, buf[pos..]);
            const h = zent.idHash(dec.record.advisory_id);
            const gop = try out.getOrPut(h);
            if (!gop.found_existing) gop.value_ptr.* = zent.sub_buckets_empty;
            zent.addSubBucket(gop.value_ptr, dec.record.sub_bucket);
            pos += dec.len;
        }
        _ = scratch.reset(.retain_capacity);
    }
    return out;
}

/// design.md §8.5 step 1 for the merge: this shard's contiguous byte run
/// from every pack, decoded zero-copy into `out` (bytes and arrays in
/// `sa`).
fn readPackRecords(sa: std.mem.Allocator, io: Io, src: shard_writer.PackSource, plan: shard_writer.ShardPlan, out: *std.ArrayList(partition.Record)) !void {
    for (src.packs) |p| {
        const r = p.range(plan.bucket_lo, plan.bucket_hi);
        if (r.len == 0) continue;
        const buf = try sa.alloc(u8, @intCast(r.len));
        const file = try src.dir.openFile(io, p.name, .{ .mode = .read_only });
        defer file.close(io);
        const n = try file.readPositionalAll(io, buf, partition.pack_data_off + r.off);
        if (n != buf.len) return error.CorruptPack;
        var pos: usize = 0;
        while (pos < buf.len) {
            const dec = try partition.decodeRecord(sa, buf[pos..]);
            try out.append(sa, dec.record);
            pos += dec.len;
        }
    }
}

/// Reads a previous shard's header, section table, ADVISORY rows and
/// STRINGS (positional reads of just those byte ranges, never the whole
/// file) and answers whether any advisory id hashes into `drop`.
fn shardHasDroppedAdvisory(sa: std.mem.Allocator, io: Io, dir: Io.Dir, file_name: []const u8, row: format.ShardRow, drop: []const u64) !bool {
    const file = try dir.openFile(io, file_name, .{ .mode = .read_only });
    defer file.close(io);
    const head_len = format.shard_section_table_off + format.shard_section_table_len;
    const head = try sa.alignedAlloc(u8, .of(format.ShardHeader), @intCast(head_len));
    if (try file.readPositionalAll(io, head, 0) != head.len) return error.CorruptShard;
    const header = try checkedShardHeader(head, row);
    const table = std.mem.bytesToValue([format.shard_section_count]format.SectionEntry, head[format.shard_section_table_off..][0..format.shard_section_table_len]);

    const adv_entry = table[@intFromEnum(format.Section.advisory)];
    const str_entry = table[@intFromEnum(format.Section.strings)];
    if (adv_entry.off + adv_entry.len > row.file_len or str_entry.off + str_entry.len > row.file_len) return error.CorruptShard;
    const adv_buf = try sa.alignedAlloc(u8, .of(format.AdvisoryRow), @intCast(adv_entry.len));
    if (try file.readPositionalAll(io, adv_buf, adv_entry.off) != adv_buf.len) return error.CorruptShard;
    const str_buf = try sa.alloc(u8, @intCast(str_entry.len));
    if (try file.readPositionalAll(io, str_buf, str_entry.off) != str_buf.len) return error.CorruptShard;

    const advs = try format.sliceAt(format.AdvisoryRow, adv_buf, 0, header.advisory_count);
    for (advs) |a| {
        const id = try format.readString16(str_buf, a.id_off);
        if (zent.containsHash(drop, zent.idHash(id))) return true;
    }
    return false;
}

/// The header checks `reader.zig` makes at open, on an in-memory copy of
/// a previous shard's first bytes, against the manifest row the shard is
/// claimed to be.
fn checkedShardHeader(head: []align(@alignOf(format.ShardHeader)) const u8, row: format.ShardRow) !format.ShardHeader {
    if (head.len < @sizeOf(format.ShardHeader)) return error.CorruptShard;
    const header = std.mem.bytesToValue(format.ShardHeader, head[0..@sizeOf(format.ShardHeader)]);
    if (!std.mem.eql(u8, header.magic[0..3], "Z2S") or header.magic[3] != format.format_major) return error.CorruptShard;
    if (header.header_len != @sizeOf(format.ShardHeader)) return error.CorruptShard;
    if (header.byte_order != format.byte_order_marker) return error.CorruptShard;
    if (!format.verifyCrc32c(std.mem.asBytes(&header)[0..160], header.header_crc32c)) return error.CorruptShard;
    if (header.base_eco_id != row.base_eco_id or header.shard_index != row.shard_index) return error.CorruptShard;
    if (header.bucket_lo != row.bucket_lo or header.bucket_hi != row.bucket_hi) return error.CorruptShard;
    if (header.file_len != row.file_len or header.built_generation != row.built_generation) return error.CorruptShard;
    if (!std.mem.eql(u8, &header.body_blake3, &row.body_blake3)) return error.CorruptShard;
    return header;
}

/// A whole previous shard file read into memory (the task's arena, so
/// RSS accounting stays honest — design.md §8.5), verified against its
/// manifest row including the body BLAKE3, with `reader.ShardView`-style
/// bounds-checked section access.
const ShardBytes = struct {
    bytes: []align(@alignOf(format.ShardHeader)) const u8,
    header: format.ShardHeader,
    table: [format.shard_section_count]format.SectionEntry,

    fn open(bytes: []align(@alignOf(format.ShardHeader)) const u8, row: format.ShardRow) !ShardBytes {
        if (bytes.len < format.shard_body_off or bytes.len != row.file_len) return error.CorruptShard;
        const header = try checkedShardHeader(bytes, row);
        if (!format.verifyBlake3(bytes[format.shard_body_off..], header.body_blake3)) return error.CorruptShard;
        const table = std.mem.bytesToValue([format.shard_section_count]format.SectionEntry, bytes[format.shard_section_table_off..][0..format.shard_section_table_len]);
        var self: ShardBytes = .{ .bytes = bytes, .header = header, .table = table };
        inline for (0..12) |i| _ = try self.section(@enumFromInt(i));
        return self;
    }

    fn section(self: *const ShardBytes, s: format.Section) format.Error![]const u8 {
        return format.sectionBytes(self.bytes, &self.table, @intFromEnum(s));
    }
};

/// Per-advisory data lifted out of a previous shard's ADVISORY/ALIASES/
/// STRINGS sections, shared by every record of that advisory.
const AdvisoryMeta = struct {
    keep: bool,
    id: []const u8,
    aliases: []const []const u8,
    modified: []const u8,
    published_unix: u32,
    summary: ?[]const u8,
    cvss_vector: ?[]const u8,
    severity_class: format.SeverityClass,
    severity_source: format.SeveritySource,
    cvss_x10: u16,
};

/// Turns a previous shard's rows back into `partition.Record`s (one per
/// package × run × advisory: exactly what `shard_writer.Ingest` groups
/// them into again), appending to `out`, skipping every advisory whose id
/// hashes into `drop` or appears in `new_ids`, and counting each skipped
/// record in `dropped_by_eco[position of its eco in eco_table]`. Strings
/// alias `view.bytes`; arrays come from `sa`. Nothing is inflated or
/// parsed — this is the "decoded rows → records, no JSON" of design.md
/// §8.7 level 2.
fn decodeShardRecords(
    sa: std.mem.Allocator,
    view: ShardBytes,
    eco_table: []const shard_writer.EcoEntry,
    drop: []const u64,
    new_ids: *const std.StringHashMap(void),
    out: *std.ArrayList(partition.Record),
    dropped_by_eco: []u32,
) !void {
    const strings = try view.section(.strings);
    const names_sec = try view.section(.names);
    const keys = try view.section(.keys);
    const lists = try view.section(.lists);
    const aliases_sec = try view.section(.aliases);
    const advs = try format.sliceAt(format.AdvisoryRow, try view.section(.advisory), 0, view.header.advisory_count);
    const pkgs = try format.sliceAt(format.PkgRow, try view.section(.pkg), 0, view.header.package_count);
    const runs = try format.sliceAt(format.RunRow, try view.section(.runs), 0, view.header.run_count);
    const ranges = try format.sliceAt(format.RangeRow, try view.section(.ranges), 0, view.header.range_count);
    const raws = try format.sliceAt(format.RangeRawRow, try view.section(.range_raw), 0, view.header.range_count);

    var eco_pos: std.AutoHashMap(u16, usize) = .init(sa);
    for (eco_table, 0..) |e, k| try eco_pos.put(e.eco_id, k);

    const meta = try sa.alloc(AdvisoryMeta, advs.len);
    for (advs, meta) |a, *m| {
        const id = try format.readString16(strings, a.id_off);
        const keep = !zent.containsHash(drop, zent.idHash(id)) and !new_ids.contains(id);
        m.* = .{
            .keep = keep,
            .id = id,
            .aliases = &.{},
            .modified = "",
            .published_unix = a.published_unix,
            .summary = null,
            .cvss_vector = null,
            .severity_class = try format.severityClassOf(a.severity_class),
            .severity_source = try format.severitySourceOf(a.severity_source),
            .cvss_x10 = a.cvss_x10,
        };
        if (!keep) continue;
        const alias_offs = try format.readAliases(aliases_sec, a.alias_first, a.alias_count);
        const aliases = try sa.alloc([]const u8, alias_offs.len);
        for (alias_offs, aliases) |off, *al| al.* = try format.readString16(strings, off);
        m.aliases = aliases;
        m.modified = try format.readString16(strings, a.modified_str_off);
        m.summary = if (a.summary_off != format.absent_offset) try format.readString16(strings, a.summary_off) else null;
        m.cvss_vector = if (a.cvss_vector_off != format.absent_offset) try format.readString16(strings, a.cvss_vector_off) else null;
    }

    const shift: u6 = @intCast(64 - format.sub_bucket_bits);
    for (pkgs) |p| {
        const name = try format.readString16(names_sec, p.name_off);
        const run_end = std.math.add(usize, p.run_first, p.run_count) catch return error.CorruptShard;
        if (run_end > runs.len) return error.CorruptShard;
        for (runs[p.run_first..run_end]) |run| {
            const eco_k = eco_pos.get(run.eco_id) orelse return error.CorruptShard;
            const eco = eco_table[eco_k];
            const range_end = std.math.add(usize, run.range_first, run.range_count) catch return error.CorruptShard;
            if (range_end > ranges.len) return error.CorruptShard;
            const rs = ranges[run.range_first..range_end];
            const rr = raws[run.range_first..range_end];
            var i: usize = 0;
            while (i < rs.len) {
                var j = i + 1;
                while (j < rs.len and rs[j].advisory_idx == rs[i].advisory_idx) j += 1;
                const adv_idx = rs[i].advisory_idx;
                if (adv_idx >= meta.len) return error.CorruptShard;
                const m = meta[adv_idx];
                if (!m.keep) {
                    if (eco_k < dropped_by_eco.len) dropped_by_eco[eco_k] += 1;
                    i = j;
                    continue;
                }
                const rows = try sa.alloc(partition.Row, j - i);
                for (rs[i..j], rr[i..j], rows) |r, raw, *row| row.* = try decodeShardRow(sa, r, raw, strings, keys, lists);
                try out.append(sa, .{
                    .name_hash = p.name_hash,
                    .sub_bucket = @intCast(p.name_hash >> shift),
                    .eco_string = eco.name,
                    .base_eco = partition.baseEcoOf(eco.name),
                    .name = name,
                    .advisory_id = m.id,
                    .aliases = m.aliases,
                    .modified = m.modified,
                    .published_unix = m.published_unix,
                    .summary = m.summary,
                    .cvss_vector = m.cvss_vector,
                    .severity_class = m.severity_class,
                    .severity_source = m.severity_source,
                    .cvss_x10 = m.cvss_x10,
                    .rows = rows,
                });
                i = j;
            }
        }
    }
}

/// One RANGE row (+ its RANGE_RAW twin) back to the `partition.Row`
/// `shard_writer` built it from. Exact-version lists keep only their keys
/// on disk (raw-fallback members were never stored), so their `raw` text
/// comes back empty — `writeShard` never reads it.
fn decodeShardRow(sa: std.mem.Allocator, r: format.RangeRow, raw: format.RangeRawRow, strings: []const u8, keys: []const u8, lists: []const u8) !partition.Row {
    const kind = try format.rangeKindOf(r.kind);
    const scheme = try scheme_mod.fromByte(r.scheme);
    const lo_is_raw = r.flags & format.range_flag_lo_is_raw_string != 0;
    const hi_is_raw = r.flags & format.range_flag_hi_is_raw_string != 0;
    var row: partition.Row = .{
        .kind = kind,
        .scheme = scheme,
        .lo_raw = if (raw.lo_str != format.absent_offset) try format.readString16(strings, raw.lo_str) else null,
        .hi_raw = if (raw.hi_str != format.absent_offset) try format.readString16(strings, raw.hi_str) else null,
        .lo_is_raw_fallback = lo_is_raw,
        .hi_is_raw_fallback = hi_is_raw,
    };
    if (!lo_is_raw and r.lo_key != format.absent_offset) row.lo_key = try format.readKey8(keys, r.lo_key);
    switch (kind) {
        .fixed, .last_affected, .limit => {
            if (!hi_is_raw and r.hi_key != format.absent_offset) row.hi_key = try format.readKey8(keys, r.hi_key);
        },
        .exact_list => {
            const offs = try format.readList(lists, r.hi_key);
            const exact = try sa.alloc(partition.ExactVersion, offs.len);
            for (offs, exact) |off, *ev| ev.* = .{ .raw = "", .key = try format.readKey8(keys, off) };
            row.exact_versions = exact;
        },
        .open => {},
    }
    return row;
}

/// A bounded task pool with no barrier: at most `width` tasks in flight
/// and, when `budget` is given, at most `budget.bytes` of their summed
/// `budget.weights` (a task heavier than the whole budget runs alone), the
/// parent awaits whichever finishes first (`Io.Select`) and admits the
/// next, so memory stays within the budget (design.md §8.9) while no core
/// idles waiting for a wave's slowest member. `spawnFn(pool, ctx, i)`
/// starts task `i` of `n` through `poolSpawn(pool, i, ...)`, whose result
/// carries `i` back so the task's weight can be released; every task
/// still owns its slot exclusively.
const Done = union(enum) { done: u32 };
const Pool = Io.Select(Done);

const Budget = struct {
    bytes: u64,
    /// Per task, indexed like `spawnFn`'s `i`.
    weights: []const u64,
};

fn poolSpawn(pool: *Pool, index: usize, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    const Wrap = struct {
        fn run(idx: u32, a: @TypeOf(args)) u32 {
            @call(.auto, function, a);
            return idx;
        }
    };
    const idx: u32 = @intCast(index);
    pool.concurrent(.done, Wrap.run, .{ idx, args }) catch pool.async(.done, Wrap.run, .{ idx, args });
}

fn runBounded(io: Io, gpa: std.mem.Allocator, width: usize, budget: ?Budget, n: usize, ctx: anytype, comptime spawnFn: fn (*Pool, @TypeOf(ctx), usize) void) !void {
    if (n == 0) return;
    if (budget) |b| std.debug.assert(b.weights.len == n);
    const buf = try gpa.alloc(Done, n);
    defer gpa.free(buf);
    var pool: Pool = .init(io, buf);
    defer pool.cancelDiscard();
    var next: usize = 0;
    var in_flight: usize = 0;
    var in_flight_bytes: u64 = 0;
    while (true) {
        // Admit as many tasks as the width and the budget allow; the
        // first task in flight is always admitted, however heavy.
        while (next < n and in_flight < width) {
            if (budget) |b| {
                if (in_flight > 0 and in_flight_bytes + b.weights[next] > b.bytes) break;
                in_flight_bytes += b.weights[next];
            }
            spawnFn(&pool, ctx, next);
            next += 1;
            in_flight += 1;
        }
        if (in_flight == 0) break;
        const done = try pool.await();
        in_flight -= 1;
        if (budget) |b| in_flight_bytes -= b.weights[done.done];
    }
}

test "runBounded: runs every task, never more than `width` at once, never over the byte budget" {
    const gpa = std.testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const State = struct {
        ran: [37]bool = @splat(false),
        live: std.atomic.Value(u32) = .init(0),
        peak: std.atomic.Value(u32) = .init(0),
        weights: [37]u64 = @splat(3),
        live_bytes: std.atomic.Value(u64) = .init(0),
        peak_bytes: std.atomic.Value(u64) = .init(0),
        fn task(self: *@This(), i: usize) void {
            const now = self.live.fetchAdd(1, .seq_cst) + 1;
            _ = self.peak.fetchMax(now, .seq_cst);
            const bytes = self.live_bytes.fetchAdd(self.weights[i], .seq_cst) + self.weights[i];
            _ = self.peak_bytes.fetchMax(bytes, .seq_cst);
            self.ran[i] = true;
            _ = self.live_bytes.fetchSub(self.weights[i], .seq_cst);
            _ = self.live.fetchSub(1, .seq_cst);
        }
        fn spawn(pool: *Pool, self: *@This(), i: usize) void {
            poolSpawn(pool, i, task, .{ self, i });
        }
    };
    var st: State = .{};
    try runBounded(io, gpa, 4, null, st.ran.len, &st, State.spawn);
    for (st.ran) |r| try std.testing.expect(r);
    try std.testing.expect(st.peak.load(.seq_cst) <= 4);

    // Weighted: 8 wide, but 3-byte tasks under a 7-byte budget admit two
    // at a time; a 20-byte task (over the whole budget) still runs, alone.
    var wst: State = .{};
    wst.weights[0] = 20;
    try runBounded(io, gpa, 8, .{ .bytes = 7, .weights = &wst.weights }, wst.ran.len, &wst, State.spawn);
    for (wst.ran) |r| try std.testing.expect(r);
    try std.testing.expect(wst.peak.load(.seq_cst) <= 2);
    try std.testing.expect(wst.peak_bytes.load(.seq_cst) <= 20);
}

/// design.md §8.9's pool width: how many tasks of `per_task_bytes` fit
/// the memory budget, capped by `parallel`, never below one.
fn waveWidth(parallel: u32, mem_budget: u64, per_task_bytes: u64) usize {
    const by_budget: u64 = @max(1, mem_budget / @max(1, per_task_bytes));
    return @intCast(@max(1, @min(@as(u64, @max(1, parallel)), by_budget)));
}

test "waveWidth: budget caps before parallel does, never below one" {
    const mib = 1024 * 1024;
    try std.testing.expectEqual(@as(usize, 8), waveWidth(8, 384 * mib, 26 * mib));
    try std.testing.expectEqual(@as(usize, 14), waveWidth(64, 384 * mib, 26 * mib));
    try std.testing.expectEqual(@as(usize, 1), waveWidth(8, 1 * mib, 26 * mib));
    try std.testing.expectEqual(@as(usize, 1), waveWidth(0, 384 * mib, 26 * mib));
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
    zent_lens: *std.ArrayList(u32),
    outcomes: *std.ArrayList(EcosystemOutcome),
) !void {
    var slug_buf: [names.max_name_len]u8 = undefined;
    const slug = ecoSlug(&slug_buf, name);
    var zent_len: u32 = 0;
    // Wipe any files this generation's own (now-abandoned) build already
    // wrote for this ecosystem before hard-linking the previous
    // generation's shards in under the same names: a shard-build failure
    // is per-shard-task, so a sibling shard of the *same* ecosystem may
    // already have succeeded and linked its file here (S4 spawns one task
    // per shard, all of one ecosystem's tasks writing into this same
    // directory) before the fault this function is now recovering from.
    // Hard-linking the old generation's `s000.swivys` etc. over that would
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
        // The previous central-directory table describes exactly these
        // shards' zip, so it travels with them (a missing one just means
        // the next update parses this ecosystem in full).
        if (pe.zent_len > 0) {
            if (prev_eco_dir.hardLink(zent.file_name, eco_dir, zent.file_name, io, .{})) {
                zent_len = pe.zent_len;
            } else |err| {
                std.log.warn("db update: {s}: could not carry entries.zent forward ({s})", .{ name, @errorName(err) });
            }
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
    try zent_lens.append(wgpa, zent_len);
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

    const lock = try publish.acquireUpdateLock(io, db_dir);
    defer publish.releaseUpdateLock(io, lock);

    // S0: read CURRENT + previous manifest, if any.
    const prev_current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => null,
        else => |e| return e,
    };
    var prev_manifest_bytes: ?[]align(@alignOf(format.ManifestHeader)) u8 = null;
    var prev_manifest: ?manifest_mod.Manifest = null;
    // Kept open through S4: the incremental path reads the previous
    // `entries.zent` (S1) and shard files (S4) from it.
    var prev_gen_dir: ?Io.Dir = null;
    defer if (prev_gen_dir) |*d| d.close(io);
    if (prev_current) |cur| {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        const gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, cur.generation), .{ .iterate = true });
        prev_gen_dir = gen_dir;
        // 8-byte aligned so `manifest_mod.parse`'s bounds/alignment-checked
        // accessors don't reject a plain-heap-allocated buffer (see
        // `publish.zig`'s `readManifestBytes` for the full explanation).
        prev_manifest_bytes = try gen_dir.readFileAllocOptions(io, "MANIFEST.swivym", wgpa, .unlimited, .of(format.ManifestHeader), null);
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
                    .zent_len = row.zent_len,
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

    // spec 013 T014: `--source trivy-db`/`--source both`. `--ecosystems`
    // (`opts.ecosystems`) applies only to the `osv` source (contracts/
    // cli.md), so a trivy-db-only run drives zero OSV.dev `EcoSlot`s
    // regardless of what `opts.ecosystems` holds.
    const want_trivy_db = opts.source != .osv;
    if (want_trivy_db and opts.db_dir_path == null) return error.MissingDbDirPathForTrivyDb;
    const effective_ecosystems: []const []const u8 = if (opts.source == .trivy_db) &.{} else opts.ecosystems;
    const n_osv = effective_ecosystems.len;
    const n_slots = n_osv + (if (want_trivy_db) @as(usize, 1) else 0);

    // S2's `tmp/<gen>/` path is computed up front (moved ahead of its
    // original S2 spot) so the trivy-db task below — which runs in S1's
    // own `Io.Group`, overlapping OSV.dev's zip fetches instead of
    // serializing after them — already has a pack directory to write
    // into; the existing post-S4 `db_dir.deleteTree(io, tmp_gen_path)`
    // cleans it up exactly like every OSV.dev ecosystem's own pack dir.
    var tmp_gen_buf: ["tmp/".len + current_mod.gen_dir_name_len]u8 = undefined;
    const tmp_gen_path = blk: {
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        const gen_name = current_mod.formatGenDir(&gbuf, claimed.generation);
        break :blk std.fmt.bufPrint(&tmp_gen_buf, "tmp/{s}", .{gen_name["gen-".len..]}) catch unreachable;
    };

    // S1: one task per base ecosystem (fetch + central-directory listing),
    // plus (spec 013) one more task for trivy-db when requested.
    const t_fetch_start = Io.Clock.awake.now(io);
    const slots = try wgpa.alloc(EcoSlot, n_slots);
    defer wgpa.free(slots);
    for (slots[0..n_osv], effective_ecosystems) |*s, name| s.* = .{ .arena = .init(std.heap.smp_allocator), .entries_arena = .init(std.heap.smp_allocator), .name = name };
    defer for (slots) |*s| {
        if (s.trivy_ingest) |*ir| ir.deinit(s.arena.allocator());
        s.entries_arena.deinit();
        s.arena.deinit();
    };

    // Only used when `want_trivy_db`; declared here (not inside the `if`
    // below) so it stays open through S4's shard build, closed by the
    // same generic `pack_dirs` cleanup `defer` the OSV.dev path already
    // has.
    var trivy_pack_dir: ?Io.Dir = null;
    var trivy_scratch_path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var trivy_ctx: TrivyDbCtx = undefined;
    if (want_trivy_db) {
        slots[n_osv] = .{ .arena = .init(std.heap.smp_allocator), .entries_arena = .init(std.heap.smp_allocator), .name = trivy_db_base_name };

        var slug_buf: [names.max_name_len]u8 = undefined;
        var path_buf: [tmp_gen_buf.len + 1 + names.max_name_len]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}-src", .{ tmp_gen_path, ecoSlug(&slug_buf, trivy_db_base_name) });
        trivy_pack_dir = try db_dir.createDirPathOpen(io, path, .{});

        var trivy_cache_dir = try cache_dir.createDirPathOpen(io, "trivydb", .{});
        defer trivy_cache_dir.close(io);
        const scratch_path = try std.fmt.bufPrint(&trivy_scratch_path_buf, "{s}/cache/trivydb", .{opts.db_dir_path.?});
        trivy_ctx = .{ .scratch_dir_path = scratch_path, .pack_dir = trivy_pack_dir.?, .pack_buffer_bytes = opts.pack_buffer_bytes, .image_ref_override = opts.trivy_db_image_ref_override };
    }

    {
        const s1_ctx: S1Ctx = .{
            .base_url = opts.base_url,
            .cache_dir = cache_dir,
            .claimed_dir = claimed.dir,
            .prev_gen_dir = prev_gen_dir,
            .incremental = opts.incremental,
            .max_change_ratio = opts.incremental_max_change_ratio,
        };
        var group: Io.Group = .init;
        for (slots[0..n_osv], effective_ecosystems, 0..) |*s, name, i| {
            var prev = prev_by_name.get(name);
            if (prev) |*p| p.plan_reusable = planReusable(p.*, i);
            spawn(&group, io, ecosystemTask, .{ io, s1_ctx, prev, s });
        }
        if (want_trivy_db) spawn(&group, io, trivyDbEcoTask, .{ io, trivy_ctx, &slots[n_osv] });
        try group.await(io);
    }
    timings.fetch_ns = elapsedNs(io, t_fetch_start);
    timings.ecosystem_tasks = slots.len;

    // S2: K parse slices per changed ecosystem through a bounded pool. Packs
    // go to `tmp/<gen>/<slug>/` (design.md §3.6); the whole `tmp/<gen>/`
    // tree is removed once S4 no longer needs it (and again by
    // `publish.zig`'s P4 / `gc` on any path that skips this one).
    const t_partition_start = Io.Clock.awake.now(io);
    var pack_dirs = try wgpa.alloc(?Io.Dir, slots.len);
    defer wgpa.free(pack_dirs);
    @memset(pack_dirs, null);
    if (want_trivy_db) pack_dirs[n_osv] = trivy_pack_dir;
    defer {
        for (pack_dirs) |d| if (d) |dd| dd.close(io);
        db_dir.deleteTree(io, tmp_gen_path) catch {};
        // Another live builder may own an entry under `tmp/` (not while we
        // hold `UPDATE.lock`, but a dead one's leftovers are `gc`'s job);
        // only an empty `tmp/` goes.
        db_dir.deleteDir(io, "tmp") catch {};
    }

    var parse_slots: std.ArrayList(ParseSlot) = .empty;
    defer parse_slots.deinit(wgpa);
    defer for (parse_slots.items) |*ps| ps.arena.deinit();
    for (slots[0..n_osv], 0..) |*s, i| {
        if (s.err != null or s.carry_forward != null) continue;
        var slug_buf: [names.max_name_len]u8 = undefined;
        var path_buf: [tmp_gen_buf.len + 1 + names.max_name_len]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ tmp_gen_path, ecoSlug(&slug_buf, s.name) });
        pack_dirs[i] = try db_dir.createDirPathOpen(io, path, .{});

        const n = s.entries.len;
        const k: usize = @max(1, @min(@as(usize, @max(1, opts.parallel)), n / entries_per_parse_slice));
        const per = (n + k - 1) / k;
        var start: usize = 0;
        var slice_index: u16 = 0;
        while (start < n or slice_index == 0) : (slice_index += 1) {
            const end = @min(n, start + @max(per, 1));
            try parse_slots.append(wgpa, .{
                .arena = .init(std.heap.smp_allocator),
                .eco_index = i,
                .slice_index = slice_index,
                .entries = s.entries[start..end],
            });
            start = end;
            if (n == 0) break;
        }
    }
    // Largest slices first, so the pool's tail (the last tasks to start)
    // is made of the small ones.
    std.mem.sort(ParseSlot, parse_slots.items, {}, struct {
        fn lessThan(_: void, a: ParseSlot, b: ParseSlot) bool {
            return a.entries.len > b.entries.len;
        }
    }.lessThan);

    const w2 = waveWidth(opts.parallel, opts.mem_budget, opts.pack_buffer_bytes + parse_task_overhead_bytes);
    {
        const Ctx = struct {
            io: Io,
            cache_dir: Io.Dir,
            pack_dirs: []const ?Io.Dir,
            slots: []EcoSlot,
            parse_slots: []ParseSlot,
            pack_buffer_bytes: usize,
            fn spawnOne(pool: *Pool, c: @This(), i: usize) void {
                const ps = &c.parse_slots[i];
                const s = &c.slots[ps.eco_index];
                poolSpawn(pool, i, parseTask, .{ c.io, std.heap.smp_allocator, c.cache_dir, c.pack_dirs[ps.eco_index].?, s.fetch_result.?.zip_path, s.name, c.pack_buffer_bytes, ps });
            }
        };
        const ctx: Ctx = .{ .io = io, .cache_dir = cache_dir, .pack_dirs = pack_dirs, .slots = slots, .parse_slots = parse_slots.items, .pack_buffer_bytes = @intCast(opts.pack_buffer_bytes) };
        try runBounded(io, wgpa, w2, null, parse_slots.items.len, ctx, Ctx.spawnOne);
    }
    timings.parse_tasks = parse_slots.items.len;

    // Merge each ecosystem's slices (parent, after await): stats, packs,
    // and the exact-ecosystem counts whose provisional per-task identity
    // becomes one manifest-wide id in S3. The listings are done with.
    {
        var merged_counts = try wgpa.alloc(?std.StringHashMap(u32), slots.len);
        @memset(merged_counts, null);
        var pack_lists = try wgpa.alloc(std.ArrayList(partition.PackInfo), slots.len);
        @memset(pack_lists, .empty);
        for (parse_slots.items) |*ps| {
            const s = &slots[ps.eco_index];
            if (ps.err) |err| {
                if (s.err == null) s.err = err;
                continue;
            }
            s.stats.add(ps.stats);
            try pack_lists[ps.eco_index].appendSlice(wgpa, ps.packs);
            if (merged_counts[ps.eco_index] == null) merged_counts[ps.eco_index] = .init(wgpa);
            const m = &merged_counts[ps.eco_index].?;
            for (ps.eco_counts) |c| {
                const gop = try m.getOrPut(c.name);
                if (!gop.found_existing) gop.value_ptr.* = 0;
                gop.value_ptr.* += c.count;
            }
        }
        for (slots[0..n_osv], 0..) |*s, i| {
            s.inflated = @intCast(s.entries.len);
            s.entries = &.{};
            _ = s.entries_arena.reset(.free_all);
            if (s.err != null or s.carry_forward != null) continue;
            s.packs = pack_lists[i].items;
            if (merged_counts[i]) |*m| {
                const list = try wgpa.alloc(shard_writer.EcoCount, m.count());
                var it = m.iterator();
                var j: usize = 0;
                while (it.next()) |kv| : (j += 1) list[j] = .{ .name = kv.key_ptr.*, .count = kv.value_ptr.* };
                s.eco_counts = list;
            }
            // Sub-bucket hints for this run's `.zent` (spec 008 F002):
            // decode the records this run just parsed (every one on the
            // full path, the changed+added subset on the incremental one —
            // whatever `s.packs` holds) once, purely to learn which
            // sub-buckets each advisory id routed to; ids this run didn't
            // touch keep whatever the previous table already knew. Skipped
            // when the listing wasn't diffable this run either (no table
            // to attach hints to).
            if (s.zent_entries.len > 0) {
                var fresh = buildFreshSubBucketHints(wgpa, io, pack_dirs[i].?, s.packs) catch |err| blk: {
                    std.log.warn("db update: {s}: could not compute sub-bucket hints ({s}); entries.zent will need a scan next time", .{ s.name, @errorName(err) });
                    break :blk null;
                };
                if (fresh) |*f| {
                    defer f.deinit();
                    zent.mergeSubBucketHints(s.zent_entries, f, s.prev_zent_entries);
                    // Upgrade a *changed* drop hash's hint from this run's
                    // own fresh records (spec 008 F002): the previous
                    // table's hint for it can be `sub_buckets_overflow`
                    // (an old-format table, or an advisory that used to
                    // affect more than `zent.max_sub_bucket_hints`
                    // packages) even though this run's own parse resolves
                    // it exactly — every changed id was necessarily just
                    // parsed (it's in `s.packs`), so `f` always has an
                    // entry for it. A removed id has no fresh data to
                    // upgrade from and keeps the previous table's hint.
                    if (s.incremental) |inc| {
                        for (inc.drop_hashes[0..inc.changed], inc.drop_hints[0..inc.changed]) |h, *hint| {
                            if (f.get(h)) |fh| hint.* = fh;
                        }
                    }
                }
            }
        }
    }

    // S3: assign global eco ids + plan shards (parent, serial).
    const EcoPlan = struct {
        base_eco_id: u16,
        name: []const u8,
        eco_table: []shard_writer.EcoEntry,
        plans: []shard_writer.ShardPlan,
        bucket_bytes: shard_writer.BucketBytes,
        slots: []ShardSlot,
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

    // Shards are sized so `parallel` of them fit the memory budget at
    // once (smaller shards keep S4 as wide as the core count); only below
    // `min_effective_shard_bytes` does the budget narrow S4 instead.
    const effective_shard_bytes: u64 = @max(
        @min(opts.shard_bytes, min_effective_shard_bytes),
        @min(opts.shard_bytes, opts.mem_budget / (shard_task_bytes_factor * @max(1, opts.parallel))),
    );
    // `bytes`: new record bytes in the shard's bucket range (an incremental
    // task rebuilds when this is non-zero). `weight`: what the task will
    // hold in memory — the same, or the previous shard file it merges,
    // whichever is larger — used to order the pool and to size its width.
    const ShardTask = struct { eco_index: usize, shard_index: usize, bytes: u64, weight: u64 };
    var shard_tasks: std.ArrayList(ShardTask) = .empty;
    defer shard_tasks.deinit(wgpa);
    for (slots, 0..) |*s, i| {
        if (s.err != null or s.carry_forward != null) continue;
        const bucket_bytes = shard_writer.bucketBytesOfPacks(s.packs);
        var eco_table: []shard_writer.EcoEntry = undefined;
        var plans: []shard_writer.ShardPlan = undefined;
        if (s.incremental) |inc| {
            // The previous eco ids stay (hard-linked shards' RUN rows name
            // them); strings first seen this run get fresh ids. Counts
            // are previous + new for now, minus what S4 drops (below).
            const merged = try mergeEcoTable(wgpa, @intCast(i), prev_manifest.?, inc.prev.ecos, s.eco_counts, next_eco_id);
            eco_table = merged.entries;
            next_eco_id = merged.next_eco_id;
            plans = try wgpa.alloc(shard_writer.ShardPlan, inc.prev.shards.len);
            for (inc.prev.shards, plans) |srow, *pl| pl.* = .{ .bucket_lo = srow.bucket_lo, .bucket_hi = srow.bucket_hi };
        } else {
            const eco_result = try shard_writer.buildEcoTable(wgpa, @intCast(i), s.eco_counts, next_eco_id);
            next_eco_id = eco_result.next_eco_id;
            eco_table = eco_result.entries;
            plans = try shard_writer.planShards(wgpa, &bucket_bytes, .{ .shard_bytes = effective_shard_bytes, .cpu_count = opts.parallel, .shards_override = opts.shards });
        }
        const shard_slots = try wgpa.alloc(ShardSlot, plans.len);
        @memset(shard_slots, .{});
        if (s.incremental != null) for (shard_slots) |*sl| {
            sl.dropped_by_eco = try wgpa.alloc(u32, eco_table.len);
            @memset(sl.dropped_by_eco, 0);
        };
        eco_plans[i] = .{ .base_eco_id = @intCast(i), .name = s.name, .eco_table = eco_table, .plans = plans, .bucket_bytes = bucket_bytes, .slots = shard_slots };
        for (plans, 0..) |sp, shard_index| {
            var bytes: u64 = 0;
            for (sp.bucket_lo..@as(usize, sp.bucket_hi) + 1) |b| bytes += bucket_bytes[b];
            var weight = bytes;
            if (s.incremental) |inc| weight = @max(weight, inc.prev.shards[shard_index].file_len);
            try shard_tasks.append(wgpa, .{ .eco_index = i, .shard_index = shard_index, .bytes = bytes, .weight = weight });
        }
    }
    timings.partition_ns = elapsedNs(io, t_partition_start);

    // S4: one task per shard across every changed ecosystem, largest
    // first, through the memory-budgeted pool (design.md §8.4's `W`).
    const t_shard_start = Io.Clock.awake.now(io);
    std.mem.sort(ShardTask, shard_tasks.items, {}, struct {
        fn lessThan(_: void, a: ShardTask, b: ShardTask) bool {
            return a.weight > b.weight;
        }
    }.lessThan);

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
    var prev_eco_dirs = try wgpa.alloc(?Io.Dir, slots.len);
    defer wgpa.free(prev_eco_dirs);
    @memset(prev_eco_dirs, null);
    defer for (prev_eco_dirs) |d| if (d) |dd| dd.close(io);
    for (slots, 0..) |*s, i| {
        if (eco_plans[i] == null) continue;
        var slug_buf: [names.max_name_len]u8 = undefined;
        const slug = ecoSlug(&slug_buf, s.name);
        eco_dirs[i] = try claimed.dir.createDirPathOpen(io, slug, .{});
        if (s.incremental != null) prev_eco_dirs[i] = try prev_gen_dir.?.openDir(io, slug, .{});
        // Now that the post-S2 merge has filled in sub-bucket hints (spec
        // 008 F002), `entries.zent` is finally written (S1 only built the
        // in-memory rows — see `EcoSlot.zent_entries`'s doc comment).
        if (s.zent_entries.len > 0) {
            s.zent_len = zent.write(std.heap.smp_allocator, io, eco_dirs[i].?, zent.file_name, s.zent_entries, s.fetch_result.?.blake3) catch |err| blk: {
                std.log.warn("db update: {s}: could not write entries.zent ({s}); the next update will parse in full", .{ s.name, @errorName(err) });
                break :blk 0;
            };
        }
    }

    // A reused previous plan (incremental path: shards sized by an earlier
    // run's `--parallel`/`--shard-bytes`) or a hot sub-bucket (one
    // package name with thousands of advisories — Ubuntu's kernel) makes
    // a task far bigger than `effective_shard_bytes`, and largest-first
    // ordering would start `w4` such tasks together (2.4 GB measured on
    // the real corpus at `--parallel 4`). So the pool is byte-budgeted:
    // `w4` is the count cap and `task_bytes` (the 8× estimate per task)
    // must sum to at most `mem_budget` in flight; a task heavier than the
    // whole budget runs alone (design.md §8.9).
    const w4 = waveWidth(opts.parallel, opts.mem_budget, shard_task_bytes_factor * effective_shard_bytes);
    const task_bytes = try wgpa.alloc(u64, shard_tasks.items.len);
    defer wgpa.free(task_bytes);
    for (shard_tasks.items, task_bytes) |t, *b| b.* = shard_task_bytes_factor * @max(t.weight, 1);
    {
        const Ctx = struct {
            io: Io,
            wgpa: std.mem.Allocator,
            slots: []EcoSlot,
            eco_plans: []const ?EcoPlan,
            eco_dirs: []const ?Io.Dir,
            prev_eco_dirs: []const ?Io.Dir,
            pack_dirs: []const ?Io.Dir,
            tasks: []const ShardTask,
            generation: u64,
            fn spawnOne(pool: *Pool, c: @This(), i: usize) void {
                const st = c.tasks[i];
                const s = &c.slots[st.eco_index];
                const plan = c.eco_plans[st.eco_index].?;
                var file_name_buf: [shard_file_name_len]u8 = undefined;
                const file_name = shardFileName(&file_name_buf, @intCast(st.shard_index));
                const shard_opts: shard_writer.WriteShardOptions = .{
                    .gpa = std.heap.smp_allocator,
                    .io = c.io,
                    .dir = c.eco_dirs[st.eco_index].?,
                    .file_name = c.wgpa.dupe(u8, file_name) catch {
                        plan.slots[st.shard_index].err = error.OutOfMemory;
                        return;
                    },
                    .base_eco_id = plan.base_eco_id,
                    .shard_index = @intCast(st.shard_index),
                    .plan = plan.plans[st.shard_index],
                    .source = .{ .packs = .{ .dir = c.pack_dirs[st.eco_index].?, .packs = s.packs } },
                    .eco_table = plan.eco_table,
                    .default_scheme = partition.nativeSchemeForBase(s.name),
                    .name_norm = @bitCast(names.normFor(s.name)),
                    .built_generation = c.generation,
                    .built_unix_ns = nowNs(c.io),
                    .upstream_zip_blake3 = if (s.fetch_result) |fr| fr.blake3 else [_]u8{0} ** 32,
                };
                if (s.incremental) |inc| {
                    const prev_row = inc.prev.shards[st.shard_index];
                    var merge_opts = shard_opts;
                    merge_opts.source = .{ .records = &.{} };
                    merge_opts.previous = .{ .body_blake3 = prev_row.body_blake3, .built_generation = prev_row.built_generation };
                    merge_opts.previous_dir = c.prev_eco_dirs[st.eco_index].?;
                    const args: IncrementalShardArgs = .{
                        .io = c.io,
                        .gpa = std.heap.smp_allocator,
                        .prev_eco_dir = c.prev_eco_dirs[st.eco_index].?,
                        .prev_row = prev_row,
                        .drop_hashes = inc.drop_hashes,
                        .drop_hints = inc.drop_hints,
                        .packs = .{ .dir = c.pack_dirs[st.eco_index].?, .packs = s.packs },
                        .new_bytes = st.bytes,
                        .write = merge_opts,
                    };
                    poolSpawn(pool, i, incrementalShardTask, .{ args, &plan.slots[st.shard_index] });
                    return;
                }
                poolSpawn(pool, i, shardTask, .{ shard_opts, &plan.slots[st.shard_index] });
            }
        };
        const ctx: Ctx = .{ .io = io, .wgpa = wgpa, .slots = slots, .eco_plans = eco_plans, .eco_dirs = eco_dirs, .prev_eco_dirs = prev_eco_dirs, .pack_dirs = pack_dirs, .tasks = shard_tasks.items, .generation = claimed.generation };
        try runBounded(io, wgpa, w4, .{ .bytes = opts.mem_budget, .weights = task_bytes }, shard_tasks.items.len, ctx, Ctx.spawnOne);
    }
    timings.shard_build_ns = elapsedNs(io, t_shard_start);
    timings.shard_tasks = shard_tasks.items.len;

    // The packs have served their purpose; drop them before the manifest
    // is assembled so a crash from here on leaves nothing under `tmp/`.
    for (pack_dirs) |*d| if (d.*) |dd| {
        dd.close(io);
        d.* = null;
    };
    db_dir.deleteTree(io, tmp_gen_path) catch {};
    db_dir.deleteDir(io, "tmp") catch {};

    // Assemble BASE_ECO/ECO/SHARD inputs and hard-link carried-forward
    // ecosystems' previous shards into the new generation (design.md
    // §7.2 case 1/3).
    var bases: std.ArrayList(publish.BaseEcoInput) = .empty;
    defer bases.deinit(wgpa);
    // In lockstep with `bases`: the `BASE_ECO.zent_len` each row gets.
    var zent_lens: std.ArrayList(u32) = .empty;
    defer zent_lens.deinit(wgpa);
    var outcomes: std.ArrayList(EcosystemOutcome) = .empty;
    defer outcomes.deinit(wgpa);
    var any_failed = false;
    var work: Work = .{};

    for (slots, 0..) |*s, i| {
        if (s.carry_forward) |pe| {
            const status: format.BaseEcoStatus = if (s.carry_forward_after_failure) .carried_forward_after_failure else .carried_forward;
            if (s.carry_forward_after_failure) any_failed = true;
            try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, status, &bases, &zent_lens, &outcomes);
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
                try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, .carried_forward_after_failure, &bases, &zent_lens, &outcomes);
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
            const sl = &plan.slots[k];
            if (sl.err) |_| {
                task_failed = true;
                continue;
            }
            shard_rows[k] = sl.row;
            total_adv += sl.row.advisory_count;
        }

        if (task_failed) {
            any_failed = true;
            // Same reasoning as the parse-failure branch above, for a
            // shard-build-stage failure (design.md failure-mode #10 also
            // names "fails the encoder consistency check"; an injected
            // test fault behaves identically here).
            if (prev_by_name.get(s.name)) |pe| {
                try appendCarriedForward(io, wgpa, db_dir, claimed.dir, prev_current, prev_manifest.?, s.name, pe, .carried_forward_after_failure, &bases, &zent_lens, &outcomes);
            } else {
                try outcomes.append(wgpa, .{ .name = s.name, .status = .carried_forward_after_failure, .shard_count = 0, .advisory_count = 0, .err_name = "ShardBuildFailed" });
            }
            continue;
        }

        var outcome: EcosystemOutcome = .{ .name = s.name, .status = .fresh, .shard_count = @intCast(n_shards), .advisory_count = total_adv, .entries_inflated = s.inflated };
        var dropped_git_ranges = s.stats.dropped_git_ranges;
        var raw_fallback_rows = s.stats.raw_fallback_rows;
        if (s.incremental) |inc| {
            // Exact per-eco counts: every dropped advisory lived in a
            // rebuilt shard, whose task counted its records per eco.
            for (plan.eco_table, 0..) |*e, k| {
                var dropped: u32 = 0;
                for (plan.slots) |sl| if (k < sl.dropped_by_eco.len) {
                    dropped += sl.dropped_by_eco[k];
                };
                e.advisory_count -|= dropped;
            }
            // The two data-quality counters are not recoverable from
            // shards (raw-fallback list members are never stored), so
            // they carry the previous value plus this run's: an upper
            // bound, informational only (`db status`).
            dropped_git_ranges += inc.prev.row.dropped_git_ranges;
            raw_fallback_rows += inc.prev.row.raw_fallback_rows;
            outcome.incremental = true;
            outcome.changed = inc.changed;
            outcome.added = inc.added;
            outcome.removed = inc.removed;
            for (plan.slots) |sl| {
                if (sl.rebuilt) outcome.shards_rebuilt += 1 else outcome.shards_linked += 1;
                if (sl.scanned) outcome.shards_scanned += 1;
                if (sl.hint_ruled_out) outcome.shards_hint_ruled_out += 1;
            }
            work.incremental_ecosystems += 1;
        } else {
            outcome.shards_rebuilt = @intCast(n_shards);
        }
        work.zip_entries += s.entry_count;
        work.entries_inflated += outcome.entries_inflated;
        work.shards_rebuilt += outcome.shards_rebuilt;
        work.shards_linked += outcome.shards_linked;
        work.shards_scanned += outcome.shards_scanned;
        work.shards_hint_ruled_out += outcome.shards_hint_ruled_out;

        const eco_inputs = try wgpa.alloc(publish.EcoInput, plan.eco_table.len);
        for (plan.eco_table, eco_inputs) |e, *out| {
            out.* = .{ .name = e.name, .eco_id = e.eco_id, .scheme = e.scheme, .advisory_count = e.advisory_count };
        }

        // spec 013: the trivy-db slot has no `fetch_result` at all (it
        // isn't an OSV.dev zip) — every zip-provenance field below simply
        // takes its `BaseEcoInput` default (0/null) for it, exactly like
        // `shard_opts.upstream_zip_blake3` already does a few stages
        // earlier.
        const dl = s.fetch_result;
        try bases.append(wgpa, .{
            .name = s.name,
            .default_scheme = partition.nativeSchemeForBase(s.name),
            .name_norm = @bitCast(names.normFor(s.name)),
            .status = .fresh,
            .upstream_last_modified_unix = if (dl) |d| @intCast(d.last_modified_unix orelse 0) else 0,
            .upstream_zip_len = if (dl) |d| d.len else 0,
            .built_generation = claimed.generation,
            .built_unix_ns = nowNs(io),
            .upstream_zip_blake3 = if (dl) |d| d.blake3 else [_]u8{0} ** 32,
            .upstream_url = null,
            .upstream_etag = if (dl) |d| d.etag else null,
            .zip_entry_count = s.entry_count,
            .dropped_git_ranges = dropped_git_ranges,
            .raw_fallback_rows = raw_fallback_rows,
            .ecos = eco_inputs,
            .shards = shard_rows,
        });
        try zent_lens.append(wgpa, s.zent_len);
        try outcomes.append(wgpa, outcome);
    }

    const assembled = try publish.buildManifestBytes(wgpa, .{
        .generation = claimed.generation,
        .previous_generation = if (prev_current) |c| c.generation else 0,
        .built_unix_ns = nowNs(io),
        .bases = bases.items,
    });
    defer wgpa.free(assembled);
    // Stamp `BASE_ECO.zent_len` (format minor 1) and re-encode; the
    // trailer and header CRC are recomputed by `manifest_mod.encode`.
    const manifest_bytes = blk: {
        const parsed = try manifest_mod.parse(assembled);
        const rows = try wgpa.dupe(format.BaseEcoRow, parsed.base_ecos);
        defer wgpa.free(rows);
        std.debug.assert(rows.len == zent_lens.items.len);
        for (rows, zent_lens.items) |*r, zl| r.zent_len = zl;
        break :blk try manifest_mod.reencode(wgpa, parsed, rows);
    };
    defer wgpa.free(manifest_bytes);

    // spec 013 T018/T019: the `TRIVYDB` sidecar (data-source attribution +
    // metadata.json freshness fields), written only when this run actually
    // ingested trivy-db (never for a plain `--source osv` run, matching
    // `SOURCE`'s own "absent for a locally-built generation" contract) and
    // only when the trivy-db task actually succeeded (`s.err`/`carry_forward`
    // above leave both fields `null`, so a failed or carried-forward trivy-db
    // slot simply writes no sidecar rather than a stale or empty one).
    if (want_trivy_db) {
        const s = &slots[n_osv];
        if (s.trivy_ingest) |ir| {
            if (s.trivy_metadata) |md| {
                try trivydb_sidecar.write(wgpa, io, claimed.dir, md, ir.data_sources);
            }
        }
    }

    const t_publish_start = Io.Clock.awake.now(io);
    claim_ok = false; // `publish` consumes/releases `claimed.building` itself from here
    try publish.publish(io, db_dir, claimed, manifest_bytes);
    try publish.gc(wgpa, io, db_dir, .{ .grace_ns = opts.gc_grace_ns });
    timings.publish_ns = elapsedNs(io, t_publish_start);

    return .{
        .generation = claimed.generation,
        .outcomes = try gpa.dupe(EcosystemOutcome, outcomes.items),
        .any_failed = any_failed,
        .timings = if (opts.timings) timings else null,
        .work = work,
    };
}

/// The incremental path's eco table (design.md §4.1): the previous
/// generation's ECO rows for this base ecosystem keep their ids and
/// names (hard-linked shards reference them), every exact ecosystem
/// string first seen this run gets the next free id, and counts are
/// previous + new (the parent subtracts what S4 dropped afterwards).
/// Sorted by name like `shard_writer.buildEcoTable`.
fn mergeEcoTable(
    gpa: std.mem.Allocator,
    base_eco_id: u16,
    prev_manifest: manifest_mod.Manifest,
    prev_ecos: []const format.EcoRow,
    counts: []const shard_writer.EcoCount,
    starting_eco_id: u16,
) !shard_writer.EcoTableResult {
    var entries: std.ArrayList(shard_writer.EcoEntry) = .empty;
    var by_name: std.StringHashMap(usize) = .init(gpa);
    defer by_name.deinit();
    for (prev_ecos) |er| {
        const name = try prev_manifest.name(er.name_off);
        try by_name.put(name, entries.items.len);
        try entries.append(gpa, .{ .eco_id = er.eco_id, .base_eco_id = base_eco_id, .scheme = try scheme_mod.fromByte(er.scheme), .name = name, .advisory_count = er.advisory_count });
    }
    var next = starting_eco_id;
    for (counts) |c| {
        if (by_name.get(c.name)) |k| {
            entries.items[k].advisory_count += c.count;
        } else {
            try by_name.put(c.name, entries.items.len);
            try entries.append(gpa, .{ .eco_id = next, .base_eco_id = base_eco_id, .scheme = partition.nativeSchemeForBase(partition.baseEcoOf(c.name)), .name = c.name, .advisory_count = c.count });
            next += 1;
        }
    }
    const items = try entries.toOwnedSlice(gpa);
    std.mem.sort(shard_writer.EcoEntry, items, {}, struct {
        fn lessThan(_: void, a: shard_writer.EcoEntry, b: shard_writer.EcoEntry) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);
    return .{ .entries = items, .next_eco_id = next };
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
// invariants item 7 asks for — a reader/`swivy db verify` on the
// surviving generation, a following `db update` recovering cleanly, and
// `gc` leaving no torn or orphaned state — using these three helpers.
// ---------------------------------------------------------------------

/// Runs the real `swivy db verify` CLI subcommand (`cli.zig`) against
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

    const args = [_][:0]const u8{ "swivy", "db", "verify", "--db-dir", db_dir_path };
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
    // completes rather than returning `error.InjectedFault`. The
    // incremental path is disabled for this round: the zip's entries are
    // byte-identical to round 1's, so it would hard-link every shard and
    // never reach the shard-link fault point this test is about.
    const debian_zip2 = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes2 = [_]RouteResponse{.{ .path = "/Debian/all.zip", .zip = debian_zip2, .etag = "\"debian-v2\"" }};
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &routes2, &.{}, 1);
    publish.fault_point = .after_shard_link;
    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv2.base_url, .ecosystems = &.{"Debian"}, .parallel = 1, .incremental = false });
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

    // `.before_manifest_link` fires after MANIFEST.swivym's bytes are
    // written and synced to its private temp name but before that temp
    // file is ever linked in as "MANIFEST.swivym" — nothing about this
    // attempt is observable to a reader yet.
    publish.fault_point = .before_manifest_link;
    const faulted = runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    publish.fault_point = null;
    try testing.expectError(error.InjectedFault, faulted);

    // (a) A reader still sees the OLD generation, completely untouched,
    // and `swivy db verify` reports it clean.
    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(result1.generation, current.generation);
    try verifyDbDirClean(arena, io, &tmp);

    // The abandoned attempt's own directory has no `MANIFEST.swivym` at all
    // (the fault fired before `link()`), so it can never be mistaken for
    // a complete generation by a future reader or by `gc`.
    const abandoned_generation = result1.generation + 1;
    {
        var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var abandoned_dir = try db_dir.openDir(io, current_mod.formatGenDir(&name_buf, abandoned_generation), .{});
        defer abandoned_dir.close(io);
        try testing.expectError(error.FileNotFound, abandoned_dir.access(io, "MANIFEST.swivym", .{}));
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
    // itself genuinely landed) and `swivy db verify` reports it clean.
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

// ---------------------------------------------------------------------
// Incremental update tests (spec 008 T005, design.md §8.7 level 2)
// ---------------------------------------------------------------------

const reader = @import("reader.zig");
const match_mod = @import("match.zig");
const types = @import("../types.zig");
const osrelease = @import("../osrelease.zig");

fn readFixture(arena: std.mem.Allocator, io: Io, eco_dir: []const u8, name: []const u8) ![]const u8 {
    var path_buf: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "testdata/osv-corpus/{s}/{s}", .{ eco_dir, name });
    return Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited);
}

/// DSA-1234-1 with a later fix and `modified` date: same id, same
/// package, different bytes — a *changed* central-directory entry.
const dsa_1234_v2 =
    \\{"id":"DSA-1234-1","summary":"openssl: fixed-range advisory (revised)","modified":"2024-06-01T00:00:00Z","published":"2024-02-15T00:00:00Z","aliases":["CVE-2024-0001"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u3"}]}]}]}
;
/// A brand-new advisory on a package no other fixture names.
const dsa_5555_v3 =
    \\{"id":"DSA-5555-1","summary":"zlib: new advisory","modified":"2024-07-01T00:00:00Z","published":"2024-06-30T00:00:00Z","aliases":["CVE-2024-5555"],"affected":[{"package":{"ecosystem":"Debian:12","name":"zlib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.2.13.dfsg-2"}]}]}]}
;

fn manifestOfGeneration(arena: std.mem.Allocator, io: Io, db_dir: Io.Dir, generation: u64) !manifest_mod.Manifest {
    var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
    var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, generation), .{});
    defer gen_dir.close(io);
    const bytes = try gen_dir.readFileAllocOptions(io, "MANIFEST.swivym", arena, .unlimited, .of(format.ManifestHeader), null);
    return manifest_mod.parse(bytes);
}

fn baseRowNamed(m: manifest_mod.Manifest, name: []const u8) !format.BaseEcoRow {
    for (m.base_ecos) |row| if (std.mem.eql(u8, try m.name(row.name_off), name)) return row;
    return error.TestExpectedBaseEco;
}

fn outcomeNamed(result: Result, name: []const u8) !EcosystemOutcome {
    for (result.outcomes) |o| if (std.mem.eql(u8, o.name, name)) return o;
    return error.TestExpectedOutcome;
}

/// Every `(package, advisory id, fixed version)` `match.zig` reports for
/// `packages` on a Debian 12 image against the database in `tmp`, sorted.
fn matchSummary(arena: std.mem.Allocator, gpa: std.mem.Allocator, io: Io, tmp: *testing.TmpDir, packages: []const types.Package) ![]const []const u8 {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_path = try std.fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    var db = try reader.open(gpa, io, db_path, .{});
    defer db.close();
    const os_release: osrelease.OsRelease = .{ .family = "debian", .version_id = "12", .pretty_name = "", .id_like = "" };
    const result = try match_mod.match(arena, gpa, io, &db, packages, os_release, .{ .parallel = 1 });
    var lines: std.ArrayList([]const u8) = .empty;
    for (result.findings) |f| for (f.vulns) |v| {
        try lines.append(arena, try std.fmt.allocPrint(arena, "{s}|{s}|{s}", .{ f.package.name, v.id, v.fixed_version orelse "-" }));
    };
    std.mem.sort([]const u8, lines.items, {}, struct {
        fn lessThan(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);
    return lines.items;
}

fn expectSameLines(a: []const []const u8, b: []const []const u8) !void {
    try testing.expectEqual(a.len, b.len);
    for (a, b) |x, y| try testing.expectEqualStrings(x, y);
}

test "runUpdate: incremental update inflates only the changed entries, rebuilds only their shards, hard-links the rest, and equals a full rebuild" {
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

    // 64 shards over 1024 sub-buckets so a two-package ecosystem has many
    // shards that a one-advisory change must leave alone. One changed
    // entry of three is above the default 30 % change limit, which this
    // corpus is far too small to be meaningful for, so it is lifted.
    const n_shards: u32 = 64;
    const eco_list = [_][]const u8{ "Debian", "Alpine" };
    const base_opts: Options = .{ .base_url = "", .ecosystems = &eco_list, .parallel = 2, .shards = n_shards, .incremental_max_change_ratio = 1.0 };
    var round_opts = base_opts;
    const alpine_zip = try buildEcoZip(arena, io, "Alpine", &alpine_names);
    const dsa_1234_v1 = try readFixture(arena, io, "Debian", "DSA-1234-1.json");
    const dsa_9999 = try readFixture(arena, io, "Debian", "DSA-9999-1.json");
    const ghsa_multi = try readFixture(arena, io, "Debian", "GHSA-multi-eco.json");

    // v1: the fixture corpus as committed.
    const debian_v1 = try zipcd.buildZip(arena, &.{
        .{ .name = "DSA-1234-1.json", .data = dsa_1234_v1 },
        .{ .name = "DSA-9999-1.json", .data = dsa_9999 },
        .{ .name = "GHSA-multi-eco.json", .data = ghsa_multi },
    });
    var srv1 = try TestServer.start(arena, io);
    srv1.serve(io, &.{
        .{ .path = "/Debian/all.zip", .zip = debian_v1, .etag = "\"debian-v1\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    }, &.{}, 2);
    round_opts.base_url = srv1.base_url;
    const result1 = try runUpdate(gpa, io, db_dir, round_opts);
    defer gpa.free(result1.outcomes);
    try srv1.finish(io);
    try testing.expect(!result1.any_failed);
    const debian1 = try outcomeNamed(result1, "Debian");
    try testing.expect(!debian1.incremental);
    try testing.expectEqual(n_shards, debian1.shard_count);
    try testing.expectEqual(@as(u32, 3), debian1.entries_inflated);
    try testing.expectEqual(@as(u64, 6), result1.work.zip_entries);
    try testing.expectEqual(@as(u64, 6), result1.work.entries_inflated);

    // The fresh build recorded a central-directory table for every base
    // ecosystem, and the manifest's length reference matches the file.
    const m1 = try manifestOfGeneration(arena, io, db_dir, result1.generation);
    try testing.expectEqual(format.format_minor, m1.header.format_minor);
    for (eco_list) |name| {
        const row = try baseRowNamed(m1, name);
        try testing.expect(row.zent_len > 0);
        var slug_buf: [names.max_name_len]u8 = undefined;
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, result1.generation), .{});
        defer gen_dir.close(io);
        var eco_dir = try gen_dir.openDir(io, ecoSlug(&slug_buf, name), .{});
        defer eco_dir.close(io);
        const st = try eco_dir.statFile(io, zent.file_name, .{});
        try testing.expectEqual(@as(u64, row.zent_len), st.size);
        const bytes = try eco_dir.readFileAllocOptions(io, zent.file_name, arena, .unlimited, .of(zent.Entry), null);
        const parsed = try zent.parse(bytes);
        try testing.expectEqual(row.zip_entry_count, parsed.header.entry_count);
        try testing.expectEqualSlices(u8, &row.upstream_zip_blake3, &parsed.header.upstream_zip_blake3);
    }

    // v2: one of Debian's three entries changed (a new fixed version);
    // Alpine unchanged (304).
    const debian_v2 = try zipcd.buildZip(arena, &.{
        .{ .name = "DSA-1234-1.json", .data = dsa_1234_v2 },
        .{ .name = "DSA-9999-1.json", .data = dsa_9999 },
        .{ .name = "GHSA-multi-eco.json", .data = ghsa_multi },
    });
    const routes_v2 = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_v2, .etag = "\"debian-v2\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    };
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &routes_v2, &.{}, 2);
    round_opts.base_url = srv2.base_url;
    const result2 = try runUpdate(gpa, io, db_dir, round_opts);
    defer gpa.free(result2.outcomes);
    try srv2.finish(io);
    try testing.expect(!result2.any_failed);
    const debian2 = try outcomeNamed(result2, "Debian");
    try testing.expectEqual(format.BaseEcoStatus.fresh, debian2.status);
    try testing.expect(debian2.incremental);
    try testing.expectEqual(@as(u32, 1), debian2.changed);
    try testing.expectEqual(@as(u32, 0), debian2.added);
    try testing.expectEqual(@as(u32, 0), debian2.removed);
    // The counters spec 008 SC-002 is measured by: one entry inflated of
    // three, one shard rebuilt of 64 (the one with new bytes), the other
    // 63 hard-linked. Before spec 008 F002's sub-bucket hints, all 63
    // would have needed a scan (reading the changed advisory's old rows
    // could have moved to another package); DSA-1234-1's previous
    // `entries.zent` hint (one package, one sub-bucket) rules every one of
    // them out without reading any of them.
    try testing.expectEqual(@as(u32, 1), debian2.entries_inflated);
    try testing.expectEqual(@as(u32, 1), debian2.shards_rebuilt);
    try testing.expectEqual(n_shards - 1, debian2.shards_linked);
    try testing.expectEqual(@as(u32, 0), debian2.shards_scanned);
    try testing.expectEqual(n_shards - 1, debian2.shards_hint_ruled_out);
    try testing.expectEqual(format.BaseEcoStatus.carried_forward, (try outcomeNamed(result2, "Alpine")).status);
    try testing.expectEqual(@as(u64, 3), result2.work.zip_entries);
    try testing.expectEqual(@as(u64, 1), result2.work.entries_inflated);
    try testing.expectEqual(@as(u64, 1), result2.work.shards_rebuilt);
    try testing.expectEqual(@as(u64, n_shards - 1), result2.work.shards_linked);
    try testing.expectEqual(@as(u32, 1), result2.work.incremental_ecosystems);
    try verifyDbDirClean(arena, io, &tmp);

    // Exactly one Debian shard is a new inode; every other one is
    // generation 1's file, hard-linked.
    const m2 = try manifestOfGeneration(arena, io, db_dir, result2.generation);
    const deb_row2 = try baseRowNamed(m2, "Debian");
    try testing.expect(deb_row2.zent_len > 0);
    var new_inodes: u32 = 0;
    for (0..n_shards) |k| {
        const before = try shardFileOf(io, db_dir, result1.generation, "Debian", @intCast(k));
        const after = try shardFileOf(io, db_dir, result2.generation, "Debian", @intCast(k));
        if (before.inode != after.inode) new_inodes += 1;
    }
    try testing.expectEqual(@as(u32, 1), new_inodes);

    // Against a from-scratch build of v2: every untouched shard is
    // byte-identical (body BLAKE3), the rebuilt one holds the same rows
    // (`shard_writer` orders a run's rows by ingest order, so a merged
    // shard is equal in content, not necessarily in bytes — round 3's
    // match parity is the bar for touched shards).
    var tmp_ref2 = testing.tmpDir(.{});
    defer tmp_ref2.cleanup();
    const ref2_dir = try tmp_ref2.dir.openDir(io, ".", .{ .iterate = true });
    var srv_ref2 = try TestServer.start(arena, io);
    srv_ref2.serve(io, &routes_v2, &.{}, 2);
    round_opts.base_url = srv_ref2.base_url;
    const ref2 = try runUpdate(gpa, io, ref2_dir, round_opts);
    defer gpa.free(ref2.outcomes);
    try srv_ref2.finish(io);
    const mref2 = try manifestOfGeneration(arena, io, ref2_dir, ref2.generation);
    const deb_ref2 = try baseRowNamed(mref2, "Debian");
    try testing.expectEqual(deb_ref2.shard_count, deb_row2.shard_count);
    try testing.expectEqual(deb_ref2.advisory_count, deb_row2.advisory_count);
    try testing.expectEqual(deb_ref2.package_count, deb_row2.package_count);
    try testing.expectEqual(deb_ref2.range_count, deb_row2.range_count);
    for (m2.shards[deb_row2.shard_first..][0..deb_row2.shard_count], mref2.shards[deb_ref2.shard_first..][0..deb_ref2.shard_count], 0..) |a, b, k| {
        try testing.expectEqual(a.bucket_lo, b.bucket_lo);
        try testing.expectEqual(a.bucket_hi, b.bucket_hi);
        try testing.expectEqual(b.package_count, a.package_count);
        try testing.expectEqual(b.advisory_count, a.advisory_count);
        try testing.expectEqual(b.range_count, a.range_count);
        const before = try shardFileOf(io, db_dir, result1.generation, "Debian", @intCast(k));
        const after = try shardFileOf(io, db_dir, result2.generation, "Debian", @intCast(k));
        if (before.inode == after.inode) try testing.expectEqualSlices(u8, &a.body_blake3, &b.body_blake3);
    }
    try testing.expectEqualSlices(format.EcoRow, mref2.ecos[deb_ref2.eco_first..][0..deb_ref2.eco_count], m2.ecos[deb_row2.eco_first..][0..deb_row2.eco_count]);

    // v3: GHSA-multi-eco removed (its curl rows must disappear), DSA-5555-1
    // added on a new package. Nothing changed in place.
    const debian_v3 = try zipcd.buildZip(arena, &.{
        .{ .name = "DSA-1234-1.json", .data = dsa_1234_v2 },
        .{ .name = "DSA-9999-1.json", .data = dsa_9999 },
        .{ .name = "DSA-5555-1.json", .data = dsa_5555_v3 },
    });
    const routes_v3 = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_v3, .etag = "\"debian-v3\"" },
        .{ .path = "/Alpine/all.zip", .zip = alpine_zip, .etag = "\"alpine-v1\"" },
    };
    var srv3 = try TestServer.start(arena, io);
    srv3.serve(io, &routes_v3, &.{}, 2);
    round_opts.base_url = srv3.base_url;
    const result3 = try runUpdate(gpa, io, db_dir, round_opts);
    defer gpa.free(result3.outcomes);
    try srv3.finish(io);
    try testing.expect(!result3.any_failed);
    const debian3 = try outcomeNamed(result3, "Debian");
    try testing.expect(debian3.incremental);
    try testing.expectEqual(@as(u32, 0), debian3.changed);
    try testing.expectEqual(@as(u32, 1), debian3.added);
    try testing.expectEqual(@as(u32, 1), debian3.removed);
    try testing.expectEqual(@as(u32, 1), debian3.entries_inflated);
    // zlib's shard (new bytes) and curl's shard (a removed advisory) — the
    // same shard only if the two names share one. GHSA-multi-eco's
    // sub-bucket hint (curl, one sub-bucket) rules every shard but its own
    // out without reading them (spec 008 F002); curl's own shard still
    // gets an actual scan to confirm the drop, unless it's the same shard
    // zlib's new bytes already forced a rebuild of (no scan needed then —
    // rebuild was already decided).
    try testing.expect(debian3.shards_rebuilt >= 1 and debian3.shards_rebuilt <= 2);
    try testing.expectEqual(n_shards, debian3.shards_rebuilt + debian3.shards_linked);
    try testing.expectEqual(debian3.shards_rebuilt - 1, debian3.shards_scanned);
    try testing.expectEqual(debian3.shards_linked, debian3.shards_hint_ruled_out);
    try verifyDbDirClean(arena, io, &tmp);

    // Match parity with a from-scratch v3 build: the removed advisory is
    // gone, the added one and the revised fix are present, identically.
    var tmp_ref3 = testing.tmpDir(.{});
    defer tmp_ref3.cleanup();
    const ref3_dir = try tmp_ref3.dir.openDir(io, ".", .{ .iterate = true });
    var srv_ref3 = try TestServer.start(arena, io);
    srv_ref3.serve(io, &routes_v3, &.{}, 2);
    round_opts.base_url = srv_ref3.base_url;
    const ref3 = try runUpdate(gpa, io, ref3_dir, round_opts);
    defer gpa.free(ref3.outcomes);
    try srv_ref3.finish(io);

    const packages = [_]types.Package{
        .{ .name = "openssl", .version = "3.0.9-1", .ecosystem = .debian },
        .{ .name = "curl", .version = "7.80.0-1", .ecosystem = .debian },
        .{ .name = "zlib", .version = "1:1.2.11.dfsg-2", .ecosystem = .debian },
    };
    const incr_lines = try matchSummary(arena, gpa, io, &tmp, &packages);
    const ref_lines = try matchSummary(arena, gpa, io, &tmp_ref3, &packages);
    try expectSameLines(ref_lines, incr_lines);
    try testing.expectEqual(@as(usize, 2), incr_lines.len);
    // spec 006 T003: the CVE alias is what `db/match.zig` reports as the id.
    try testing.expectEqualStrings("openssl|CVE-2024-0001|3.0.11-1~deb12u3", incr_lines[0]);
    try testing.expectEqualStrings("zlib|CVE-2024-5555|1:1.2.13.dfsg-2", incr_lines[1]);
    for (incr_lines) |l| try testing.expect(std.mem.indexOf(u8, l, "curl") == null);

    // The manifest's per-ecosystem counts stayed exact through the
    // merge: the removed advisory's records were subtracted.
    const m3 = try manifestOfGeneration(arena, io, db_dir, result3.generation);
    const mref3 = try manifestOfGeneration(arena, io, ref3_dir, ref3.generation);
    const deb_row3 = try baseRowNamed(m3, "Debian");
    const deb_ref3 = try baseRowNamed(mref3, "Debian");
    try testing.expectEqual(deb_ref3.advisory_count, deb_row3.advisory_count);
    try testing.expectEqual(deb_ref3.package_count, deb_row3.package_count);
    try testing.expectEqual(deb_ref3.range_count, deb_row3.range_count);
    try testing.expectEqual(deb_ref3.zip_entry_count, deb_row3.zip_entry_count);
    for (m3.ecos[deb_row3.eco_first..][0..deb_row3.eco_count], mref3.ecos[deb_ref3.eco_first..][0..deb_ref3.eco_count]) |a, b| {
        try testing.expectEqualStrings(try mref3.name(b.name_off), try m3.name(a.name_off));
        try testing.expectEqual(b.advisory_count, a.advisory_count);
    }
}

test "runUpdate: the incremental path falls back to a full parse without a previous entries.zent, when disabled, and takes a no-op diff for free" {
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
    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);

    var srv1 = try TestServer.start(arena, io);
    srv1.serve(io, &.{.{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" }}, &.{}, 1);
    const result1 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv1.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result1.outcomes);
    try srv1.finish(io);
    try testing.expect(!result1.any_failed);

    // An older swivy (or a lost file): the manifest references a table that
    // is not there. The update warns and parses every entry.
    {
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, result1.generation), .{});
        defer gen_dir.close(io);
        try gen_dir.deleteFile(io, "Debian/" ++ zent.file_name);
    }
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &.{.{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v2\"" }}, &.{}, 1);
    const result2 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv2.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result2.outcomes);
    try srv2.finish(io);
    try testing.expect(!result2.any_failed);
    try testing.expect(!result2.outcomes[0].incremental);
    try testing.expectEqual(format.BaseEcoStatus.fresh, result2.outcomes[0].status);
    try testing.expectEqual(@as(u32, 3), result2.outcomes[0].entries_inflated);
    try testing.expectEqual(result2.outcomes[0].shard_count, result2.outcomes[0].shards_rebuilt);

    // Disabled by option: full parse even though generation 2 has a table.
    var srv3 = try TestServer.start(arena, io);
    srv3.serve(io, &.{.{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v3\"" }}, &.{}, 1);
    const result3 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv3.base_url, .ecosystems = &.{"Debian"}, .parallel = 1, .incremental = false });
    defer gpa.free(result3.outcomes);
    try srv3.finish(io);
    try testing.expect(!result3.outcomes[0].incremental);
    try testing.expectEqual(@as(u32, 3), result3.outcomes[0].entries_inflated);

    // A re-served zip whose entries are all byte-identical (new ETag, so
    // no 304): every shard is hard-linked, nothing is inflated.
    var srv4 = try TestServer.start(arena, io);
    srv4.serve(io, &.{.{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v4\"" }}, &.{}, 1);
    const result4 = try runUpdate(gpa, io, db_dir, .{ .base_url = srv4.base_url, .ecosystems = &.{"Debian"}, .parallel = 1 });
    defer gpa.free(result4.outcomes);
    try srv4.finish(io);
    try testing.expect(result4.outcomes[0].incremental);
    try testing.expectEqual(@as(u32, 0), result4.outcomes[0].entries_inflated);
    try testing.expectEqual(@as(u32, 0), result4.outcomes[0].shards_rebuilt);
    try testing.expectEqual(result4.outcomes[0].shard_count, result4.outcomes[0].shards_linked);
    const before = try shardFileOf(io, db_dir, result3.generation, "Debian", 0);
    const after = try shardFileOf(io, db_dir, result4.generation, "Debian", 0);
    try testing.expectEqual(before.inode, after.inode);
    try verifyDbDirClean(arena, io, &tmp);
}

// ---------------------------------------------------------------------
// spec 013 T016/T018/T019: `--source both`/`trivy-db` end-to-end through
// `runUpdate`, and the `TRIVYDB` sidecar's durability across the process
// boundary `db status` actually runs in (a later, separate invocation).
// ---------------------------------------------------------------------

/// Builds a `db.tar.gz`-shaped byte slice around the committed BoltDB
/// fixture (`tests/fixtures/trivydb/mini.trivy.db`), exactly like
/// `trivydb/fetch.zig`'s own (private, so not reusable from here directly)
/// `buildDbTarGz` test helper does — same fixture, same shape, so this
/// exercises the identical `fetchTrivyDb`/`extractDbTarGz` path that helper
/// proves in isolation, but now driven end-to-end from `runUpdate` itself.
fn buildTrivyDbTarGz(gpa: std.mem.Allocator, io: Io, metadata_json: []const u8) ![]u8 {
    const db_bytes = try Io.Dir.cwd().readFileAlloc(io, "tests/fixtures/trivydb/mini.trivy.db", gpa, .unlimited);
    defer gpa.free(db_bytes);

    var tar: Io.Writer.Allocating = .init(gpa);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try tw.writeFileBytes(trivydb_fetch.metadata_file_name, metadata_json, .{ .mode = 0o644 });
    try tw.writeFileBytes(trivydb_fetch.trivy_db_file_name, db_bytes, .{ .mode = 0o644 });
    try tw.finishPedantically();

    var gz: Io.Writer.Allocating = try .initCapacity(gpa, 4096);
    defer gz.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&gz.writer, &window, .gzip, .default);
    try comp.writer.writeAll(tar.writer.buffered());
    try comp.finish();
    return gpa.dupe(u8, gz.writer.buffered());
}

const trivy_db_test_metadata_json =
    \\{"Version":2,"UpdatedAt":"2026-09-26T19:03:57Z","NextUpdate":"2026-09-27T19:03:57Z","DownloadedAt":"0001-01-01T00:00:00Z"}
;

/// A loopback `corail.registry.TestRegistry` serving `tar_gz` as the one
/// layer of a synthetic trivy-db-shaped OCI artifact manifest — the same
/// construction `trivydb/fetch.zig`'s own "end-to-end against a loopback
/// registry" test uses, factored out here so `runUpdate` tests can drive
/// the *whole* `--source trivy-db`/`both` path (fetch through ingest
/// through the `TRIVYDB` sidecar) without ever touching the real
/// `ghcr.io`, via `Options.trivy_db_image_ref_override` (Constitution IV).
const TrivyDbTestRegistry = struct {
    reg: corail.registry.TestRegistry,
    thread: std.Thread,
    /// `Options.trivy_db_image_ref_override` for this instance.
    image_ref: []const u8,

    /// Initializes `self` in place (never returned by value): the spawned
    /// thread below is handed `&self.reg`, which must stay at a stable
    /// address for as long as that thread runs, so the caller must
    /// already own `self`'s storage (a `var` in the test itself) before
    /// calling this — exactly `TestServer.start`'s own shape in this file,
    /// except that one returns by value because nothing takes its address
    /// until after the copy (`serve` is called separately, afterwards).
    fn start(self: *TrivyDbTestRegistry, arena: std.mem.Allocator, io: Io, tar_gz: []const u8) !void {
        const layer_digest = try corail.registry.digestOf(arena, tar_gz);
        const config_json = "{}";
        const config_digest = try corail.registry.digestOf(arena, config_json);
        const manifest_json = try std.fmt.allocPrint(arena,
            \\{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"{s}","size":{d}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{s}","size":{d}}}]}}
        , .{ config_digest, config_json.len, layer_digest, tar_gz.len });

        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        const port = server.socket.address.getPort();
        const realm = try std.fmt.allocPrint(arena, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
        const cdn_base = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/cdn/", .{port});

        self.* = .{
            .reg = .{
                .io = io,
                .server = server,
                .realm = realm,
                .cdn_base = cdn_base,
                .index_json = manifest_json,
                .manifest_json = manifest_json,
                .manifest_digest = "unused",
                .config_json = config_json,
                .config_digest = config_digest,
                .blobs = &.{.{ .digest = layer_digest, .data = tar_gz }},
            },
            .thread = undefined,
            .image_ref = try std.fmt.allocPrint(arena, "127.0.0.1:{d}/test/repo:latest", .{port}),
        };
        self.thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&self.reg});
    }

    /// Reverse of `start`'s spawn, in the exact order `fetch.zig`'s own
    /// test's `defer` chain unwinds it (stop the accept loop, join the
    /// handler thread, then close the listening socket).
    fn finish(self: *TrivyDbTestRegistry, io: Io) !void {
        self.reg.stop();
        self.thread.join();
        self.reg.server.deinit(io);
        if (self.reg.err) |err| return err;
    }
};

test "runUpdate: --source both ingests osv + trivy-db into one generation and persists the TRIVYDB sidecar" {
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
    const db_dir_path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    // OSV.dev side: one small ecosystem via the existing loopback fixture
    // corpus (this file's own `buildEcoZip`/`TestServer`).
    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
    };
    var srv = try TestServer.start(arena, io);
    srv.serve(io, &routes, &.{}, 1);

    // trivy-db side: a loopback `TestRegistry` serving the committed
    // BoltDB fixture, reached through `trivy_db_image_ref_override` rather
    // than the real `ghcr.io` (Constitution IV).
    const tar_gz = try buildTrivyDbTarGz(arena, io, trivy_db_test_metadata_json);
    var reg: TrivyDbTestRegistry = undefined;
    try reg.start(arena, io, tar_gz);

    const result = try runUpdate(gpa, io, db_dir, .{
        .base_url = srv.base_url,
        .ecosystems = &.{"Debian"},
        .source = .both,
        .db_dir_path = db_dir_path,
        .trivy_db_image_ref_override = reg.image_ref,
        .parallel = 2,
    });
    defer gpa.free(result.outcomes);

    try srv.finish(io);
    try reg.finish(io);

    try testing.expectEqual(@as(u64, 1), result.generation);
    try testing.expect(!result.any_failed);
    try testing.expectEqual(@as(usize, 2), result.outcomes.len);
    var by_name: std.StringHashMap(EcosystemOutcome) = .init(gpa);
    defer by_name.deinit();
    for (result.outcomes) |o| try by_name.put(o.name, o);
    try testing.expectEqual(format.BaseEcoStatus.fresh, by_name.get("Debian").?.status);
    try testing.expectEqual(format.BaseEcoStatus.fresh, by_name.get(trivy_db_base_name).?.status);
    try testing.expect(by_name.get(trivy_db_base_name).?.advisory_count > 0);

    // The sidecar is read back exactly the way `cli.zig`'s `runStatus`
    // does: a fresh `Io.Dir` open of the generation directory, as a later,
    // separate `db status` process invocation would have to (nothing here
    // is read out of `runUpdate`'s own in-memory `Result`).
    var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
    var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, result.generation), .{});
    defer gen_dir.close(io);
    const sidecar = (try trivydb_sidecar.read(arena, io, gen_dir)).?;
    try testing.expectEqual(@as(u32, 2), sidecar.version);
    try testing.expectEqualStrings("2026-09-26T19:03:57Z", sidecar.updated_at);
    try testing.expectEqualStrings("2026-09-27T19:03:57Z", sidecar.next_update);
    try testing.expectEqual(@as(usize, 2), sidecar.data_sources.len);

    var by_bucket: std.StringHashMap(trivydb_sidecar.DataSource) = .init(gpa);
    defer by_bucket.deinit();
    for (sidecar.data_sources) |d| try by_bucket.put(d.bucket_name, d);
    try testing.expectEqualStrings("Debian Security Tracker", by_bucket.get("debian 12").?.source_name);
    try testing.expectEqualStrings("Wolfi Secdb", by_bucket.get("wolfi").?.source_name);
}

test "runUpdate: --source osv (default) writes no TRIVYDB sidecar" {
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

    const debian_zip = try buildEcoZip(arena, io, "Debian", &debian_names);
    const routes = [_]RouteResponse{
        .{ .path = "/Debian/all.zip", .zip = debian_zip, .etag = "\"debian-v1\"" },
    };
    var srv = try TestServer.start(arena, io);
    srv.serve(io, &routes, &.{}, 1);

    const result = try runUpdate(gpa, io, db_dir, .{ .base_url = srv.base_url, .ecosystems = &.{"Debian"} });
    defer gpa.free(result.outcomes);
    try srv.finish(io);
    try testing.expect(!result.any_failed);

    var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
    var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, result.generation), .{});
    defer gen_dir.close(io);
    try testing.expect((try trivydb_sidecar.read(arena, io, gen_dir)) == null);
}
