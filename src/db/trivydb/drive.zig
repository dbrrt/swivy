//! Drives full ingestion of an opened, read-only `bolt.BoltDb` into
//! `partition.zig`'s pack-file pipeline (spec 013 T013): one `Io.Group`
//! task per top-level bucket, or a bounded batch of small buckets sharing
//! one task, each with its own arena and its own `partition.PackWriter`
//! (own output pack files) -- mirroring `update.zig`'s own S1/S2 task
//! shape (`ecosystemTaskFallible`/`parseTaskFallible`: one exclusive slot,
//! one private arena, results merged by the parent only after
//! `group.await`) rather than inventing a new shape (Constitution II).
//!
//! `ingestDatabase` is the entry point a later task (T014) wires into
//! `update.zig`'s S0-S6 pipeline in place of (or alongside) the
//! OSV.dev zip-based S1/S2 path.
//!
//! ## The `vulnerability` bucket join
//!
//! Every OS-distro and language-ecosystem record may need to join
//! against the `vulnerability` bucket's shared advisory metadata (title,
//! description, severity, CVSS) by advisory id. Two ways to make that
//! join available to every per-bucket task:
//!
//! (a) read `vulnerability` fully first, before spawning the per-bucket
//!     `Io.Group`, into one read-only lookup that every task thereafter
//!     only *reads*, never writes;
//! (b) something else -- e.g. a lazily-filled cache shared across tasks,
//!     or a second pass after the per-bucket tasks finish.
//!
//! This picks (a). Concretely: `bolt.Cursor` entries are slices straight
//! into the read-only mmap (`bolt.zig`'s `leafElemAt`/`branchElemAt`
//! never copy), so `buildSharedIndex` below is just a
//! `std.StringHashMap([]const u8)` from advisory id to that id's raw
//! JSON bytes -- both the key and the value alias the mmap directly, so
//! building it costs one cursor walk of `vulnerability` and zero bytes
//! copied. It is built to completion *before* `ingestDatabase` spawns a
//! single per-bucket task, and every task only calls `.get()` on it
//! (`ingestAdvisoryBucket` below) -- never a write -- so it stays exactly
//! the kind of shared-but-immutable state Constitution II asks for: the
//! state is shared across every task, but nothing mutates it once the
//! `Io.Group` starts.
//!
//! (b) was rejected: a cache filled lazily by whichever task first needs
//! an id is either a second piece of *shared mutable* state (a lock per
//! lookup, contending on hot ids like well-known CVEs referenced from
//! many distro buckets -- exactly what Constitution II rules out), or,
//! if made lock-free by duplicating per task, collapses back into (a)
//! anyway just computed redundantly. Parsing an id's `SharedAdvisory` out
//! of its raw bytes is deferred to whichever task actually needs it (this
//! lookup stores raw bytes, not the parsed struct), so eagerly reading
//! `vulnerability` costs only the cursor walk up front, never a JSON
//! parse of every one of its (real trivy-db: ~100k+) entries.
//!
//! ## Bucket batching
//!
//! `vulnerability` is never itself a per-bucket task (it is consumed
//! entirely by the join-lookup build above). Every other top-level
//! bucket is classified by a cheap one-level entry count
//! (`countTopLevelEntries`, no value bytes read, just a directory walk):
//! a bucket bigger than `big_bucket_threshold` entries -- trivy-db's own
//! huge distro buckets, e.g. real `"Red Hat"`'s ~5,000+ packages -- gets
//! a solo task, so one huge bucket's work is never serialised behind, or
//! forced to share a single arena with, a pile of unrelated small ones.
//! Every small bucket (including `data-source`, handled inside a task by
//! name -- its own shape has no nested per-package buckets, just
//! `{bucket_name: json}` pairs) is instead round-robin-assigned across at
//! most `max_batch_tasks` batch tasks, so the ~100 real small distro and
//! language-ecosystem buckets don't turn into ~100 barely-any-work tasks
//! each paying a full arena/`PackWriter` setup cost.

const std = @import("std");
const Io = std.Io;
const bolt = @import("bolt.zig");
const ingest = @import("ingest.zig");
const partition = @import("../partition.zig");
const shard_writer = @import("../shard_writer.zig");
const format = @import("../format.zig");

/// A top-level bucket (other than `vulnerability`) with more than this
/// many direct entries (packages, for an OS-distro/ecosystem bucket)
/// gets its own `Io.Group` task rather than being batched with others.
const big_bucket_threshold: usize = 200;
/// Upper bound on how many tasks the small (non-solo) buckets are spread
/// across, so a real trivy-db's ~100 small buckets don't become ~100
/// tasks each paying its own arena/`PackWriter` setup cost.
const max_batch_tasks: usize = 16;

/// Top-level buckets this wave (spec 013) deliberately does not ingest,
/// because their real record shape is not the `{FixedVersion}`/
/// `{Severity}`/`{VendorIDs,VulnerableVersions}` family every other real
/// bucket uses (confirmed empirically against the real ~1.4 GB artifact,
/// not assumed): the real `"Red Hat"` bucket's records are
/// `{"Entries":[{"Affected":[<int index>,...],"Cves":[{"Severity":N}],
/// "Status":N}]}` -- integer indices into the separate `"Red Hat CPE"`
/// bucket's own CPE-string lookup table, with no per-package-per-CVE
/// fixed-version string anywhere in the record at all. (Every other
/// Entries-shaped bucket this session sampled -- Oracle Linux 5-9, rocky
/// 8/9/10 -- *does* carry a plain top-level `"FixedVersion"` sibling
/// alongside its own `"Entries"` array, so this reader's existing lenient
/// `{FixedVersion, Severity}` parse already extracts the right value for
/// those; `"Red Hat"` is the one real exception with no such field at
/// all.) Parsing a `"Red Hat"` record with that same lenient shape does
/// not error -- `std.json`'s `.ignore_unknown_fields` simply leaves
/// `FixedVersion`/`Severity` both `null` -- so an earlier pass mistook a
/// large, error-free advisory count for correct ingestion; every one of
/// those rows actually carried no usable version/severity signal at all
/// (a silent-success bug, not a crash). Real support for Red Hat would
/// mean decoding the `Entries`/`Status`/CPE-index model into per-RHEL-
/// version fixed ranges and resolving the scanner's existing
/// `"Red Hat:enterprise_linux:<major>"` channel-based query naming
/// (`src/osrelease.zig`) against it -- a separate piece of work, tracked
/// as follow-up in specs/ROADMAP.md, not attempted in this wave. Both
/// buckets are explicitly skipped (logged once each, not silently
/// dropped) rather than ingested into meaningless "affected any version,
/// unknown severity" rows.
const unsupported_buckets = [_][]const u8{ "Red Hat", "Red Hat CPE" };

fn isUnsupportedBucket(name: []const u8) bool {
    for (unsupported_buckets) |u| {
        if (std.mem.eql(u8, name, u)) {
            std.log.warn("trivy-db ingest: skipping \"{s}\" -- not yet supported (see drive.zig's `unsupported_buckets` doc comment)", .{name});
            return true;
        }
    }
    return false;
}

/// The full-database ingest's result: every byte `packs`, `eco_counts`
/// and `data_sources` reference is owned by one of `arenas` (one per
/// `Io.Group` task that ran) -- mirroring `update.zig`'s own
/// `ParseSlot.arena` ("each task's own arena, kept alive by the parent
/// for as long as it still needs the packs"). The caller must call
/// `deinit` once it no longer needs `packs` (i.e. once shard-building
/// from them, T014's job, is done), exactly as `update()` itself defers
/// `ps.arena.deinit()` for its own per-slice arenas until it is done with
/// their packs.
pub const IngestResult = struct {
    arenas: []std.heap.ArenaAllocator = &.{},
    stats: partition.Stats = .{},
    packs: []const partition.PackInfo = &.{},
    eco_counts: []const shard_writer.EcoCount = &.{},
    data_sources: []const ingest.DataSourceEntry = &.{},

    pub fn deinit(self: *IngestResult, gpa: std.mem.Allocator) void {
        // `packs`/`eco_counts`/`data_sources` are themselves
        // `gpa`-allocated (the small merged/concatenated lists
        // `ingestDatabase` builds); the *bytes they point to* (pack
        // names, eco-count name strings, ...) live in `arenas` instead,
        // freed below.
        gpa.free(self.packs);
        gpa.free(self.eco_counts);
        gpa.free(self.data_sources);
        for (self.arenas) |*a| a.deinit();
        gpa.free(self.arenas);
        self.* = .{};
    }
};

/// Advisory id -> that id's raw JSON value bytes in the `vulnerability`
/// bucket, both borrowed directly from `db`'s mmap (see this file's top
/// doc comment). Empty (not an error) when `trivy.db` has no
/// `vulnerability` bucket at all -- every join then simply misses, same
/// as an id absent from an otherwise-present bucket.
const SharedIndex = std.StringHashMap([]const u8);

fn buildSharedIndex(gpa: std.mem.Allocator, db: *const bolt.BoltDb) !SharedIndex {
    var map: SharedIndex = .init(gpa);
    errdefer map.deinit();
    var cur = db.cursor(gpa, &.{"vulnerability"}) catch |err| switch (err) {
        error.BucketNotFound => return map,
        else => return err,
    };
    defer cur.deinit();
    while (try cur.next()) |e| {
        if (e.is_bucket) continue; // vulnerability entries are never nested buckets
        try map.put(e.key, e.value);
    }
    return map;
}

/// A cheap one-level entry count for `bucket_name` (no value bytes ever
/// read -- just the directory walk `Cursor.next` already does), used
/// only to decide solo-vs-batched task assignment.
fn countTopLevelEntries(gpa: std.mem.Allocator, db: *const bolt.BoltDb, bucket_name: []const u8) !usize {
    var cur = try db.cursor(gpa, &.{bucket_name});
    defer cur.deinit();
    var n: usize = 0;
    while (try cur.next()) |_| n += 1;
    return n;
}

/// One `Io.Group` task's exclusive slot: its own arena (outlives the
/// task -- see `IngestResult`), the top-level bucket name(s) it alone
/// owns (a one-bucket solo task, or a small-bucket batch), and its own
/// output. `bucket_names` is a view into the parent's own
/// `solo`/`batches` storage, valid for as long as the task runs (the
/// parent blocks on `group.await` before that storage is freed) --
/// nothing here needs to be duplicated into the slot's own arena just to
/// name which buckets this task drives.
const BucketSlot = struct {
    arena: std.heap.ArenaAllocator,
    slice_index: u16,
    bucket_names: []const []const u8,
    packs: []const partition.PackInfo = &.{},
    eco_counts: []const shard_writer.EcoCount = &.{},
    data_sources: []const ingest.DataSourceEntry = &.{},
    stats: partition.Stats = .{},
    err: ?anyerror = null,
};

fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

fn bucketTask(
    io: Io,
    gpa_backing: std.mem.Allocator,
    db: *const bolt.BoltDb,
    shared: *const SharedIndex,
    pack_dir: Io.Dir,
    pack_buffer_bytes: usize,
    slot: *BucketSlot,
) void {
    bucketTaskFallible(io, gpa_backing, db, shared, pack_dir, pack_buffer_bytes, slot) catch |err| {
        slot.err = err;
    };
}

/// One task's whole job: its own `PackWriter` (own output pack files, own
/// fixed write buffer from `gpa_backing`, freed here -- never from the
/// slot arena, which outlives the task, exactly `parseTaskFallible`'s own
/// pattern), walking every bucket name in `slot.bucket_names` in turn and
/// streaming every record it maps into that one writer.
fn bucketTaskFallible(
    io: Io,
    gpa_backing: std.mem.Allocator,
    db: *const bolt.BoltDb,
    shared: *const SharedIndex,
    pack_dir: Io.Dir,
    pack_buffer_bytes: usize,
    slot: *BucketSlot,
) !void {
    const gpa = slot.arena.allocator();

    var writer = try partition.PackWriter.init(gpa_backing, gpa, io, pack_dir, slot.slice_index, pack_buffer_bytes);
    defer writer.deinit();
    var counts: partition.EcoCounts = .init(gpa);
    var sources: std.ArrayList(ingest.DataSourceEntry) = .empty;

    for (slot.bucket_names) |bucket_name| {
        if (std.mem.eql(u8, bucket_name, "data-source")) {
            try ingestDataSourceBucket(gpa, db, bucket_name, &sources);
            continue;
        }
        try ingestAdvisoryBucket(gpa, db, shared, bucket_name, &writer, &counts, &slot.stats);
    }

    try writer.flush();
    slot.packs = try writer.toOwnedPacks();
    slot.data_sources = try sources.toOwnedSlice(gpa);

    const list = try gpa.alloc(shard_writer.EcoCount, counts.count());
    var it = counts.iterator();
    var i: usize = 0;
    while (it.next()) |kv| : (i += 1) list[i] = .{ .name = kv.key_ptr.*, .count = kv.value_ptr.* };
    slot.eco_counts = list;
}

/// The `data-source` bucket's own shape: keyed directly by another
/// top-level bucket's name, value `{"ID":...,"Name":...,"URL":...}` --
/// no nested per-package buckets, unlike every other top-level bucket
/// this driver walks.
fn ingestDataSourceBucket(
    gpa: std.mem.Allocator,
    db: *const bolt.BoltDb,
    bucket_name: []const u8,
    out: *std.ArrayList(ingest.DataSourceEntry),
) !void {
    var cur = try db.cursor(gpa, &.{bucket_name});
    defer cur.deinit();
    while (try cur.next()) |e| {
        if (e.is_bucket) continue; // never observed (spec.md); skip defensively
        try out.append(gpa, try ingest.parseDataSourceEntry(gpa, e.key, e.value));
    }
}

/// Walks one OS-distro or language-ecosystem top-level bucket's nested
/// per-package buckets, joining each advisory against `shared` (when
/// present) and streaming the mapped `partition.Record`s into `writer`
/// -- the same "parse -> join -> map -> append, count the ecosystem
/// string" shape `partition.partitionSliceToPacks`'s own callback uses
/// for OSV.dev's zip-based records, so both sources converge on the
/// identical pack-file output contract (FR-004/FR-005).
///
/// Real trivy-db carries at least one top-level bucket
/// (`"Red Hat CPE"`, empirically confirmed against the real
/// `ghcr.io/aquasecurity/trivy-db:2` artifact) whose "package" nested
/// bucket is not a per-package advisory list at all -- it is Trivy's own
/// internal CPE-index table (Red Hat OVAL CPE lookups), keyed by small
/// integer strings ("0", "1", ...) with plain JSON *string* values (e.g.
/// `"cpe:/a:cloudforms_cloudengine:1::el6"`), never the
/// `{FixedVersion|Severity}`/`{VendorIDs,VulnerableVersions}` object
/// shapes spec.md documents for every other bucket. This is a record
/// shape genuinely out of this wave's scope (not vulnerability data at
/// all), so a parse failure here -- or any other bucket's individual
/// record `parseOsAdvisoryRecord`/`parseEcosystemAdvisoryRecord`/
/// `parseSharedAdvisory` can't confidently decode -- is counted in
/// `stats.parse_error_count` and skipped, exactly mirroring
/// `partition.zig`'s own `forEachRecord`: "a malformed entry ... is
/// counted ... and skipped rather than failing the task -- one bad
/// advisory should not lose an entire ecosystem" (spec.md's Edge Cases
/// establishes this same counted-not-dropped precedent for
/// `raw_fallback_rows`/`unresolvable_ecosystems`).
fn ingestAdvisoryBucket(
    gpa: std.mem.Allocator,
    db: *const bolt.BoltDb,
    shared: *const SharedIndex,
    bucket_name: []const u8,
    writer: *partition.PackWriter,
    counts: *partition.EcoCounts,
    stats: *partition.Stats,
) !void {
    // spec.md: a language-ecosystem bucket is named "<ecosystem>::<source
    // name>"; every OS-distro bucket name is plain (no "::").
    const is_ecosystem = std.mem.indexOf(u8, bucket_name, "::") != null;

    var top = try db.cursor(gpa, &.{bucket_name});
    defer top.deinit();

    while (try top.next()) |pkg_entry| {
        if (!pkg_entry.is_bucket) continue; // every entry here is a per-package nested bucket (spec.md)
        const package = pkg_entry.key;

        var pkg_cur = try db.cursorInto(gpa, pkg_entry.value);
        defer pkg_cur.deinit();

        while (try pkg_cur.next()) |adv_entry| {
            if (adv_entry.is_bucket) continue; // never observed (spec.md); skip defensively, don't fail the whole ingest
            const advisory_id = adv_entry.key;

            const shared_adv: ?ingest.SharedAdvisory = blk: {
                const raw = shared.get(advisory_id) orelse break :blk null;
                break :blk ingest.parseSharedAdvisory(gpa, advisory_id, raw) catch {
                    stats.parse_error_count += 1;
                    break :blk null;
                };
            };

            const maybe_record = if (is_ecosystem) rec: {
                const parsed = ingest.parseEcosystemAdvisoryRecord(gpa, package, advisory_id, adv_entry.value) catch {
                    stats.parse_error_count += 1;
                    continue;
                };
                break :rec try ingest.mapEcosystemAdvisoryToRecord(gpa, bucket_name, parsed, shared_adv, stats);
            } else rec: {
                const parsed = ingest.parseOsAdvisoryRecord(gpa, package, advisory_id, adv_entry.value) catch {
                    stats.parse_error_count += 1;
                    continue;
                };
                break :rec try ingest.mapOsAdvisoryToRecord(gpa, bucket_name, parsed, shared_adv, stats);
            };
            const record = maybe_record orelse continue;

            const gop = try counts.getOrPut(record.eco_string);
            if (!gop.found_existing) {
                gop.key_ptr.* = try counts.allocator.dupe(u8, record.eco_string);
                gop.value_ptr.* = 0;
            }
            gop.value_ptr.* += 1;
            try writer.append(record);
        }
    }
}

/// The full-database ingestion entry point (spec 013 T013): opens no
/// files of its own (`db` is already open) and writes every mapped
/// record as pack files under `pack_dir`, through the same
/// `partition.PackWriter`/pack-file format OSV.dev ingestion uses.
///
/// `result_gpa` need only back the small merged summaries this function
/// allocates itself (the merged eco-count list, the concatenated pack/
/// data-source lists); the bulk of the ingested data lives in the
/// returned `IngestResult.arenas`, which the caller owns from this point
/// on (see `IngestResult`'s doc comment).
pub fn ingestDatabase(
    result_gpa: std.mem.Allocator,
    io: Io,
    db: *const bolt.BoltDb,
    pack_dir: Io.Dir,
    pack_buffer_bytes: usize,
) !IngestResult {
    const smp = std.heap.smp_allocator;

    // (a): built to completion before a single per-bucket task is
    // spawned -- see this file's top doc comment.
    var shared = try buildSharedIndex(smp, db);
    defer shared.deinit();

    const top_names = try db.topLevelBuckets(smp);
    defer {
        for (top_names) |n| smp.free(n);
        smp.free(top_names);
    }

    var solo: std.ArrayList([]const u8) = .empty;
    defer solo.deinit(smp);
    var small: std.ArrayList([]const u8) = .empty;
    defer small.deinit(smp);

    for (top_names) |n| {
        if (std.mem.eql(u8, n, "vulnerability")) continue; // consumed entirely by buildSharedIndex above
        if (isUnsupportedBucket(n)) continue; // see doc comment below
        const count = try countTopLevelEntries(smp, db, n);
        if (count > big_bucket_threshold) {
            try solo.append(smp, n);
        } else {
            try small.append(smp, n);
        }
    }

    const n_batches: usize = if (small.items.len == 0) 0 else @min(max_batch_tasks, small.items.len);
    var batches = try smp.alloc(std.ArrayList([]const u8), n_batches);
    defer {
        for (batches) |*b| b.deinit(smp);
        smp.free(batches);
    }
    for (batches) |*b| b.* = .empty;
    for (small.items, 0..) |n, i| try batches[i % n_batches].append(smp, n);

    const total_tasks = solo.items.len + n_batches;
    if (total_tasks == 0) return .{};

    const slots = try smp.alloc(BucketSlot, total_tasks);
    defer smp.free(slots);

    var idx: usize = 0;
    for (solo.items, 0..) |_, si| {
        slots[idx] = .{ .arena = .init(smp), .slice_index = @intCast(idx), .bucket_names = solo.items[si..][0..1] };
        idx += 1;
    }
    for (batches) |*b| {
        slots[idx] = .{ .arena = .init(smp), .slice_index = @intCast(idx), .bucket_names = b.items };
        idx += 1;
    }

    var group: Io.Group = .init;
    for (slots) |*s| {
        spawn(&group, io, bucketTask, .{ io, smp, db, &shared, pack_dir, pack_buffer_bytes, s });
    }
    try group.await(io);

    // Constitution IV / spec.md's Edge Cases: any one task's failure
    // (a page this reader can't recognise, a JSON shape it can't parse,
    // ...) fails the whole ingest loudly rather than silently returning
    // packs built from only some buckets.
    for (slots) |*s| {
        if (s.err) |err| {
            for (slots) |*s2| s2.arena.deinit();
            return err;
        }
    }

    // Ownership of every slot's arena (and everything it holds) passes
    // to the returned `IngestResult` from here on; `slots` itself (the
    // small struct-of-pointers array) is still freed by this function's
    // own `defer` above, but never the arenas it names.
    const arenas = try result_gpa.alloc(std.heap.ArenaAllocator, slots.len);
    var packs_list: std.ArrayList(partition.PackInfo) = .empty;
    var sources_list: std.ArrayList(ingest.DataSourceEntry) = .empty;
    var merged_counts: std.StringHashMap(u32) = .init(result_gpa);
    defer merged_counts.deinit();
    var stats: partition.Stats = .{};

    for (slots, 0..) |*s, i| {
        arenas[i] = s.arena;
        stats.add(s.stats);
        try packs_list.appendSlice(result_gpa, s.packs);
        try sources_list.appendSlice(result_gpa, s.data_sources);
        for (s.eco_counts) |c| {
            const gop = try merged_counts.getOrPut(c.name);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += c.count;
        }
    }

    const eco_list = try result_gpa.alloc(shard_writer.EcoCount, merged_counts.count());
    {
        var it = merged_counts.iterator();
        var i: usize = 0;
        while (it.next()) |kv| : (i += 1) eco_list[i] = .{ .name = kv.key_ptr.*, .count = kv.value_ptr.* };
    }

    return .{
        .arenas = arenas,
        .stats = stats,
        .packs = try packs_list.toOwnedSlice(result_gpa),
        .eco_counts = eco_list,
        .data_sources = try sources_list.toOwnedSlice(result_gpa),
    };
}

// ---------------------------------------------------------------------
// Tests (spec 013 T013): end-to-end through the real committed fixture,
// network-free (Constitution IV).
// ---------------------------------------------------------------------

const testing = std.testing;

fn openFixture(io: Io) !bolt.BoltDb {
    return bolt.BoltDb.open(io, "tests/fixtures/trivydb/mini.trivy.db");
}

/// Reads every record out of every pack `result.packs` names, decoding
/// through `partition.decodeRecord` exactly as `partition.zig`'s own
/// pack-file tests do, so this test exercises the real on-disk pack
/// format `ingestDatabase` wrote, not just its in-memory `Record`s.
fn readAllPackRecords(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, packs: []const partition.PackInfo) ![]partition.Record {
    var out: std.ArrayList(partition.Record) = .empty;
    for (packs) |p| {
        const bytes = try dir.readFileAlloc(io, p.name, gpa, .unlimited);
        var pos: usize = partition.pack_data_off;
        while (pos < bytes.len) {
            const dec = try partition.decodeRecord(gpa, bytes[pos..]);
            try out.append(gpa, dec.record);
            pos += dec.len;
        }
    }
    return out.toOwnedSlice(gpa);
}

test "ingestDatabase: end-to-end against the committed fixture covers every advisory in every bucket" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var result = try ingestDatabase(testing.allocator, io, &db, tmp.dir, partition.default_pack_buffer_bytes);
    defer result.deinit(testing.allocator);

    // Reading the written packs back decodes into freshly-allocated
    // `Record`s (aliases/rows arrays, per `decodeRecord`'s own doc
    // comment) that this test never needs past its own assertions --
    // an arena, not `testing.allocator` directly, exactly as
    // `partition.zig`'s own pack-file round-trip test does.
    var read_arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer read_arena.deinit();
    const rgpa = read_arena.allocator();

    // The fixture's four distro/ecosystem advisories (data-source and
    // vulnerability contribute no partition.Record of their own):
    //   debian 12/openssl: CVE-2023-1111 (fixed), CVE-2023-3333 (severity-only)
    //   wolfi/openssl:     CVE-2023-4444 ("0" sentinel -> open, no shared join)
    //   npm ecosystem/lodash: GHSA-xxxx-xxxx-xxxx (VulnerableVersions range)
    const records = try readAllPackRecords(rgpa, io, tmp.dir, result.packs);
    try testing.expectEqual(@as(usize, 4), records.len);

    var by_id: std.StringHashMap(partition.Record) = .init(rgpa);
    for (records) |r| try by_id.put(r.advisory_id, r);

    // debian 12/openssl, CVE-2023-1111: fixed, dpkg-encoded, shared join hit.
    {
        const r = by_id.get("CVE-2023-1111").?;
        try testing.expectEqualStrings("Debian:12", r.eco_string);
        try testing.expectEqualStrings("openssl", r.name);
        try testing.expectEqual(@as(usize, 1), r.rows.len);
        try testing.expectEqual(format.RangeKind.fixed, r.rows[0].kind);
        try testing.expectEqualStrings("1.2.3-1", r.rows[0].hi_raw.?);
        try testing.expect(!r.rows[0].hi_is_raw_fallback);
    }

    // debian 12/openssl, CVE-2023-3333: severity-only, open row, shared
    // join hit ("LOW" wins per pickCvssInfo's documented precedence).
    {
        const r = by_id.get("CVE-2023-3333").?;
        try testing.expectEqualStrings("Debian:12", r.eco_string);
        try testing.expectEqual(@as(usize, 1), r.rows.len);
        try testing.expectEqual(format.RangeKind.open, r.rows[0].kind);
    }

    // wolfi/openssl, CVE-2023-4444: "0" sentinel normalised to no fixed
    // version, and this id has no vulnerability-bucket entry at all.
    {
        const r = by_id.get("CVE-2023-4444").?;
        try testing.expectEqualStrings("Wolfi", r.eco_string);
        try testing.expectEqual(@as(usize, 1), r.rows.len);
        try testing.expectEqual(format.RangeKind.open, r.rows[0].kind);
    }

    // npm ecosystem/lodash: VulnerableVersions ">=1.0.0, <2.0.0" flattened
    // through sweepRange to a single fixed row (encodable semver).
    {
        const r = by_id.get("GHSA-xxxx-xxxx-xxxx").?;
        try testing.expectEqualStrings("npm", r.eco_string);
        try testing.expectEqualStrings("lodash", r.name);
        try testing.expect(r.rows.len >= 1);
    }

    // eco_counts covers exactly the ecosystems the four records above
    // belong to.
    var eco_seen: std.StringHashMap(u32) = .init(testing.allocator);
    defer eco_seen.deinit();
    for (result.eco_counts) |c| try eco_seen.put(c.name, c.count);
    try testing.expectEqual(@as(u32, 2), eco_seen.get("Debian:12").?); // CVE-2023-1111 + CVE-2023-3333
    try testing.expectEqual(@as(u32, 1), eco_seen.get("Wolfi").?);
    try testing.expectEqual(@as(u32, 1), eco_seen.get("npm").?);

    // data-source attribution: both entries the fixture wrote.
    try testing.expectEqual(@as(usize, 2), result.data_sources.len);
    var ds_by_bucket: std.StringHashMap(ingest.DataSourceEntry) = .init(testing.allocator);
    defer ds_by_bucket.deinit();
    for (result.data_sources) |d| try ds_by_bucket.put(d.bucket_name, d);
    try testing.expectEqualStrings("Debian Security Tracker", ds_by_bucket.get("debian 12").?.source_name);
    try testing.expectEqualStrings("Wolfi Secdb", ds_by_bucket.get("wolfi").?.source_name);
}
