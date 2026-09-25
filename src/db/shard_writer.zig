//! S3/S4 of the update pipeline (design.md §4.2, §8.4–§8.6): shard sizing
//! from measured record bytes, and building one shard file's exact byte
//! layout (design.md §3.5) from a base ecosystem's `partition.zig` records.
//!
//! `writeShard` is the one function `update.zig` spawns per shard (one
//! `Io.Group` task each, private arena, exclusive output file —
//! Constitution II); everything above it in this file (`planShards`,
//! `buildEcoTable`) is parent-side, serial bookkeeping (design.md §8.4 "S3
//! shard plan (parent, serial, microseconds)").
//!
//! Deviation note: the body is assembled fully in memory
//! (`std.Io.Writer.Allocating`) before one positional write, rather than
//! streamed through a 1 MiB buffered writer while hashing (design.md
//! §8.5's literal wording). Shards are capped at `--shard-bytes` (16 MiB
//! default, 64 MiB max) by construction (§4.2), and design.md's own memory
//! accounting already budgets "records + build structures + write buffer"
//! at `~3 × shard_bytes` per concurrent shard task (§8.5) — building the
//! body in memory fits inside that same budget, so nothing here changes
//! SC-005's numbers; it just replaces a streaming writer with a simpler
//! one-shot `Allocating` buffer plus a single post-hoc BLAKE3/page-CRC
//! pass over it.

const std = @import("std");
const format = @import("format.zig");
const partition = @import("partition.zig");
const scheme_mod = @import("version/scheme.zig");
const Scheme = scheme_mod.Scheme;
const Io = std.Io;
const publish = @import("publish.zig");

// ---------------------------------------------------------------------
// §4.2 shard sizing
// ---------------------------------------------------------------------

pub const PlanOptions = struct {
    /// `--shard-bytes` (default 16 MiB, capped at 64 MiB).
    shard_bytes: u64 = 16 * 1024 * 1024,
    /// `--shards`, when non-null, overrides the measured target count.
    shards_override: ?u32 = null,
    cpu_count: u32 = 1,
};

pub const ShardPlan = struct {
    bucket_lo: u16,
    bucket_hi: u16,
};

/// Sums `records`' encoded size per sub-bucket (a rough but stable proxy
/// for the bytes a shard build will actually write — every row/string a
/// record contributes, not a fixed struct size, so bigger records make
/// bigger measured buckets) and coalesces contiguous sub-buckets into
/// shards no larger than `opts.shard_bytes`, with a floor of
/// `min(cpu_count, sub_bucket_count)` shards for ecosystems above 4 MiB
/// total (design.md §4.2's `S_min`/`target` formula).
pub fn planShards(gpa: std.mem.Allocator, records: []const partition.Record, opts: PlanOptions) ![]ShardPlan {
    const sub_bucket_count: usize = @as(usize, 1) << format.sub_bucket_bits;
    var bytes_per_bucket = try gpa.alloc(u64, sub_bucket_count);
    defer gpa.free(bytes_per_bucket);
    @memset(bytes_per_bucket, 0);

    var total_bytes: u64 = 0;
    for (records) |rec| {
        const sz = measureRecord(rec);
        bytes_per_bucket[rec.sub_bucket] += sz;
        total_bytes += sz;
    }

    const s_min: u32 = if (opts.shards_override) |n|
        n
    else if (total_bytes > 4 * 1024 * 1024)
        @max(1, @min(opts.cpu_count, @as(u32, @intCast(sub_bucket_count))))
    else
        1;

    var out: std.ArrayList(ShardPlan) = .empty;
    var lo: usize = 0;
    var acc: u64 = 0;
    var i: usize = 0;
    while (i < sub_bucket_count) : (i += 1) {
        acc += bytes_per_bucket[i];
        const remaining_buckets = sub_bucket_count - i - 1;
        const remaining_shards_needed = if (out.items.len + 1 < s_min) s_min - (out.items.len + 1) else 0;
        // Close the shard when it would exceed the byte budget (and there's
        // more than one bucket left), or when running out of buckets would
        // otherwise make it impossible to reach the S_min floor.
        if ((acc > opts.shard_bytes and i > lo) or (remaining_buckets == remaining_shards_needed and remaining_shards_needed > 0)) {
            try out.append(gpa, .{ .bucket_lo = @intCast(lo), .bucket_hi = @intCast(i) });
            lo = i + 1;
            acc = 0;
        }
    }
    if (lo <= sub_bucket_count - 1) {
        try out.append(gpa, .{ .bucket_lo = @intCast(lo), .bucket_hi = @intCast(sub_bucket_count - 1) });
    }
    return out.toOwnedSlice(gpa);
}

fn measureRecord(rec: partition.Record) u64 {
    var n: u64 = 64 + rec.name.len + rec.eco_string.len + rec.advisory_id.len + rec.modified.len;
    for (rec.aliases) |a| n += a.len + 4;
    if (rec.summary) |s| n += s.len;
    if (rec.cvss_vector) |v| n += v.len;
    for (rec.rows) |row| {
        n += 24;
        if (row.lo_raw) |s| n += s.len;
        if (row.hi_raw) |s| n += s.len;
        for (row.exact_versions) |ev| n += ev.raw.len + 8;
    }
    return n;
}

// ---------------------------------------------------------------------
// Eco table (per base ecosystem, shared read-only by every shard task)
// ---------------------------------------------------------------------

pub const EcoEntry = struct {
    eco_id: u16,
    base_eco_id: u16,
    scheme: Scheme,
    name: []const u8,
    advisory_count: u32,
};

pub const EcoTableResult = struct {
    entries: []EcoEntry,
    next_eco_id: u16,
};

/// Assigns dense global `eco_id`s (design.md §4.1) to every distinct exact
/// ecosystem string in `records`, starting at `starting_eco_id` (the
/// parent's running counter, threaded across base ecosystems so ids stay
/// unique manifest-wide — see `update.zig`). Sorted by name for a
/// deterministic, byte-identical-on-rebuild manifest.
pub fn buildEcoTable(
    gpa: std.mem.Allocator,
    base_eco_id: u16,
    records: []const partition.Record,
    starting_eco_id: u16,
) !EcoTableResult {
    var seen: std.StringHashMap(u32) = .init(gpa);
    defer seen.deinit();
    var entries: std.ArrayList(EcoEntry) = .empty;

    for (records) |rec| {
        const gop = try seen.getOrPut(rec.eco_string);
        if (!gop.found_existing) {
            gop.value_ptr.* = @intCast(entries.items.len);
            const scheme = partition.nativeSchemeForBase(rec.base_eco);
            try entries.append(gpa, .{ .eco_id = 0, .base_eco_id = base_eco_id, .scheme = scheme, .name = rec.eco_string, .advisory_count = 0 });
        }
        entries.items[gop.value_ptr.*].advisory_count += 1;
    }

    const items = try entries.toOwnedSlice(gpa);
    std.mem.sort(EcoEntry, items, {}, struct {
        fn lessThan(_: void, a: EcoEntry, b: EcoEntry) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);
    var next = starting_eco_id;
    for (items) |*e| {
        e.eco_id = next;
        next += 1;
    }
    return .{ .entries = items, .next_eco_id = next };
}

// ---------------------------------------------------------------------
// §3.5 shard body build
// ---------------------------------------------------------------------

const RowBuild = struct {
    advisory_tmp_idx: u32,
    kind: format.RangeKind,
    scheme: Scheme,
    lo_raw: ?[]const u8,
    hi_raw: ?[]const u8,
    lo_key: ?[]const u8,
    hi_key: ?[]const u8,
    lo_is_raw: bool,
    hi_is_raw: bool,
    exact_versions: []const partition.ExactVersion,
};

const RunBuild = struct {
    eco_id: u16,
    scheme: Scheme,
    rows: std.ArrayList(RowBuild) = .empty,
};

const PkgBuild = struct {
    name: []const u8,
    name_hash: u64,
    runs: std.ArrayList(RunBuild) = .empty,
    range_total: u32 = 0,
    schemes_mask: u8 = 0,
};

const AdvisoryBuild = struct {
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

const StringsBuilder = struct {
    buf: std.ArrayList(u8) = .empty,
    map: std.StringHashMap(u32),

    fn init(gpa: std.mem.Allocator) StringsBuilder {
        return .{ .map = .init(gpa) };
    }
    fn deinit(self: *StringsBuilder, gpa: std.mem.Allocator) void {
        self.buf.deinit(gpa);
        self.map.deinit();
    }
    fn intern(self: *StringsBuilder, gpa: std.mem.Allocator, s: []const u8) !u32 {
        if (self.map.get(s)) |off| return off;
        const off: u32 = @intCast(self.buf.items.len);
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(s.len), .little);
        try self.buf.appendSlice(gpa, &len_buf);
        try self.buf.appendSlice(gpa, s);
        try self.map.put(s, off);
        return off;
    }
};

const KeysBuilder = struct {
    buf: std.ArrayList(u8) = .empty,
    map: std.StringHashMap(u32),

    fn init(gpa: std.mem.Allocator) KeysBuilder {
        return .{ .map = .init(gpa) };
    }
    fn deinit(self: *KeysBuilder, gpa: std.mem.Allocator) void {
        self.buf.deinit(gpa);
        self.map.deinit();
    }
    fn intern(self: *KeysBuilder, gpa: std.mem.Allocator, key: []const u8) !u32 {
        if (self.map.get(key)) |off| return off;
        const off: u32 = @intCast(self.buf.items.len);
        try self.buf.append(gpa, @intCast(key.len));
        try self.buf.appendSlice(gpa, key);
        try self.map.put(key, off);
        return off;
    }
};

fn writeSectionEntry(table: *[format.shard_section_count]format.SectionEntry, idx: usize, off: u64, len: u64) void {
    table[idx] = .{ .off = off, .len = len };
}

fn padTo(buf: *std.ArrayList(u8), gpa: std.mem.Allocator, alignment: u64) !void {
    const rem = buf.items.len % alignment;
    if (rem == 0) return;
    try buf.appendNTimes(gpa, 0, alignment - rem);
}

pub const PreviousShard = struct {
    body_blake3: [32]u8,
    built_generation: u64,
};

pub const WriteShardOptions = struct {
    gpa: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    file_name: []const u8,
    base_eco_id: u16,
    shard_index: u16,
    plan: ShardPlan,
    records: []const partition.Record,
    eco_table: []const EcoEntry,
    default_scheme: Scheme,
    name_norm: u8,
    built_generation: u64,
    built_unix_ns: u64,
    upstream_zip_blake3: [32]u8,
    /// When set and the freshly built body's BLAKE3 matches, the previous
    /// generation's shard file is hard-linked instead of writing new bytes
    /// (design.md §7.2/§8.5's within-rebuild dedup).
    previous: ?PreviousShard = null,
    previous_dir: ?Io.Dir = null,
};

pub const WriteShardResult = struct {
    row: format.ShardRow,
    hard_linked: bool,
};

/// Builds and writes one shard file (design.md §3.5). `opts.records` must
/// already be filtered to `opts.plan`'s bucket range (callers pass each
/// shard task its own slice, or the whole ecosystem's records — this
/// function filters again defensively, cheaply, since a shard-sized slice
/// is small).
pub fn writeShard(opts: WriteShardOptions) !WriteShardResult {
    // Every allocation below is pure scratch (the only durable output is
    // the returned-by-value `ShardRow` plus the file written to disk), so
    // it all comes from a arena local to this call rather than
    // `opts.gpa` directly — this holds even when `opts.gpa` is itself
    // already a per-task arena (design.md's intended shape), and also
    // lets a leak-checking allocator be passed directly in tests.
    var scratch: std.heap.ArenaAllocator = .init(opts.gpa);
    defer scratch.deinit();
    const gpa = scratch.allocator();

    var eco_lookup: std.StringHashMap(EcoEntry) = .init(gpa);
    defer eco_lookup.deinit();
    for (opts.eco_table) |e| try eco_lookup.put(e.name, e);

    var pkg_map: std.StringHashMap(usize) = .init(gpa);
    defer pkg_map.deinit();
    var pkgs: std.ArrayList(PkgBuild) = .empty;

    var adv_map: std.StringHashMap(u32) = .init(gpa);
    defer adv_map.deinit();
    var advs: std.ArrayList(AdvisoryBuild) = .empty;

    for (opts.records) |rec| {
        if (rec.sub_bucket < opts.plan.bucket_lo or rec.sub_bucket > opts.plan.bucket_hi) continue;
        const eco = eco_lookup.get(rec.eco_string) orelse continue;

        const pkg_idx = blk: {
            const gop = try pkg_map.getOrPut(rec.name);
            if (!gop.found_existing) {
                gop.value_ptr.* = pkgs.items.len;
                try pkgs.append(gpa, .{ .name = rec.name, .name_hash = rec.name_hash });
            }
            break :blk gop.value_ptr.*;
        };
        const pkg = &pkgs.items[pkg_idx];

        const adv_idx = blk: {
            const gop = try adv_map.getOrPut(rec.advisory_id);
            if (!gop.found_existing) {
                gop.value_ptr.* = @intCast(advs.items.len);
                try advs.append(gpa, .{
                    .id = rec.advisory_id,
                    .aliases = rec.aliases,
                    .modified = rec.modified,
                    .published_unix = rec.published_unix,
                    .summary = rec.summary,
                    .cvss_vector = rec.cvss_vector,
                    .severity_class = rec.severity_class,
                    .severity_source = rec.severity_source,
                    .cvss_x10 = rec.cvss_x10,
                });
            }
            break :blk gop.value_ptr.*;
        };

        const run_idx = blk: {
            for (pkg.runs.items, 0..) |r, i| if (r.eco_id == eco.eco_id) break :blk i;
            try pkg.runs.append(gpa, .{ .eco_id = eco.eco_id, .scheme = eco.scheme });
            break :blk pkg.runs.items.len - 1;
        };
        const run = &pkg.runs.items[run_idx];

        for (rec.rows) |row| {
            try run.rows.append(gpa, .{
                .advisory_tmp_idx = adv_idx,
                .kind = row.kind,
                .scheme = row.scheme,
                .lo_raw = row.lo_raw,
                .hi_raw = row.hi_raw,
                .lo_key = row.lo_key,
                .hi_key = row.hi_key,
                .lo_is_raw = row.lo_is_raw_fallback,
                .hi_is_raw = row.hi_is_raw_fallback,
                .exact_versions = row.exact_versions,
            });
            pkg.range_total += 1;
            // Bit `(scheme's enum value - 1)`, not the enum value itself:
            // `Scheme` has 9 variants (`.none = 0` through `.gomod = 8`),
            // so the raw enum value doesn't fit a `u8` mask's 8 bit
            // positions (`.gomod`'s `8` would need a 9th bit, and
            // `@intCast` into the `u3` shift amount would panic on it —
            // found by review while auditing this wave's changes: a real
            // Go advisory with an exact-list `versions[]` entry, which
            // routes through `nativeSchemeForBase` to `.gomod`, aborted
            // the whole `db update` process here). `.none` is excluded by
            // the guard above, so the remaining range is exactly 1..8,
            // shifted to fit 0..7 — see `format.zig`'s updated doc
            // comment on `PkgRow.schemes_mask` for the reader-facing
            // contract this establishes.
            if (row.scheme != .none) pkg.schemes_mask |= @as(u8, 1) << @as(u3, @intCast(@intFromEnum(row.scheme) - 1));
        }
    }

    // Advisory permutation: final ADVISORY table is sorted by id bytes.
    const adv_order = try gpa.alloc(u32, advs.items.len);
    defer gpa.free(adv_order);
    for (adv_order, 0..) |*o, i| o.* = @intCast(i);
    std.mem.sort(u32, adv_order, advs.items, struct {
        fn lessThan(items: []const AdvisoryBuild, a: u32, b: u32) bool {
            return std.mem.order(u8, items[a].id, items[b].id) == .lt;
        }
    }.lessThan);
    const old_to_new = try gpa.alloc(u32, advs.items.len);
    defer gpa.free(old_to_new);
    for (adv_order, 0..) |old, new| old_to_new[old] = @intCast(new);

    // PKG order: (h & (m-1), h).
    const n: u32 = @intCast(pkgs.items.len);
    const m: u32 = if (n == 0) 1 else std.math.ceilPowerOfTwoAssert(u32, 2 * n);
    const PkgIdx = struct { idx: u32, h: u64, pkg: u32 };
    var pkg_order = try gpa.alloc(PkgIdx, pkgs.items.len);
    defer gpa.free(pkg_order);
    for (pkgs.items, 0..) |p, i| {
        pkg_order[i] = .{ .idx = @intCast(p.name_hash & (m - 1)), .h = p.name_hash, .pkg = @intCast(i) };
    }
    std.mem.sort(PkgIdx, pkg_order, {}, struct {
        fn lessThan(_: void, a: PkgIdx, b: PkgIdx) bool {
            if (a.idx != b.idx) return a.idx < b.idx;
            return a.h < b.h;
        }
    }.lessThan);

    // --- assemble sections ---
    var buckets: std.ArrayList(format.BucketEntry) = .empty;
    defer buckets.deinit(gpa);
    try buckets.appendNTimes(gpa, .{ .fp = 0, .pkg_idx = format.empty_pkg_idx }, m);

    var pkg_rows: std.ArrayList(format.PkgRow) = .empty;
    var names_buf: std.ArrayList(u8) = .empty;
    var runs_buf: std.ArrayList(format.RunRow) = .empty;
    var ranges_buf: std.ArrayList(format.RangeRow) = .empty;
    var range_raw_buf: std.ArrayList(format.RangeRawRow) = .empty;
    var lists_buf: std.ArrayList(u8) = .empty;
    var advisory_rows: std.ArrayList(format.AdvisoryRow) = .empty;
    var aliases_buf: std.ArrayList(u32) = .empty;
    defer {
        pkg_rows.deinit(gpa);
        names_buf.deinit(gpa);
        runs_buf.deinit(gpa);
        ranges_buf.deinit(gpa);
        range_raw_buf.deinit(gpa);
        lists_buf.deinit(gpa);
        advisory_rows.deinit(gpa);
        aliases_buf.deinit(gpa);
    }
    var strings: StringsBuilder = .init(gpa);
    defer strings.deinit(gpa);
    var keys: KeysBuilder = .init(gpa);
    defer keys.deinit(gpa);

    // ADVISORY + ALIASES, in final (sorted) order.
    for (adv_order) |old| {
        const a = advs.items[old];
        var alias_first: u32 = @intCast(aliases_buf.items.len);
        for (a.aliases) |al| {
            const off = try strings.intern(gpa, al);
            try aliases_buf.append(gpa, off);
        }
        if (a.aliases.len == 0) alias_first = 0;
        try advisory_rows.append(gpa, .{
            .id_off = try strings.intern(gpa, a.id),
            .alias_first = alias_first,
            .modified_str_off = try strings.intern(gpa, a.modified),
            .summary_off = if (a.summary) |s| try strings.intern(gpa, s) else format.absent_offset,
            .cvss_vector_off = if (a.cvss_vector) |v| try strings.intern(gpa, v) else format.absent_offset,
            .published_unix = a.published_unix,
            .cvss_x10 = a.cvss_x10,
            .alias_count = @intCast(a.aliases.len),
            .severity_class = @intFromEnum(a.severity_class),
            .severity_source = @intFromEnum(a.severity_source),
        });
    }

    // PKG + NAMES + RUNS + RANGES + KEYS + LISTS + RANGE_RAW, in PKG order.
    for (pkg_order) |po| {
        const pkg = &pkgs.items[po.pkg];
        const name_off: u32 = @intCast(names_buf.items.len);
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(pkg.name.len), .little);
        try names_buf.appendSlice(gpa, &len_buf);
        try names_buf.appendSlice(gpa, pkg.name);

        std.mem.sort(RunBuild, pkg.runs.items, {}, struct {
            fn lessThan(_: void, a: RunBuild, b: RunBuild) bool {
                return a.eco_id < b.eco_id;
            }
        }.lessThan);

        const run_first: u32 = @intCast(runs_buf.items.len);
        for (pkg.runs.items) |*run| {
            std.mem.sort(RowBuild, run.rows.items, run.rows.items, struct {
                fn lessThan(_: []const RowBuild, a: RowBuild, b: RowBuild) bool {
                    if (a.advisory_tmp_idx != b.advisory_tmp_idx) return a.advisory_tmp_idx < b.advisory_tmp_idx;
                    const ak = a.lo_key orelse a.lo_raw orelse "";
                    const bk = b.lo_key orelse b.lo_raw orelse "";
                    return std.mem.order(u8, ak, bk) == .lt;
                }
            }.lessThan);

            const range_first: u32 = @intCast(ranges_buf.items.len);
            for (run.rows.items) |row| {
                var lo_field: u32 = format.absent_offset;
                var hi_field: u32 = format.absent_offset;
                var flags: u8 = 0;
                var lo_str_off: u32 = format.absent_offset;
                var hi_str_off: u32 = format.absent_offset;

                if (row.lo_raw) |raw| {
                    lo_str_off = try strings.intern(gpa, raw);
                    if (row.lo_is_raw) {
                        lo_field = lo_str_off;
                        flags |= format.range_flag_lo_is_raw_string;
                    } else if (row.lo_key) |k| {
                        lo_field = try keys.intern(gpa, k);
                    }
                }
                switch (row.kind) {
                    .fixed, .last_affected, .limit => {
                        if (row.hi_raw) |raw| {
                            hi_str_off = try strings.intern(gpa, raw);
                            if (row.hi_is_raw) {
                                hi_field = hi_str_off;
                                flags |= format.range_flag_hi_is_raw_string;
                            } else if (row.hi_key) |k| {
                                hi_field = try keys.intern(gpa, k);
                            }
                        }
                    },
                    .exact_list => {
                        const list_off: u32 = @intCast(lists_buf.items.len);
                        var offs: std.ArrayList(u32) = .empty;
                        defer offs.deinit(gpa);
                        for (row.exact_versions) |ev| {
                            if (ev.key) |k| try offs.append(gpa, try keys.intern(gpa, k));
                        }
                        std.mem.sort(u32, offs.items, keys.buf.items, struct {
                            fn lessThan(buf: []const u8, a: u32, b: u32) bool {
                                const al = buf[a];
                                const bl = buf[b];
                                return std.mem.order(u8, buf[a + 1 ..][0..al], buf[b + 1 ..][0..bl]) == .lt;
                            }
                        }.lessThan);
                        var count_buf: [4]u8 = undefined;
                        std.mem.writeInt(u32, &count_buf, @intCast(offs.items.len), .little);
                        try lists_buf.appendSlice(gpa, &count_buf);
                        for (offs.items) |o| {
                            var ob: [4]u8 = undefined;
                            std.mem.writeInt(u32, &ob, o, .little);
                            try lists_buf.appendSlice(gpa, &ob);
                        }
                        hi_field = list_off;
                    },
                    .open => {},
                }

                try ranges_buf.append(gpa, .{
                    .advisory_idx = old_to_new[row.advisory_tmp_idx],
                    .lo_key = lo_field,
                    .hi_key = hi_field,
                    .kind = @intFromEnum(row.kind),
                    .scheme = @intFromEnum(row.scheme),
                    .flags = flags,
                });
                try range_raw_buf.append(gpa, .{ .lo_str = lo_str_off, .hi_str = hi_str_off });
            }
            try runs_buf.append(gpa, .{
                .eco_id = run.eco_id,
                .scheme = @intFromEnum(run.scheme),
                .flags = 0,
                .range_first = range_first,
                .range_count = @intCast(ranges_buf.items.len - range_first),
            });
        }

        try pkg_rows.append(gpa, .{
            .name_hash = pkg.name_hash,
            .name_off = name_off,
            .name_len = @intCast(pkg.name.len),
            .run_count = @intCast(pkg.runs.items.len),
            .run_first = run_first,
            .range_total = pkg.range_total,
            .schemes_mask = pkg.schemes_mask,
        });

        const bucket_pkg_idx: u32 = @intCast(pkg_rows.items.len - 1);
        var probe = po.idx;
        while (buckets.items[probe].pkg_idx != format.empty_pkg_idx) probe = (probe + 1) & (m - 1);
        buckets.items[probe] = .{ .fp = @truncate(po.h >> 22), .pkg_idx = bucket_pkg_idx };
    }

    var has_raw_fallback = false;
    for (ranges_buf.items) |r| {
        if (r.flags & (format.range_flag_lo_is_raw_string | format.range_flag_hi_is_raw_string) != 0) has_raw_fallback = true;
    }

    // --- write sections into one contiguous body buffer ---
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var section_table: [format.shard_section_count]format.SectionEntry = undefined;

    const base_off = format.shard_body_off;
    var cur: u64 = 0;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(buckets.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.buckets), base_off + cur, @as(u64, buckets.items.len) * @sizeOf(format.BucketEntry));
    cur = body.items.len;
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(pkg_rows.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.pkg), base_off + cur, @as(u64, pkg_rows.items.len) * @sizeOf(format.PkgRow));
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, names_buf.items);
    writeSectionEntry(&section_table, @intFromEnum(format.Section.names), base_off + cur, names_buf.items.len);
    try padTo(&body, gpa, 64);
    const hot_len = body.items.len; // sections 0-2
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(runs_buf.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.runs), base_off + cur, @as(u64, runs_buf.items.len) * @sizeOf(format.RunRow));
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(ranges_buf.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.ranges), base_off + cur, @as(u64, ranges_buf.items.len) * @sizeOf(format.RangeRow));
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, keys.buf.items);
    writeSectionEntry(&section_table, @intFromEnum(format.Section.keys), base_off + cur, keys.buf.items.len);
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, lists_buf.items);
    writeSectionEntry(&section_table, @intFromEnum(format.Section.lists), base_off + cur, lists_buf.items.len);
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(advisory_rows.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.advisory), base_off + cur, @as(u64, advisory_rows.items.len) * @sizeOf(format.AdvisoryRow));
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(aliases_buf.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.aliases), base_off + cur, @as(u64, aliases_buf.items.len) * @sizeOf(u32));
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, strings.buf.items);
    writeSectionEntry(&section_table, @intFromEnum(format.Section.strings), base_off + cur, strings.buf.items.len);
    try padTo(&body, gpa, 64);
    cur = body.items.len;

    try body.appendSlice(gpa, std.mem.sliceAsBytes(range_raw_buf.items));
    writeSectionEntry(&section_table, @intFromEnum(format.Section.range_raw), base_off + cur, @as(u64, range_raw_buf.items.len) * @sizeOf(format.RangeRawRow));
    // PAGE_CRC must start page-aligned (design.md §3.5).
    try padTo(&body, gpa, format.shard_page_size);
    cur = body.items.len;

    const page_count: u32 = @intCast(cur / format.shard_page_size);
    var page_crc: std.ArrayList(u8) = .empty;
    defer page_crc.deinit(gpa);
    {
        var p: usize = 0;
        while (p < page_count) : (p += 1) {
            const page = body.items[p * format.shard_page_size ..][0..format.shard_page_size];
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, format.crc32c(page), .little);
            try page_crc.appendSlice(gpa, &b);
        }
    }
    try body.appendSlice(gpa, page_crc.items);
    writeSectionEntry(&section_table, @intFromEnum(format.Section.page_crc), base_off + cur, page_crc.items.len);
    try padTo(&body, gpa, 64);

    for (12..format.shard_section_count) |idx| writeSectionEntry(&section_table, idx, base_off + body.items.len, 0);

    const body_blake3 = format.blake3(body.items);
    const file_len = format.shard_body_off + body.items.len;
    const page_crc_crc32c = format.crc32c(page_crc.items);

    var header: format.ShardHeader = .{
        .magic = format.magic_shard,
        .format_minor = format.format_minor,
        .header_len = @sizeOf(format.ShardHeader),
        .base_eco_id = opts.base_eco_id,
        .shard_index = opts.shard_index,
        .bucket_lo = opts.plan.bucket_lo,
        .bucket_hi = opts.plan.bucket_hi,
        .hash_algo = format.hash_algo_xxhash3_64,
        .name_norm_version = format.current_name_norm_version,
        .encoders_version = format.current_encoders_version,
        .default_scheme = @intFromEnum(opts.default_scheme),
        .name_norm = opts.name_norm,
        .flags = (if (has_raw_fallback) format.shard_flag_has_raw_fallback else 0) |
            (if (lists_buf.items.len > 0) format.shard_flag_has_exact_lists else 0),
        .byte_order = format.byte_order_marker,
        .sub_bucket_bits = format.sub_bucket_bits,
        .package_count = @intCast(pkg_rows.items.len),
        .bucket_count = m,
        .run_count = @intCast(runs_buf.items.len),
        .range_count = @intCast(ranges_buf.items.len),
        .advisory_count = @intCast(advisory_rows.items.len),
        .list_count = 0, // fixed up below via countLists
        .page_count = page_count,
        .file_len = file_len,
        .built_generation = opts.built_generation,
        .built_unix_ns = opts.built_unix_ns,
        .upstream_zip_blake3 = opts.upstream_zip_blake3,
        .body_blake3 = body_blake3,
        .hot_len = @intCast(hot_len),
        .page_crc_crc32c = page_crc_crc32c,
        .header_crc32c = 0,
    };
    header.list_count = countLists(lists_buf.items);
    header.header_crc32c = format.crc32c(std.mem.asBytes(&header)[0..160]);

    // Hard-link within-rebuild dedup (design.md §7.2/§8.5): identical body
    // bytes to the previous generation's shard at this same bucket range.
    if (opts.previous) |prev| {
        if (std.mem.eql(u8, &prev.body_blake3, &body_blake3)) {
            if (opts.previous_dir) |prev_dir| {
                try prev_dir.hardLink(opts.file_name, opts.dir, opts.file_name, opts.io, .{});
                return .{
                    .row = shardRow(opts, header, prev.built_generation),
                    .hard_linked = true,
                };
            }
        }
    }

    var atomic_file = try opts.dir.createFileAtomic(opts.io, opts.file_name, .{ .replace = false });
    defer atomic_file.deinit(opts.io);
    try atomic_file.file.writePositionalAll(opts.io, std.mem.asBytes(&header), 0);
    try atomic_file.file.writePositionalAll(opts.io, std.mem.sliceAsBytes(&section_table), format.shard_section_table_off);
    try atomic_file.file.writePositionalAll(opts.io, body.items, format.shard_body_off);
    try atomic_file.file.sync(opts.io);
    try atomic_file.link(opts.io);
    try publish.checkFault(.after_shard_link);

    return .{ .row = shardRow(opts, header, opts.built_generation), .hard_linked = false };
}

fn countLists(lists_buf: []const u8) u32 {
    var n: u32 = 0;
    var i: usize = 0;
    while (i < lists_buf.len) {
        const count = std.mem.readInt(u32, lists_buf[i..][0..4], .little);
        i += 4 + @as(usize, count) * 4;
        n += 1;
    }
    return n;
}

fn shardRow(opts: WriteShardOptions, header: format.ShardHeader, built_generation: u64) format.ShardRow {
    return .{
        .base_eco_id = opts.base_eco_id,
        .shard_index = opts.shard_index,
        .bucket_lo = opts.plan.bucket_lo,
        .bucket_hi = opts.plan.bucket_hi,
        .file_len = header.file_len,
        .built_generation = built_generation,
        .body_blake3 = header.body_blake3,
        .package_count = header.package_count,
        .range_count = header.range_count,
        .advisory_count = header.advisory_count,
        .hot_len = header.hot_len,
        .page_crc_crc32c = header.page_crc_crc32c,
    };
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn makeRecord(gpa: std.mem.Allocator, base_eco: []const u8, eco_string: []const u8, name: []const u8, advisory_id: []const u8, fixed: []const u8) !partition.Record {
    const scheme = partition.nativeSchemeForBase(base_eco);
    const key = try scheme_mod.encode(gpa, scheme, fixed);
    const rows = try gpa.alloc(partition.Row, 1);
    rows[0] = .{ .kind = .fixed, .scheme = scheme, .hi_raw = fixed, .hi_key = key };
    var buf: [256]u8 = undefined;
    const norm = try @import("names.zig").normalise(base_eco, name, &buf);
    const norm_owned = try gpa.dupe(u8, norm);
    const h = std.hash.XxHash3.hash(format.hash_seed, norm_owned);
    return .{
        .name_hash = h,
        .sub_bucket = @intCast(h >> (64 - format.sub_bucket_bits)),
        .eco_string = eco_string,
        .base_eco = base_eco,
        .name = norm_owned,
        .advisory_id = advisory_id,
        .aliases = &.{},
        .modified = "2024-01-01T00:00:00Z",
        .published_unix = 0,
        .summary = null,
        .cvss_vector = null,
        .severity_class = .unknown,
        .severity_source = .none,
        .cvss_x10 = 0,
        .rows = rows,
    };
}

test "planShards: tiny corpus becomes one shard" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const recs = [_]partition.Record{try makeRecord(a, "Debian", "Debian:12", "libfoo", "DSA-1", "1.2.3")};
    const plans = try planShards(gpa, &recs, .{ .cpu_count = 8 });
    defer gpa.free(plans);
    try testing.expectEqual(@as(usize, 1), plans.len);
    try testing.expectEqual(@as(u16, 0), plans[0].bucket_lo);
    try testing.expectEqual(@as(u16, 1023), plans[0].bucket_hi);
}

test "writeShard: round-trips a single package/run/range through the exact byte layout" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const recs = [_]partition.Record{try makeRecord(a, "Debian", "Debian:12", "libfoo", "DSA-1", "1.2.3")};
    const eco_result = try buildEcoTable(gpa, 1, &recs, 0);
    defer gpa.free(eco_result.entries);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const result = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = tmp.dir,
        .file_name = "s000.z2s",
        .base_eco_id = 1,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .records = &recs,
        .eco_table = eco_result.entries,
        .default_scheme = .dpkg,
        .name_norm = 0,
        .built_generation = 1,
        .built_unix_ns = 1000,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
    });

    try testing.expectEqual(@as(u32, 1), result.row.package_count);
    try testing.expectEqual(@as(u32, 1), result.row.range_count);
    try testing.expectEqual(@as(u32, 1), result.row.advisory_count);
    try testing.expect(!result.hard_linked);

    // Re-read and sanity-check via format.zig's own bounds-checked accessors.
    const bytes = try tmp.dir.readFileAlloc(io, "s000.z2s", gpa, .unlimited);
    defer gpa.free(bytes);
    try testing.expectEqual(@as(u64, bytes.len), result.row.file_len);
    const header = std.mem.bytesToValue(format.ShardHeader, bytes[0..@sizeOf(format.ShardHeader)]);
    try testing.expectEqualSlices(u8, &format.magic_shard, &header.magic);
    try testing.expect(format.verifyCrc32c(bytes[0..160], header.header_crc32c));
    try testing.expect(format.verifyBlake3(bytes[format.shard_body_off..bytes.len], header.body_blake3));

    const table_bytes = bytes[format.shard_section_table_off..][0..format.shard_section_table_len];
    var table: [format.shard_section_count]format.SectionEntry align(8) = undefined;
    @memcpy(std.mem.sliceAsBytes(&table), table_bytes);
    const pkg_section = try format.sectionBytes(bytes, &table, @intFromEnum(format.Section.pkg));
    const pkg_row = try format.rowAt(format.PkgRow, pkg_section, 0);
    try testing.expectEqual(@as(u16, 1), pkg_row.run_count);

    const names_section = try format.sectionBytes(bytes, &table, @intFromEnum(format.Section.names));
    const name = try format.readString16(names_section, pkg_row.name_off);
    try testing.expectEqualStrings("libfoo", name);
}

test "writeShard: a .gomod-scheme row (Scheme's highest enum value, 8) does not overflow schemes_mask's u3 shift" {
    // Regression test (found by review while auditing this wave's other
    // changes, not part of any task's original scope): `Scheme` has 9
    // variants (`.none = 0` .. `.gomod = 8`), one more than a `u8` mask has
    // bit positions for. The Go ecosystem's native scheme is `.gomod`
    // (`partition.nativeSchemeForBase("Go")`), so any real Go advisory
    // whose row reaches this package's `schemes_mask` computation used to
    // `@intCast` the raw enum value `8` into a `u3` shift amount and panic
    // the whole `db update` process — this is not a synthetic edge case,
    // it is every Go advisory (an `ECOSYSTEM`-typed range, or a bare
    // `versions[]` list with no ranges at all, both route through
    // `nativeSchemeForBase` to `.gomod`).
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    try testing.expectEqual(scheme_mod.Scheme.gomod, partition.nativeSchemeForBase("Go"));

    const recs = [_]partition.Record{try makeRecord(a, "Go", "Go", "github.com/foo/bar", "GHSA-go-1", "1.2.3")};
    const eco_result = try buildEcoTable(gpa, 1, &recs, 0);
    defer gpa.free(eco_result.entries);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // Reaching this call without a panic is itself the core of the
    // regression check.
    const result = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = tmp.dir,
        .file_name = "s000.z2s",
        .base_eco_id = 1,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .records = &recs,
        .eco_table = eco_result.entries,
        .default_scheme = .gomod,
        .name_norm = 0,
        .built_generation = 1,
        .built_unix_ns = 1000,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
    });
    try testing.expectEqual(@as(u32, 1), result.row.package_count);

    const bytes = try tmp.dir.readFileAlloc(io, "s000.z2s", gpa, .unlimited);
    defer gpa.free(bytes);
    const table_bytes = bytes[format.shard_section_table_off..][0..format.shard_section_table_len];
    var table: [format.shard_section_count]format.SectionEntry align(8) = undefined;
    @memcpy(std.mem.sliceAsBytes(&table), table_bytes);
    const pkg_section = try format.sectionBytes(bytes, &table, @intFromEnum(format.Section.pkg));
    const pkg_row = try format.rowAt(format.PkgRow, pkg_section, 0);

    // `format.zig`'s `PkgRow.schemes_mask` doc comment: bit `(i - 1)` for
    // non-`.none` scheme `i`. `.gomod == 8`, so bit 7, i.e. `1 << 7 ==
    // 0x80` — spelled out as a literal instead of re-deriving `1 <<
    // (@intFromEnum(Scheme.gomod) - 1)` so this assertion can't be
    // trivially wrong in the same way the code under test was.
    try testing.expectEqual(@as(u8, 0x80), pkg_row.schemes_mask);
}

test "writeShard: byte-identical rebuild hard-links the previous shard" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const recs = [_]partition.Record{try makeRecord(a, "Alpine", "Alpine:v3.20", "musl", "GHSA-9", "1.2.5-r0")};
    const eco_result = try buildEcoTable(gpa, 2, &recs, 0);
    defer gpa.free(eco_result.entries);

    var prev_tmp = testing.tmpDir(.{});
    defer prev_tmp.cleanup();
    var cur_tmp = testing.tmpDir(.{});
    defer cur_tmp.cleanup();

    const first = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = prev_tmp.dir,
        .file_name = "s000.z2s",
        .base_eco_id = 2,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .records = &recs,
        .eco_table = eco_result.entries,
        .default_scheme = .apk,
        .name_norm = 0,
        .built_generation = 1,
        .built_unix_ns = 1000,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
    });

    const second = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = cur_tmp.dir,
        .file_name = "s000.z2s",
        .base_eco_id = 2,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .records = &recs,
        .eco_table = eco_result.entries,
        .default_scheme = .apk,
        .name_norm = 0,
        .built_generation = 2,
        .built_unix_ns = 2000,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
        .previous = .{ .body_blake3 = first.row.body_blake3, .built_generation = 1 },
        .previous_dir = prev_tmp.dir,
    });

    try testing.expect(second.hard_linked);
    try testing.expectEqual(@as(u64, 1), second.row.built_generation);

    const stat1 = try prev_tmp.dir.statFile(io, "s000.z2s", .{});
    const stat2 = try cur_tmp.dir.statFile(io, "s000.z2s", .{});
    try testing.expectEqual(stat1.inode, stat2.inode);
}
