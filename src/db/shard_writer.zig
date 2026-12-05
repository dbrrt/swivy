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
//! A shard task's input is design.md §8.5's: it `readPositional`s exactly
//! its bucket range `[dir[lo], dir[hi+1])` from every pack S2 wrote for the
//! ecosystem (`partition.PackInfo`, sequential I/O into the task's own
//! scratch arena — not mmap, so RSS accounting is honest), decodes the
//! records zero-copy out of those bytes, and never touches JSON or any
//! other shard's range. `RecordSource.records` (an in-memory slice) is
//! kept for unit tests.
//!
//! The body is streamed through a 1 MiB buffered writer straight to the
//! output file (`BodyStream`, design.md §8.5's literal wording), hashing
//! and page-CRC'ing each section's already-assembled bytes as they are
//! written, rather than first concatenating every section into one extra
//! in-memory `body` copy (spec 008 F001: that copy — on top of the
//! section builders above it and the decoded pack records below — was
//! measured as the largest reducible share of a hot shard-build task's
//! peak RSS on the real 10-ecosystem OSV corpus; see `followups.md` for
//! the before/after numbers). The section builders themselves
//! (`pkg_rows`, `names_buf`, `keys`, `strings`, ...) still hold the whole
//! shard's encoded content in memory at once — the sort order they
//! require (PKG by hash bucket, RUN by `eco_id`, RANGE by `(advisory_idx,
//! lo_key)`) is only known once every record has been seen, so nothing
//! shard-scoped can be written before they are complete — but the file
//! itself is no longer a second full copy of that same content.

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

pub const sub_bucket_count = partition.sub_bucket_count;
pub const BucketBytes = [sub_bucket_count]u64;

/// Sums every pack's offset directory per sub-bucket (design.md §8.4:
/// "Sum the pack directories per sub-bucket") — the encoded record bytes,
/// a stable proxy for what a shard build will write.
pub fn bucketBytesOfPacks(packs: []const partition.PackInfo) BucketBytes {
    var out: BucketBytes = @splat(0);
    for (packs) |p| {
        for (0..sub_bucket_count) |b| out[b] += p.dir[b + 1] - p.dir[b];
    }
    return out;
}

/// The same measure for an in-memory record slice (tests).
pub fn bucketBytesOfRecords(records: []const partition.Record) BucketBytes {
    var out: BucketBytes = @splat(0);
    for (records) |rec| out[rec.sub_bucket] += partition.encodedSize(rec);
    return out;
}

/// Coalesces contiguous sub-buckets into shards no larger than
/// `opts.shard_bytes`, with a floor of `min(cpu_count, sub_bucket_count)`
/// shards for ecosystems above 4 MiB total (design.md §4.2's
/// `S_min`/`target` formula). `bytes_per_bucket` comes from
/// `bucketBytesOfPacks`.
pub fn planShards(gpa: std.mem.Allocator, bytes_per_bucket: *const BucketBytes, opts: PlanOptions) ![]ShardPlan {
    var total_bytes: u64 = 0;
    for (bytes_per_bucket) |b| total_bytes += b;

    // design.md §4.2: `S_min = total > 4 MiB ? min(cpu_count, 1024) : 1`,
    // `target = clamp(max(ceil(total / shard_bytes), S_min), 1, 1024)`.
    const s_min: u32 = if (total_bytes > 4 * 1024 * 1024)
        @max(1, @min(opts.cpu_count, @as(u32, @intCast(sub_bucket_count))))
    else
        1;
    const by_size: u32 = @intCast(@min(sub_bucket_count, (total_bytes + opts.shard_bytes - 1) / @max(1, opts.shard_bytes)));
    const target: u32 = if (opts.shards_override) |n|
        @max(1, @min(n, @as(u32, @intCast(sub_bucket_count))))
    else
        @max(1, @min(@max(by_size, s_min), @as(u32, @intCast(sub_bucket_count))));
    // Each shard gets an equal share of the measured bytes (never more
    // than `shard_bytes`), so `target` shards come out balanced and every
    // S4 task does about the same work — closing only on `shard_bytes`
    // would hand the first shard nearly everything and leave the floor
    // shards one bucket each, serialising S4 on one task per ecosystem.
    const budget: u64 = @max(1, @min(opts.shard_bytes, (total_bytes + target - 1) / target));

    var out: std.ArrayList(ShardPlan) = .empty;
    var lo: usize = 0;
    var acc: u64 = 0;
    var i: usize = 0;
    while (i < sub_bucket_count) : (i += 1) {
        const remaining_buckets = sub_bucket_count - i - 1;
        const remaining_shards_needed = if (out.items.len + 1 < target) target - (out.items.len + 1) else 0;
        // Close before adding a bucket that would overflow the share (the
        // shard keeps at least one bucket), or when running out of buckets
        // would otherwise make it impossible to reach `target` shards.
        if (acc + bytes_per_bucket[i] > budget and i > lo and remaining_buckets + 1 >= remaining_shards_needed) {
            try out.append(gpa, .{ .bucket_lo = @intCast(lo), .bucket_hi = @intCast(i - 1) });
            lo = i;
            acc = 0;
        }
        acc += bytes_per_bucket[i];
        if (remaining_buckets == remaining_shards_needed and remaining_shards_needed > 0) {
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

/// One distinct exact ecosystem string with its record count — the
/// parent's merge of every parse task's `partition.EcoCounts` (design.md
/// §8.3: provisional per-task ids renumbered after `await`).
pub const EcoCount = struct {
    name: []const u8,
    count: u32,
};

/// The same shape from an in-memory record slice (tests).
pub fn ecoCountsOfRecords(gpa: std.mem.Allocator, records: []const partition.Record) ![]EcoCount {
    var seen: std.StringHashMap(u32) = .init(gpa);
    defer seen.deinit();
    var out: std.ArrayList(EcoCount) = .empty;
    for (records) |rec| {
        const gop = try seen.getOrPut(rec.eco_string);
        if (!gop.found_existing) {
            gop.value_ptr.* = @intCast(out.items.len);
            try out.append(gpa, .{ .name = rec.eco_string, .count = 0 });
        }
        out.items[gop.value_ptr.*].count += 1;
    }
    return out.toOwnedSlice(gpa);
}

/// Assigns dense global `eco_id`s (design.md §4.1) to every distinct exact
/// ecosystem string in `counts`, starting at `starting_eco_id` (the
/// parent's running counter, threaded across base ecosystems so ids stay
/// unique manifest-wide — see `update.zig`). Sorted by name for a
/// deterministic, byte-identical-on-rebuild manifest.
pub fn buildEcoTable(
    gpa: std.mem.Allocator,
    base_eco_id: u16,
    counts: []const EcoCount,
    starting_eco_id: u16,
) !EcoTableResult {
    var entries: std.ArrayList(EcoEntry) = .empty;
    for (counts) |c| {
        const scheme = partition.nativeSchemeForBase(partition.baseEcoOf(c.name));
        try entries.append(gpa, .{ .eco_id = 0, .base_eco_id = base_eco_id, .scheme = scheme, .name = c.name, .advisory_count = c.count });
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

const zero_page = [_]u8{0} ** format.shard_page_size;

/// Streams a shard's body straight to the output file (design.md §8.5's
/// literal wording: "streamed through a ... buffered writer feeding the
/// body BLAKE3 and the page CRC table" — see the file doc comment's
/// updated deviation note). Each section's already-assembled bytes
/// (`pkg_rows.items`, `names_buf.items`, ... — built above by the same
/// logic as before) are written exactly once, immediately hashed into a
/// running BLAKE3 and folded into the page CRC table, instead of first
/// being concatenated into one extra in-memory `body` copy: that copy
/// used to be the largest single reducible cost of a hot shard-build
/// task's peak RSS (spec 008 F001).
const BodyStream = struct {
    fw: *Io.Writer,
    hasher: std.crypto.hash.Blake3,
    page_buf: [format.shard_page_size]u8 = undefined,
    page_len: usize = 0,
    cur: u64 = 0,
    /// One CRC-32C per completed 4 KiB page of every *tracked* write
    /// (sections 0-10 and their padding) — design.md §3.5's PAGE_CRC.
    page_crc: std.ArrayList(u8) = .empty,

    fn init(fw: *Io.Writer) BodyStream {
        return .{ .fw = fw, .hasher = std.crypto.hash.Blake3.init(.{}) };
    }

    fn deinit(self: *BodyStream, gpa: std.mem.Allocator) void {
        self.page_crc.deinit(gpa);
    }

    /// Sections 0-10 and their inter-section padding: folded into
    /// PAGE_CRC one completed 4 KiB page at a time, across section and
    /// padding boundaries alike (a page need not align with a section).
    fn writeTracked(self: *BodyStream, gpa: std.mem.Allocator, bytes: []const u8) !void {
        try self.writeRaw(bytes);
        var rem = bytes;
        while (rem.len > 0) {
            const take = @min(rem.len, format.shard_page_size - self.page_len);
            @memcpy(self.page_buf[self.page_len..][0..take], rem[0..take]);
            self.page_len += take;
            rem = rem[take..];
            if (self.page_len == format.shard_page_size) {
                var b: [4]u8 = undefined;
                std.mem.writeInt(u32, &b, format.crc32c(&self.page_buf), .little);
                try self.page_crc.appendSlice(gpa, &b);
                self.page_len = 0;
            }
        }
    }

    /// The PAGE_CRC section itself and anything written after it: still
    /// written and hashed into `body_blake3`, never folded into PAGE_CRC
    /// (design.md §3.5: "page_count body pages covered by PAGE_CRC" is
    /// sections 0-10 only).
    fn writeRaw(self: *BodyStream, bytes: []const u8) !void {
        try self.fw.writeAll(bytes);
        self.hasher.update(bytes);
        self.cur += bytes.len;
    }

    fn padTracked(self: *BodyStream, gpa: std.mem.Allocator, alignment: u64) !void {
        const rem = self.cur % alignment;
        if (rem == 0) return;
        try self.writeTracked(gpa, zero_page[0 .. alignment - rem]);
    }

    fn padRaw(self: *BodyStream, alignment: u64) !void {
        const rem = self.cur % alignment;
        if (rem == 0) return;
        try self.writeRaw(zero_page[0 .. alignment - rem]);
    }
};

/// Writes one tracked section (its bytes, section-table entry, then its
/// 64-byte or (for RANGE_RAW) page-size padding).
fn writeSection(
    stream: *BodyStream,
    gpa: std.mem.Allocator,
    table: *[format.shard_section_count]format.SectionEntry,
    section: format.Section,
    bytes: []const u8,
    pad_align: u64,
) !void {
    const start = stream.cur;
    try stream.writeTracked(gpa, bytes);
    writeSectionEntry(table, @intFromEnum(section), format.shard_body_off + start, bytes.len);
    try stream.padTracked(gpa, pad_align);
}

pub const PreviousShard = struct {
    body_blake3: [32]u8,
    built_generation: u64,
};

/// The packs one ecosystem's S2 tasks wrote, all inside `dir`
/// (`tmp/<gen>/<slug>/`). A shard task reads only its own bucket range
/// from each.
pub const PackSource = struct {
    dir: Io.Dir,
    packs: []const partition.PackInfo,
};

pub const RecordSource = union(enum) {
    /// In-memory records (tests); filtered to the plan's bucket range here.
    records: []const partition.Record,
    /// The production path (design.md §8.5).
    packs: PackSource,
};

pub const WriteShardOptions = struct {
    gpa: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    file_name: []const u8,
    base_eco_id: u16,
    shard_index: u16,
    plan: ShardPlan,
    source: RecordSource,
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

/// The per-record accumulation step of a shard build: packages by
/// (hash, name), advisories by id, rows grouped into runs by exact
/// `eco_id` (design.md §8.5). Everything lives in the shard task's scratch
/// arena; every string a package, advisory or row keeps is copied into it
/// (`add` below), never borrowed from `rec` — `addPacks`'s pack buffer is
/// freed as soon as one pack's records are ingested (spec 008 F001), so
/// nothing here may outlive it by reference.
const Ingest = struct {
    gpa: std.mem.Allocator,
    plan: ShardPlan,
    eco_lookup: std.StringHashMap(EcoEntry),
    pkg_map: std.StringHashMap(usize),
    pkgs: std.ArrayList(PkgBuild) = .empty,
    adv_map: std.StringHashMap(u32),
    advs: std.ArrayList(AdvisoryBuild) = .empty,
    /// Content-addressed pool for every row-level string (`lo_raw`,
    /// `hi_raw`, `lo_key`, `hi_key`, exact-version raw/key) — unlike
    /// `pkg_map`/`adv_map`'s per-package/advisory dedup, rows are never
    /// deduplicated against each other, so without this a hot bucket
    /// whose many rows repeat the same bound string (a package fixed at
    /// the same version by several advisories, or the same version
    /// string recurring across many affected entries) would keep one
    /// independent copy per row. The map key and value are the same
    /// arena-owned slice — safe because an arena's allocations never move
    /// or get reused while it is alive, unlike a growing buffer's slices
    /// (spec 008 F001).
    row_strings: std.StringHashMap([]const u8),

    fn init(gpa: std.mem.Allocator, plan: ShardPlan, eco_table: []const EcoEntry) !Ingest {
        var self: Ingest = .{
            .gpa = gpa,
            .plan = plan,
            .eco_lookup = .init(gpa),
            .pkg_map = .init(gpa),
            .adv_map = .init(gpa),
            .row_strings = .init(gpa),
        };
        for (eco_table) |e| try self.eco_lookup.put(e.name, e);
        return self;
    }

    fn internRowString(self: *Ingest, s: []const u8) ![]const u8 {
        if (self.row_strings.get(s)) |owned| return owned;
        const owned = try self.gpa.dupe(u8, s);
        try self.row_strings.put(owned, owned);
        return owned;
    }

    fn internRowStringOpt(self: *Ingest, s: ?[]const u8) !?[]const u8 {
        return if (s) |v| try self.internRowString(v) else null;
    }

    fn add(self: *Ingest, rec: partition.Record) !void {
        const gpa = self.gpa;
        if (rec.sub_bucket < self.plan.bucket_lo or rec.sub_bucket > self.plan.bucket_hi) return;
        const eco = self.eco_lookup.get(rec.eco_string) orelse return;

        // `pkg_map`/`adv_map` dedupe across every pack this shard reads,
        // so their keys must outlive all of them; `getOrPut` would store
        // `rec.name`/`rec.advisory_id` themselves as the map key on a
        // miss, which is exactly the borrowed-from-the-pack-buffer
        // reference `addPacks` frees between packs — so a *miss* is
        // handled with an explicit owned-key `put`, never `getOrPut`.
        const pkg_idx = blk: {
            if (self.pkg_map.get(rec.name)) |idx| break :blk idx;
            const owned_name = try gpa.dupe(u8, rec.name);
            const idx = self.pkgs.items.len;
            try self.pkg_map.put(owned_name, idx);
            try self.pkgs.append(gpa, .{ .name = owned_name, .name_hash = rec.name_hash });
            break :blk idx;
        };
        const pkg = &self.pkgs.items[pkg_idx];

        const adv_idx = blk: {
            if (self.adv_map.get(rec.advisory_id)) |idx| break :blk idx;
            const owned_id = try gpa.dupe(u8, rec.advisory_id);
            const idx: u32 = @intCast(self.advs.items.len);
            const owned_aliases = try gpa.alloc([]const u8, rec.aliases.len);
            for (rec.aliases, owned_aliases) |a, *oa| oa.* = try gpa.dupe(u8, a);
            try self.adv_map.put(owned_id, idx);
            try self.advs.append(gpa, .{
                .id = owned_id,
                .aliases = owned_aliases,
                .modified = try gpa.dupe(u8, rec.modified),
                .published_unix = rec.published_unix,
                .summary = if (rec.summary) |s| try gpa.dupe(u8, s) else null,
                .cvss_vector = if (rec.cvss_vector) |v| try gpa.dupe(u8, v) else null,
                .severity_class = rec.severity_class,
                .severity_source = rec.severity_source,
                .cvss_x10 = rec.cvss_x10,
            });
            break :blk idx;
        };

        const run_idx = blk: {
            for (pkg.runs.items, 0..) |r, i| if (r.eco_id == eco.eco_id) break :blk i;
            try pkg.runs.append(gpa, .{ .eco_id = eco.eco_id, .scheme = eco.scheme });
            break :blk pkg.runs.items.len - 1;
        };
        const run = &pkg.runs.items[run_idx];

        for (rec.rows) |row| {
            const owned_exact = try gpa.alloc(partition.ExactVersion, row.exact_versions.len);
            for (row.exact_versions, owned_exact) |ev, *oev| {
                oev.* = .{ .raw = try self.internRowString(ev.raw), .key = try self.internRowStringOpt(ev.key) };
            }
            try run.rows.append(gpa, .{
                .advisory_tmp_idx = adv_idx,
                .kind = row.kind,
                .scheme = row.scheme,
                .lo_raw = try self.internRowStringOpt(row.lo_raw),
                .hi_raw = try self.internRowStringOpt(row.hi_raw),
                .lo_key = try self.internRowStringOpt(row.lo_key),
                .hi_key = try self.internRowStringOpt(row.hi_key),
                .lo_is_raw = row.lo_is_raw_fallback,
                .hi_is_raw = row.hi_is_raw_fallback,
                .exact_versions = owned_exact,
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

    /// design.md §8.5 step 1: `readPositional` this shard's contiguous
    /// byte run from every pack (only `[dir[lo], dir[hi+1])`, never the
    /// whole file), then decode and ingest each record.
    ///
    /// `buf_gpa` (the real backing allocator, not `self.gpa`'s shard-wide
    /// scratch arena) backs one pack's bytes and its decoded-record
    /// arrays at a time, in a per-pack arena freed as soon as that pack's
    /// records have been ingested (`add` copies out everything it keeps,
    /// so nothing here may be referenced afterwards). Before this, every
    /// pack's bytes stayed mapped for the whole shard task — the measured
    /// cost of a hot shard-build task holding every source pack, its
    /// decoded records, its build map and its output body simultaneously
    /// (spec 008 F001; `followups.md` has the before/after peak RSS).
    fn addPacks(self: *Ingest, io: Io, src: PackSource, buf_gpa: std.mem.Allocator) !void {
        for (src.packs) |p| {
            const r = p.range(self.plan.bucket_lo, self.plan.bucket_hi);
            if (r.len == 0) continue;
            var pack_arena: std.heap.ArenaAllocator = .init(buf_gpa);
            defer pack_arena.deinit();
            const pa = pack_arena.allocator();
            const buf = try pa.alloc(u8, @intCast(r.len));
            const file = try src.dir.openFile(io, p.name, .{ .mode = .read_only });
            defer file.close(io);
            const n = try file.readPositionalAll(io, buf, partition.pack_data_off + r.off);
            if (n != buf.len) return error.CorruptPack;
            var pos: usize = 0;
            while (pos < buf.len) {
                const dec = try partition.decodeRecord(pa, buf[pos..]);
                try self.add(dec.record);
                pos += dec.len;
            }
        }
    }
};

/// Builds and writes one shard file (design.md §3.5) from `opts.source`,
/// keeping only the records inside `opts.plan`'s bucket range (a pack
/// source is read by range; an in-memory slice is filtered here).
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

    var ingest = try Ingest.init(gpa, opts.plan, opts.eco_table);
    switch (opts.source) {
        .records => |recs| for (recs) |rec| try ingest.add(rec),
        .packs => |src| try ingest.addPacks(opts.io, src, opts.gpa),
    }
    const pkgs = ingest.pkgs;
    const advs = ingest.advs;

    // Exact final sizes of every fixed-row section and of NAMES/ALIASES,
    // known now that every record has been ingested (spec 008 F001):
    // reserving them precisely below avoids the up-to-2x transient
    // overallocation an `ArrayList`'s geometric growth would otherwise
    // leave behind on a shard with millions of rows (Ubuntu's).
    var total_names_bytes: usize = 0;
    var total_runs: usize = 0;
    var total_ranges: usize = 0;
    for (pkgs.items) |p| {
        total_names_bytes += 2 + p.name.len;
        total_runs += p.runs.items.len;
        total_ranges += p.range_total;
    }
    var total_aliases: usize = 0;
    for (advs.items) |a| total_aliases += a.aliases.len;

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
    try pkg_rows.ensureTotalCapacityPrecise(gpa, pkgs.items.len);
    try names_buf.ensureTotalCapacityPrecise(gpa, total_names_bytes);
    try runs_buf.ensureTotalCapacityPrecise(gpa, total_runs);
    try ranges_buf.ensureTotalCapacityPrecise(gpa, total_ranges);
    try range_raw_buf.ensureTotalCapacityPrecise(gpa, total_ranges);
    try advisory_rows.ensureTotalCapacityPrecise(gpa, advs.items.len);
    try aliases_buf.ensureTotalCapacityPrecise(gpa, total_aliases);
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

    // --- stream sections straight to the output file (see `BodyStream`'s
    // doc comment for why this replaces the old one-shot `body` buffer) ---
    var atomic_file = try opts.dir.createFileAtomic(opts.io, opts.file_name, .{ .replace = false });
    defer atomic_file.deinit(opts.io);
    // 256 KiB (matches `partition.PackWriter`'s own write buffer, not
    // design.md §8.5's literal "1 MiB": that figure is a fixed per-task
    // cost regardless of shard size, and with up to `--parallel` small
    // shard tasks admitted concurrently by the byte-budgeted wave
    // scheduler (`update.zig`'s `w4`/`waveWidth`), a smaller buffer still
    // amortises the write syscall while leaving more of the memory
    // budget for the tasks whose bucket range is actually large — spec
    // 008 F001. Freed with `scratch`.
    const write_buf = try gpa.alloc(u8, 256 * 1024);
    var fw = atomic_file.file.writer(opts.io, write_buf);
    // The header (256 B) and section table (256 B) occupy the first page;
    // they are filled in and written positionally after the body below,
    // once every field they carry (file_len, body_blake3, ...) is known.
    fw.pos = format.shard_body_off;

    var stream: BodyStream = .init(&fw.interface);
    defer stream.deinit(gpa);
    var section_table: [format.shard_section_count]format.SectionEntry = undefined;

    try writeSection(&stream, gpa, &section_table, .buckets, std.mem.sliceAsBytes(buckets.items), 64);
    try writeSection(&stream, gpa, &section_table, .pkg, std.mem.sliceAsBytes(pkg_rows.items), 64);
    try writeSection(&stream, gpa, &section_table, .names, names_buf.items, 64);
    const hot_len = stream.cur; // sections 0-2
    try writeSection(&stream, gpa, &section_table, .runs, std.mem.sliceAsBytes(runs_buf.items), 64);
    try writeSection(&stream, gpa, &section_table, .ranges, std.mem.sliceAsBytes(ranges_buf.items), 64);
    try writeSection(&stream, gpa, &section_table, .keys, keys.buf.items, 64);
    try writeSection(&stream, gpa, &section_table, .lists, lists_buf.items, 64);
    try writeSection(&stream, gpa, &section_table, .advisory, std.mem.sliceAsBytes(advisory_rows.items), 64);
    try writeSection(&stream, gpa, &section_table, .aliases, std.mem.sliceAsBytes(aliases_buf.items), 64);
    try writeSection(&stream, gpa, &section_table, .strings, strings.buf.items, 64);
    // PAGE_CRC must start page-aligned (design.md §3.5).
    try writeSection(&stream, gpa, &section_table, .range_raw, std.mem.sliceAsBytes(range_raw_buf.items), format.shard_page_size);

    const page_count: u32 = @intCast(stream.cur / format.shard_page_size);
    const page_crc_crc32c = format.crc32c(stream.page_crc.items);
    {
        // Untracked (see `BodyStream.writeRaw`'s doc comment): PAGE_CRC
        // is not itself covered by PAGE_CRC.
        const start = stream.cur;
        try stream.writeRaw(stream.page_crc.items);
        writeSectionEntry(&section_table, @intFromEnum(format.Section.page_crc), format.shard_body_off + start, stream.cur - start);
        try stream.padRaw(64);
    }
    for (12..format.shard_section_count) |idx| writeSectionEntry(&section_table, idx, format.shard_body_off + stream.cur, 0);

    try fw.interface.flush();
    var body_blake3: [32]u8 = undefined;
    stream.hasher.final(&body_blake3);
    const file_len = format.shard_body_off + stream.cur;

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
    // The body has already been streamed into `atomic_file` above (we
    // can't know whether it will match `prev` before streaming it — the
    // hash is only final once every byte has passed through it); on a
    // match the deferred `atomic_file.deinit` discards that ephemeral
    // file unlinked, and this is the only path in the rebuild-heavy real
    // corpus build where that costs anything (`opts.previous` is null on
    // a fresh, non-incremental build — see `update.zig`'s deviation note
    // on `WriteShardOptions.previous` not being wired up there).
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

    try atomic_file.file.writePositionalAll(opts.io, std.mem.asBytes(&header), 0);
    try atomic_file.file.writePositionalAll(opts.io, std.mem.sliceAsBytes(&section_table), format.shard_section_table_off);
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
    const plans = try planShards(gpa, &bucketBytesOfRecords(&recs), .{ .cpu_count = 8 });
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
    const eco_result = try buildEcoTable(gpa, 1, try ecoCountsOfRecords(a, &recs), 0);
    defer gpa.free(eco_result.entries);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const result = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = tmp.dir,
        .file_name = "s000.swivys",
        .base_eco_id = 1,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .source = .{ .records = &recs },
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
    const bytes = try tmp.dir.readFileAlloc(io, "s000.swivys", gpa, .unlimited);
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
    const eco_result = try buildEcoTable(gpa, 1, try ecoCountsOfRecords(a, &recs), 0);
    defer gpa.free(eco_result.entries);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // Reaching this call without a panic is itself the core of the
    // regression check.
    const result = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = tmp.dir,
        .file_name = "s000.swivys",
        .base_eco_id = 1,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .source = .{ .records = &recs },
        .eco_table = eco_result.entries,
        .default_scheme = .gomod,
        .name_norm = 0,
        .built_generation = 1,
        .built_unix_ns = 1000,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
    });
    try testing.expectEqual(@as(u32, 1), result.row.package_count);

    const bytes = try tmp.dir.readFileAlloc(io, "s000.swivys", gpa, .unlimited);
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
    const eco_result = try buildEcoTable(gpa, 2, try ecoCountsOfRecords(a, &recs), 0);
    defer gpa.free(eco_result.entries);

    var prev_tmp = testing.tmpDir(.{});
    defer prev_tmp.cleanup();
    var cur_tmp = testing.tmpDir(.{});
    defer cur_tmp.cleanup();

    const first = try writeShard(.{
        .gpa = gpa,
        .io = io,
        .dir = prev_tmp.dir,
        .file_name = "s000.swivys",
        .base_eco_id = 2,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .source = .{ .records = &recs },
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
        .file_name = "s000.swivys",
        .base_eco_id = 2,
        .shard_index = 0,
        .plan = .{ .bucket_lo = 0, .bucket_hi = 1023 },
        .source = .{ .records = &recs },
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

    const stat1 = try prev_tmp.dir.statFile(io, "s000.swivys", .{});
    const stat2 = try cur_tmp.dir.statFile(io, "s000.swivys", .{});
    try testing.expectEqual(stat1.inode, stat2.inode);
}

test "writeShard: a pack source yields the same shard bytes as the in-memory record source, reading only its bucket range" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A few records spread over several sub-buckets, one advisory with two
    // affected entries in different exact ecosystems.
    var recs: std.ArrayList(partition.Record) = .empty;
    for (0..12) |i| {
        const name = try std.fmt.allocPrint(a, "lib-{d}", .{i});
        const id = try std.fmt.allocPrint(a, "DSA-{d}", .{i / 2});
        const eco: []const u8 = if (i % 3 == 0) "Debian:11" else "Debian:12";
        try recs.append(a, try makeRecord(a, "Debian", eco, name, id, "1.2.3"));
    }
    const eco_result = try buildEcoTable(gpa, 1, try ecoCountsOfRecords(a, recs.items), 0);
    defer gpa.free(eco_result.entries);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const pack_dir = try tmp.dir.createDirPathOpen(io, "packs", .{});
    defer @constCast(&pack_dir).close(io);
    const mem_dir = try tmp.dir.createDirPathOpen(io, "mem", .{});
    defer @constCast(&mem_dir).close(io);
    const pk_dir = try tmp.dir.createDirPathOpen(io, "pk", .{});
    defer @constCast(&pk_dir).close(io);

    // Two packs from two "parse tasks", so the shard has to merge ranges
    // across pack files.
    var packs: std.ArrayList(partition.PackInfo) = .empty;
    for (0..2) |slice| {
        var w = try partition.PackWriter.init(gpa, a, io, pack_dir, @intCast(slice), 64 * 1024);
        defer w.deinit();
        for (recs.items[slice * 6 ..][0..6]) |rec| try w.append(rec);
        try w.flush();
        try packs.appendSlice(a, try w.toOwnedPacks());
    }
    try testing.expectEqual(@as(usize, 2), packs.items.len);

    // Plan from the pack directories exactly as S3 does, forcing more than
    // one shard so at least one shard reads a strict sub-range.
    const bytes = bucketBytesOfPacks(packs.items);
    const plans = try planShards(gpa, &bytes, .{ .cpu_count = 4, .shards_override = 4 });
    defer gpa.free(plans);
    try testing.expect(plans.len >= 4);

    var total_pkgs: u32 = 0;
    for (plans, 0..) |plan, idx| {
        var fbuf: [16]u8 = undefined;
        const fname = try std.fmt.bufPrint(&fbuf, "s{d:0>3}.swivys", .{idx});
        const base: WriteShardOptions = .{
            .gpa = gpa,
            .io = io,
            .dir = mem_dir,
            .file_name = fname,
            .base_eco_id = 1,
            .shard_index = @intCast(idx),
            .plan = plan,
            .source = .{ .records = recs.items },
            .eco_table = eco_result.entries,
            .default_scheme = .dpkg,
            .name_norm = 0,
            .built_generation = 1,
            .built_unix_ns = 1000,
            .upstream_zip_blake3 = [_]u8{0} ** 32,
        };
        const from_mem = try writeShard(base);
        var from_packs_opts = base;
        from_packs_opts.dir = pk_dir;
        from_packs_opts.source = .{ .packs = .{ .dir = pack_dir, .packs = packs.items } };
        const from_packs = try writeShard(from_packs_opts);
        try testing.expectEqualSlices(u8, &from_mem.row.body_blake3, &from_packs.row.body_blake3);
        try testing.expectEqual(from_mem.row.package_count, from_packs.row.package_count);
        total_pkgs += from_packs.row.package_count;
    }
    try testing.expectEqual(@as(u32, 12), total_pkgs);
}
