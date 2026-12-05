//! Test-only fixture builder for Phase 3 (`reader.zig`/`match.zig`).
//!
//! design.md's byte format (§3.4/§3.5) is intricate enough that hand-coding
//! a valid `MANIFEST.swivym` + shard file inline in every test would dwarf the
//! tests themselves. This file is the "small Zig helper" the task
//! description asked for: it builds a tiny, valid, on-disk Strata
//! generation directly from `format.zig`'s structs (no JSON, no OSV corpus,
//! no `partition.zig`/`shard_writer.zig` — those are Phase 4's job and
//! haven't landed yet), so `reader.zig`/`match.zig`'s tests are entirely
//! self-contained.
//!
//! This is deliberately not a faithful re-implementation of the eventual
//! `shard_writer.zig`: it skips the production builder's dedup/sort/
//! cache-locality optimisations (PKG rows in bucket-index order, KEYS
//! dedup, RANGES sorted by advisory) wherever those are performance
//! conventions rather than correctness requirements for a hand-built
//! fixture. Every byte a reader actually validates (magics, CRCs, BLAKE3,
//! section bounds, the open-addressed BUCKETS table, the encoding-identity
//! triple) is produced correctly.
//!
//! One generation directory (`gen-%016x/`, `CURRENT`) is written straight
//! to a caller-supplied `Io.Dir` (a `testing.tmpDir` in every caller so
//! far), ready for `reader.Db.open` to read back exactly as it would a
//! real database.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const names = @import("names.zig");
const scheme_mod = @import("version/scheme.zig");
const current_mod = @import("current.zig");
const manifest_mod = @import("manifest.zig");

// ---------------------------------------------------------------------
// Shard-level fixture input
// ---------------------------------------------------------------------

pub const FixtureAdvisory = struct {
    id: []const u8,
    modified: []const u8 = "2024-01-01T00:00:00Z",
    summary: ?[]const u8 = null,
    cvss_vector: ?[]const u8 = null,
    cvss_x10: u16 = 0,
    severity_class: format.SeverityClass = .unknown,
    severity_source: format.SeveritySource = .none,
    published_unix: u32 = 0,
    aliases: []const []const u8 = &.{},
};

/// The closing shape of one interval (design.md §3.5 `RangeRow.kind`).
/// `.open` closes nothing (`kind = 0`); the others carry the raw upper-
/// bound version string exactly as OSV would (or, for `.exact_list`, the
/// sorted-at-build-time set of exact version strings, `kind = 4`).
pub const FixtureBound = union(enum) {
    open,
    fixed: []const u8,
    last_affected: []const u8,
    limit: []const u8,
    exact_list: []const []const u8,
};

pub const FixtureRange = struct {
    /// Index into `BuildShardInput.advisories`.
    advisory: usize,
    /// `introduced` bound, or `null` for unbounded below (`"0"`). Ignored
    /// for `.exact_list`.
    lo: ?[]const u8 = null,
    bound: FixtureBound,
    scheme: scheme_mod.Scheme,
    /// Forces raw-string storage (STRINGS + the row's raw-fallback flag)
    /// even when `scheme_mod.encode` could represent the bound, so a test
    /// can deliberately exercise the native-comparator match path
    /// (design.md §5.2's `row.flags` bit0/1).
    force_raw: bool = false,
};

pub const FixtureRun = struct {
    /// This run's exact-ecosystem id (design.md §3.4 `ECO.eco_id`) —
    /// caller-assigned, must match the `eco_id` used in the manifest's ECO
    /// table for the corresponding exact-ecosystem string.
    eco_id: u16,
    /// Native scheme for this run's `ECOSYSTEM`-typed ranges
    /// (`RunRow.scheme`); individual ranges still carry their own
    /// authoritative `RangeRow.scheme` (design.md §6.1).
    scheme: scheme_mod.Scheme,
    ranges: []const FixtureRange,
};

pub const FixturePackage = struct {
    /// Pre-normalisation name; normalised internally via `names.normalise`
    /// using `BuildShardInput.base_eco_name`/`name_norm`, exactly like the
    /// real builder and reader would.
    name: []const u8,
    runs: []const FixtureRun,
};

pub const BuildShardInput = struct {
    base_eco_id: u16,
    shard_index: u16 = 0,
    /// Sub-bucket range this shard owns. Fixtures default to the full
    /// range so no sub-bucket routing table is needed to reach it.
    bucket_lo: u16 = 0,
    bucket_hi: u16 = 1023,
    default_scheme: scheme_mod.Scheme,
    name_norm: names.NameNorm = .{},
    base_eco_name: []const u8,
    hash_algo: u32 = format.hash_algo_xxhash3_64,
    name_norm_version: u32 = 1,
    encoders_version: u32 = 1,
    built_generation: u64,
    built_unix_ns: u64 = 0,
    packages: []const FixturePackage,
    advisories: []const FixtureAdvisory,
};

pub const BuiltShard = struct {
    /// The whole `sNNN.swivys` file, gpa-owned.
    bytes: []u8,
    /// Ready to drop straight into the MANIFEST's SHARD table (design.md
    /// §3.4) — every field already matches what's inside `bytes`'s header.
    row: format.ShardRow,
};

fn internString(gpa: std.mem.Allocator, buf: *std.ArrayList(u8), s: []const u8) !u32 {
    const off: u32 = @intCast(buf.items.len);
    var len_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_bytes, @intCast(s.len), .little);
    try buf.appendSlice(gpa, &len_bytes);
    try buf.appendSlice(gpa, s);
    return off;
}

fn internKey(gpa: std.mem.Allocator, buf: *std.ArrayList(u8), key: []const u8) !u32 {
    const off: u32 = @intCast(buf.items.len);
    try buf.append(gpa, @intCast(key.len));
    try buf.appendSlice(gpa, key);
    return off;
}

fn padTo(gpa: std.mem.Allocator, buf: *std.ArrayList(u8), alignment: usize) !void {
    const rem = buf.items.len % alignment;
    if (rem == 0) return;
    try buf.appendNTimes(gpa, 0, alignment - rem);
}

/// Builds one valid shard file from `input`. `gpa` owns the returned
/// `BuiltShard.bytes`.
pub fn buildShard(gpa: std.mem.Allocator, input: BuildShardInput) !BuiltShard {
    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(gpa);
    var keys: std.ArrayList(u8) = .empty;
    defer keys.deinit(gpa);
    var lists: std.ArrayList(u8) = .empty;
    defer lists.deinit(gpa);
    var names_buf: std.ArrayList(u8) = .empty;
    defer names_buf.deinit(gpa);
    var pkgs: std.ArrayList(format.PkgRow) = .empty;
    defer pkgs.deinit(gpa);
    var runs: std.ArrayList(format.RunRow) = .empty;
    defer runs.deinit(gpa);
    var ranges: std.ArrayList(format.RangeRow) = .empty;
    defer ranges.deinit(gpa);
    var range_raw: std.ArrayList(format.RangeRawRow) = .empty;
    defer range_raw.deinit(gpa);
    var advisories: std.ArrayList(format.AdvisoryRow) = .empty;
    defer advisories.deinit(gpa);
    var aliases: std.ArrayList(u32) = .empty;
    defer aliases.deinit(gpa);

    var list_count: u32 = 0;
    var raw_fallback_rows: u32 = 0;

    // --- ADVISORY + ALIASES -------------------------------------------
    for (input.advisories) |adv| {
        const id_off = try internString(gpa, &strings, adv.id);
        const modified_off = try internString(gpa, &strings, adv.modified);
        const summary_off = if (adv.summary) |s| try internString(gpa, &strings, s) else format.absent_offset;
        const cvss_off = if (adv.cvss_vector) |s| try internString(gpa, &strings, s) else format.absent_offset;
        const alias_first: u32 = @intCast(aliases.items.len);
        for (adv.aliases) |a| try aliases.append(gpa, try internString(gpa, &strings, a));
        try advisories.append(gpa, .{
            .id_off = id_off,
            .alias_first = alias_first,
            .modified_str_off = modified_off,
            .summary_off = summary_off,
            .cvss_vector_off = cvss_off,
            .published_unix = adv.published_unix,
            .cvss_x10 = adv.cvss_x10,
            .alias_count = @intCast(adv.aliases.len),
            .severity_class = @intFromEnum(adv.severity_class),
            .severity_source = @intFromEnum(adv.severity_source),
        });
    }

    // --- per-package NAMES/PKG/RUNS/RANGES/RANGE_RAW -------------------
    for (input.packages) |pkg| {
        var norm_buf: [names.max_name_len]u8 = undefined;
        const norm = try names.normalise(input.base_eco_name, pkg.name, &norm_buf);
        const name_off = try internString(gpa, &names_buf, norm);
        const h = std.hash.XxHash3.hash(format.hash_seed, norm);

        const run_first: u32 = @intCast(runs.items.len);
        var range_total: u32 = 0;
        var schemes_mask: u8 = 0;

        // Sorted by eco_id (design.md §3.5: "runs of a package are
        // contiguous, sorted by eco_id"); not load-bearing for match
        // correctness (every run is scanned linearly), but cheap to keep
        // faithful.
        const sorted_runs = try gpa.dupe(FixtureRun, pkg.runs);
        defer gpa.free(sorted_runs);
        std.mem.sort(FixtureRun, sorted_runs, {}, struct {
            fn lessThan(_: void, a: FixtureRun, b: FixtureRun) bool {
                return a.eco_id < b.eco_id;
            }
        }.lessThan);

        for (sorted_runs) |run| {
            const range_first: u32 = @intCast(ranges.items.len);
            for (run.ranges) |r| {
                // Mirrors `shard_writer.zig`'s own (bug-fixed) encoding
                // exactly: bit `(scheme's enum value - 1)`, guarded against
                // `.none`, so this fixture builder can't silently diverge
                // from what the real writer produces, and so a fixture
                // using `.gomod` (whose raw enum value `8` doesn't fit a
                // `u3` shift amount) doesn't panic here either.
                if (r.scheme != .none) schemes_mask |= @as(u8, 1) << @as(u3, @intCast(@intFromEnum(r.scheme) - 1));

                var lo_key: u32 = format.absent_offset;
                var lo_str: u32 = format.absent_offset;
                var flags: u8 = 0;
                if (r.lo) |lo| {
                    lo_str = try internString(gpa, &strings, lo);
                    const encoded = if (r.force_raw) null else try scheme_mod.encode(gpa, r.scheme, lo);
                    defer if (encoded) |e| gpa.free(e);
                    if (encoded) |e| {
                        lo_key = try internKey(gpa, &keys, e);
                    } else {
                        lo_key = lo_str;
                        flags |= format.range_flag_lo_is_raw_string;
                        raw_fallback_rows += 1;
                    }
                }

                var hi_key: u32 = format.absent_offset;
                var hi_str: u32 = format.absent_offset;
                var kind: format.RangeKind = .open;
                switch (r.bound) {
                    .open => {},
                    .fixed => |hi| {
                        kind = .fixed;
                        hi_str = try internString(gpa, &strings, hi);
                        const encoded = if (r.force_raw) null else try scheme_mod.encode(gpa, r.scheme, hi);
                        defer if (encoded) |e| gpa.free(e);
                        if (encoded) |e| {
                            hi_key = try internKey(gpa, &keys, e);
                        } else {
                            hi_key = hi_str;
                            flags |= format.range_flag_hi_is_raw_string;
                            raw_fallback_rows += 1;
                        }
                    },
                    .last_affected => |hi| {
                        kind = .last_affected;
                        hi_str = try internString(gpa, &strings, hi);
                        const encoded = if (r.force_raw) null else try scheme_mod.encode(gpa, r.scheme, hi);
                        defer if (encoded) |e| gpa.free(e);
                        if (encoded) |e| {
                            hi_key = try internKey(gpa, &keys, e);
                        } else {
                            hi_key = hi_str;
                            flags |= format.range_flag_hi_is_raw_string;
                            raw_fallback_rows += 1;
                        }
                    },
                    .limit => |hi| {
                        kind = .limit;
                        hi_str = try internString(gpa, &strings, hi);
                        const encoded = if (r.force_raw) null else try scheme_mod.encode(gpa, r.scheme, hi);
                        defer if (encoded) |e| gpa.free(e);
                        if (encoded) |e| {
                            hi_key = try internKey(gpa, &keys, e);
                        } else {
                            hi_key = hi_str;
                            flags |= format.range_flag_hi_is_raw_string;
                            raw_fallback_rows += 1;
                        }
                    },
                    .exact_list => |versions| {
                        kind = .exact_list;
                        lo_key = format.absent_offset; // unused for exact_list
                        var offs = try gpa.alloc(u32, versions.len);
                        defer gpa.free(offs);
                        for (versions, 0..) |v, vi| {
                            const encoded = try scheme_mod.encode(gpa, r.scheme, v) orelse
                                return error.FixtureVersionNotEncodable;
                            defer gpa.free(encoded);
                            offs[vi] = try internKey(gpa, &keys, encoded);
                        }
                        std.mem.sort(u32, offs, keys.items, struct {
                            fn lessThan(section: []const u8, a: u32, b: u32) bool {
                                const ka = format.readKey8(section, a) catch unreachable;
                                const kb = format.readKey8(section, b) catch unreachable;
                                return std.mem.order(u8, ka, kb) == .lt;
                            }
                        }.lessThan);
                        const list_off: u32 = @intCast(lists.items.len);
                        var count_bytes: [4]u8 = undefined;
                        std.mem.writeInt(u32, &count_bytes, @intCast(offs.len), .little);
                        try lists.appendSlice(gpa, &count_bytes);
                        for (offs) |o| {
                            var ob: [4]u8 = undefined;
                            std.mem.writeInt(u32, &ob, o, .little);
                            try lists.appendSlice(gpa, &ob);
                        }
                        hi_key = list_off;
                        list_count += 1;
                    },
                }

                try ranges.append(gpa, .{
                    .advisory_idx = @intCast(r.advisory),
                    .lo_key = lo_key,
                    .hi_key = hi_key,
                    .kind = @intFromEnum(kind),
                    .scheme = @intFromEnum(r.scheme),
                    .flags = flags,
                });
                try range_raw.append(gpa, .{ .lo_str = lo_str, .hi_str = hi_str });
                range_total += 1;
            }
            try runs.append(gpa, .{
                .eco_id = run.eco_id,
                .scheme = @intFromEnum(run.scheme),
                .flags = 0,
                .range_first = range_first,
                .range_count = @intCast(ranges.items.len - range_first),
            });
        }

        try pkgs.append(gpa, .{
            .name_hash = h,
            .name_off = name_off,
            .name_len = @intCast(norm.len),
            .run_count = @intCast(runs.items.len - run_first),
            .run_first = run_first,
            .range_total = range_total,
            .schemes_mask = schemes_mask,
        });
    }

    // --- BUCKETS (open addressing, linear probing) ---------------------
    const n: u32 = @intCast(pkgs.items.len);
    var m: u32 = 2;
    while (m < @max(2 * n, 2)) m *= 2;
    const buckets = try gpa.alloc(format.BucketEntry, m);
    defer gpa.free(buckets);
    for (buckets) |*b| b.* = .{ .fp = 0, .pkg_idx = format.empty_pkg_idx };
    for (pkgs.items, 0..) |p, idx| {
        const h = p.name_hash;
        var i: usize = @intCast(h & (m - 1));
        while (buckets[i].pkg_idx != format.empty_pkg_idx) : (i = (i + 1) % m) {}
        buckets[i] = .{ .fp = @truncate(h >> 22), .pkg_idx = @intCast(idx) };
    }

    // --- assemble sections, 64-byte aligned starts ----------------------
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);

    var section_table: [format.shard_section_count]format.SectionEntry = undefined;
    for (&section_table) |*e| e.* = .{ .off = 0, .len = 0 };

    const body_start = format.shard_body_off;

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.buckets)] = .{ .off = body_start + body.items.len, .len = buckets.len * @sizeOf(format.BucketEntry) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(buckets));

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.pkg)] = .{ .off = body_start + body.items.len, .len = pkgs.items.len * @sizeOf(format.PkgRow) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(pkgs.items));

    try padTo(gpa, &body, 64);
    const names_section_off = body_start + body.items.len;
    section_table[@intFromEnum(format.Section.names)] = .{ .off = names_section_off, .len = names_buf.items.len };
    try body.appendSlice(gpa, names_buf.items);
    const hot_len: u32 = @intCast((names_section_off + names_buf.items.len) - body_start);

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.runs)] = .{ .off = body_start + body.items.len, .len = runs.items.len * @sizeOf(format.RunRow) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(runs.items));

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.ranges)] = .{ .off = body_start + body.items.len, .len = ranges.items.len * @sizeOf(format.RangeRow) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(ranges.items));

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.keys)] = .{ .off = body_start + body.items.len, .len = keys.items.len };
    try body.appendSlice(gpa, keys.items);

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.lists)] = .{ .off = body_start + body.items.len, .len = lists.items.len };
    try body.appendSlice(gpa, lists.items);

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.advisory)] = .{ .off = body_start + body.items.len, .len = advisories.items.len * @sizeOf(format.AdvisoryRow) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(advisories.items));

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.aliases)] = .{ .off = body_start + body.items.len, .len = aliases.items.len * @sizeOf(u32) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(aliases.items));

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.strings)] = .{ .off = body_start + body.items.len, .len = strings.items.len };
    try body.appendSlice(gpa, strings.items);

    try padTo(gpa, &body, 64);
    section_table[@intFromEnum(format.Section.range_raw)] = .{ .off = body_start + body.items.len, .len = range_raw.items.len * @sizeOf(format.RangeRawRow) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(range_raw.items));

    // PAGE_CRC must start on a page boundary so the covered-page region
    // [body_start, page_crc_off) is an exact multiple of 4096 bytes (no
    // circular dependency between a page's own CRC and the PAGE_CRC
    // section's bytes, which are themselves outside every covered page).
    try padTo(gpa, &body, format.shard_page_size);
    const page_crc_off = body_start + body.items.len;
    const page_count: u32 = @intCast(body.items.len / format.shard_page_size);

    const page_crcs = try gpa.alloc(u32, page_count);
    defer gpa.free(page_crcs);
    for (page_crcs, 0..) |*c, k| {
        const start = k * format.shard_page_size;
        c.* = format.crc32c(body.items[start..][0..format.shard_page_size]);
    }
    section_table[@intFromEnum(format.Section.page_crc)] = .{ .off = page_crc_off, .len = page_count * @sizeOf(u32) };
    try body.appendSlice(gpa, std.mem.sliceAsBytes(page_crcs));

    const page_crc_bytes = body.items[body.items.len - page_count * @sizeOf(u32) ..];
    const page_crc_crc32c = format.crc32c(page_crc_bytes);

    const file_len: u64 = body_start + body.items.len;

    var header = format.ShardHeader{
        .magic = format.magic_shard,
        .format_minor = format.format_minor,
        .header_len = @sizeOf(format.ShardHeader),
        .base_eco_id = input.base_eco_id,
        .shard_index = input.shard_index,
        .bucket_lo = input.bucket_lo,
        .bucket_hi = input.bucket_hi,
        .hash_algo = input.hash_algo,
        .name_norm_version = input.name_norm_version,
        .encoders_version = input.encoders_version,
        .default_scheme = @intFromEnum(input.default_scheme),
        .name_norm = @bitCast(input.name_norm),
        .flags = (if (raw_fallback_rows > 0) format.shard_flag_has_raw_fallback else 0) |
            (if (list_count > 0) format.shard_flag_has_exact_lists else 0),
        .byte_order = format.byte_order_marker,
        .sub_bucket_bits = format.sub_bucket_bits,
        .package_count = n,
        .bucket_count = m,
        .run_count = @intCast(runs.items.len),
        .range_count = @intCast(ranges.items.len),
        .advisory_count = @intCast(advisories.items.len),
        .list_count = list_count,
        .page_count = page_count,
        .file_len = file_len,
        .built_generation = input.built_generation,
        .built_unix_ns = input.built_unix_ns,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
        .body_blake3 = undefined,
        .hot_len = hot_len,
        .page_crc_crc32c = page_crc_crc32c,
        .header_crc32c = 0,
    };

    var file_bytes = try gpa.alloc(u8, file_len);
    errdefer gpa.free(file_bytes);
    @memset(file_bytes, 0);
    @memcpy(file_bytes[format.shard_section_table_off..][0 .. format.shard_section_count * @sizeOf(format.SectionEntry)], std.mem.sliceAsBytes(&section_table));
    @memcpy(file_bytes[body_start..], body.items);

    header.body_blake3 = format.blake3(file_bytes[body_start..]);
    header.header_crc32c = format.crc32c(std.mem.asBytes(&header)[0..160]);
    @memcpy(file_bytes[0..@sizeOf(format.ShardHeader)], std.mem.asBytes(&header));

    return .{
        .bytes = file_bytes,
        .row = .{
            .base_eco_id = input.base_eco_id,
            .shard_index = input.shard_index,
            .bucket_lo = input.bucket_lo,
            .bucket_hi = input.bucket_hi,
            .file_len = file_len,
            .built_generation = input.built_generation,
            .body_blake3 = header.body_blake3,
            .package_count = n,
            .range_count = @intCast(ranges.items.len),
            .advisory_count = @intCast(advisories.items.len),
            .hot_len = hot_len,
            .page_crc_crc32c = page_crc_crc32c,
        },
    };
}

// ---------------------------------------------------------------------
// Whole-database fixture: one generation directory + CURRENT
// ---------------------------------------------------------------------

pub const FixtureEco = struct {
    /// Exact ecosystem string, e.g. `"Debian:12"`, or just the base
    /// string (e.g. `"PyPI"`) when a base ecosystem has no release
    /// qualifier.
    name: []const u8,
    scheme: scheme_mod.Scheme,
};

pub const FixtureBaseEco = struct {
    name: []const u8,
    default_scheme: scheme_mod.Scheme,
    name_norm: names.NameNorm = .{},
    ecos: []const FixtureEco,
    packages: []const FixturePackage,
    advisories: []const FixtureAdvisory,
};

pub const FixtureDbInput = struct {
    generation: u64 = 1,
    /// The generation this one supersedes (design.md §7.1/§7.5's chain
    /// that `publish.gc`'s `supersededAt` walks via
    /// `manifest.previous_generation`). 0 (the default) matches every
    /// existing caller's single-generation fixture; a caller publishing a
    /// chain of fixture generations (spec 004 T031's multi-process
    /// concurrency stress tool) sets this to the generation number
    /// returned by the previous `buildFixtureDb` call so GC can correctly
    /// compute each superseded generation's reclaim eligibility.
    previous_generation: u64 = 0,
    built_unix_ns: u64 = 0,
    name_norm_version: u32 = 1,
    encoders_version: u32 = 1,
    base_ecos: []const FixtureBaseEco,
};

/// Slugs a base-ecosystem name into a directory-safe form (design.md §3.1:
/// `' '`, `':'`, `'/'` → `'_'`).
pub fn dirSlug(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    const out = try gpa.dupe(u8, name);
    for (out) |*c| {
        if (c.* == ' ' or c.* == ':' or c.* == '/') c.* = '_';
    }
    return out;
}

/// Builds a whole fixture generation (`gen-%016x/MANIFEST.swivym` + one shard
/// per base ecosystem + `CURRENT`) directly under `dir`, ready for
/// `reader.Db.open`. Returns the generation number written.
pub fn buildFixtureDb(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, input: FixtureDbInput) !u64 {
    var base_rows: std.ArrayList(format.BaseEcoRow) = .empty;
    defer base_rows.deinit(gpa);
    var eco_rows: std.ArrayList(format.EcoRow) = .empty;
    defer eco_rows.deinit(gpa);
    var shard_rows: std.ArrayList(format.ShardRow) = .empty;
    defer shard_rows.deinit(gpa);
    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(gpa);

    var total_advisories: u64 = 0;
    var total_packages: u64 = 0;
    var total_ranges: u64 = 0;

    var shard_bytes_list: std.ArrayList([]u8) = .empty;
    defer {
        for (shard_bytes_list.items) |b| gpa.free(b);
        shard_bytes_list.deinit(gpa);
    }
    var shard_slugs: std.ArrayList([]u8) = .empty;
    defer {
        for (shard_slugs.items) |s| gpa.free(s);
        shard_slugs.deinit(gpa);
    }

    var next_eco_id: u16 = 0;
    for (input.base_ecos, 0..) |base, base_idx| {
        const base_eco_id: u16 = @intCast(base_idx);
        const eco_first: u32 = @intCast(eco_rows.items.len);
        for (base.ecos) |e| {
            try eco_rows.append(gpa, .{
                .eco_id = next_eco_id,
                .base_eco_id = base_eco_id,
                .scheme = @intFromEnum(e.scheme),
                .name_off = try internString(gpa, &strings, e.name),
                .advisory_count = 0,
            });
            next_eco_id += 1;
        }

        const built = try buildShard(gpa, .{
            .base_eco_id = base_eco_id,
            .default_scheme = base.default_scheme,
            .name_norm = base.name_norm,
            .base_eco_name = base.name,
            .name_norm_version = input.name_norm_version,
            .encoders_version = input.encoders_version,
            .built_generation = input.generation,
            .built_unix_ns = input.built_unix_ns,
            .packages = base.packages,
            .advisories = base.advisories,
        });
        try shard_bytes_list.append(gpa, built.bytes);
        try shard_rows.append(gpa, built.row);
        try shard_slugs.append(gpa, try dirSlug(gpa, base.name));

        total_advisories += base.advisories.len;
        total_packages += base.packages.len;
        total_ranges += built.row.range_count;

        try base_rows.append(gpa, .{
            .base_eco_id = base_eco_id,
            .default_scheme = @intFromEnum(base.default_scheme),
            .name_norm = @bitCast(base.name_norm),
            .status = @intFromEnum(format.BaseEcoStatus.fresh),
            .upstream_last_modified_unix = 0,
            .upstream_zip_len = 0,
            .built_generation = input.generation,
            .built_unix_ns = input.built_unix_ns,
            .upstream_zip_blake3 = [_]u8{0} ** 32,
            .name_off = try internString(gpa, &strings, base.name),
            .shard_first = @intCast(base_idx),
            .shard_count = 1,
            .eco_first = eco_first,
            .eco_count = @intCast(base.ecos.len),
            .upstream_url_off = format.absent_offset,
            .upstream_etag_off = format.absent_offset,
            .zip_entry_count = 0,
            .advisory_count = @intCast(base.advisories.len),
            .package_count = @intCast(base.packages.len),
            .range_count = built.row.range_count,
            .dropped_git_ranges = 0,
            .raw_fallback_rows = 0,
        });
    }

    const manifest_bytes = try manifest_mod.encode(gpa, .{
        .generation = input.generation,
        .previous_generation = input.previous_generation,
        .built_unix_ns = input.built_unix_ns,
        .name_norm_version = input.name_norm_version,
        .encoders_version = input.encoders_version,
        .total_advisories = total_advisories,
        .total_packages = total_packages,
        .total_ranges = total_ranges,
        .base_ecos = base_rows.items,
        .ecos = eco_rows.items,
        .shards = shard_rows.items,
        .strings = strings.items,
    });
    defer gpa.free(manifest_bytes);

    var gen_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&gen_buf, input.generation);
    try dir.createDir(io, gen_name, .default_dir);
    var gen_dir = try dir.openDir(io, gen_name, .{});
    defer gen_dir.close(io);

    for (input.base_ecos, shard_bytes_list.items, shard_slugs.items) |_, bytes, slug| {
        try gen_dir.createDir(io, slug, .default_dir);
        var eco_dir = try gen_dir.openDir(io, slug, .{});
        defer eco_dir.close(io);
        var file = try eco_dir.createFile(io, "s000.swivys", .{});
        defer file.close(io);
        try file.writePositionalAll(io, bytes, 0);
    }

    {
        var mfile = try gen_dir.createFile(io, "MANIFEST.swivym", .{});
        defer mfile.close(io);
        try mfile.writePositionalAll(io, manifest_bytes, 0);
    }

    var record = format.Current{
        .magic = format.magic_current,
        .generation = input.generation,
        .manifest_blake3 = format.blake3(manifest_bytes),
        .manifest_len = manifest_bytes.len,
        .crc32c = 0,
    };
    try current_mod.write(io, dir, &record);

    return input.generation;
}
