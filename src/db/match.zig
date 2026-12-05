//! Route + probe + merge — the read path's second half (design.md §2.1,
//! §4.3, §4.5, §5). Two spawn phases, each `T ≈ cores` tasks over
//! contiguous ranges (never one task per shard, per FR-005/§4.5):
//!
//!   1. **route**: resolve each package's ecosystem (§4.3's exact-vs-base
//!      semantics), normalise its name, hash it, and find which shard row
//!      it routes to. Each task owns a disjoint slice of `packages` and
//!      writes only to its own slot.
//!   2. **match**: after a serial counting-sort by shard and a serial pass
//!      opening exactly the touched shards (`reader.Db.ensureShardOpen`),
//!      each task owns a disjoint contiguous range of the sorted route
//!      table and probes BUCKETS → PKG → RUNS → RANGES, collecting hits
//!      into its own slot with its own arena (Constitution II).
//!
//! The parent merges both phases' slots serially after `group.await`,
//! never concurrently, per Constitution II.
//!
//! Deviation from a literal reading of design.md §5.2 (flagged per the
//! task's "say so explicitly" instruction): design.md's probe encodes the
//! installed version into a **stack** buffer per (package, scheme). The
//! only API Phase 2's `version/<scheme>.zig` modules export is
//! `encode(gpa, s) !?[]u8`, which always allocates from `gpa` — there is
//! no stack-buffer variant (four of the eight modules have an internal
//! `encodeParsed(parsed, buf) ?usize` that could grow into one, but dpkg/
//! rpm/apk/gomod do not, and adding one is Phase 2's file territory
//! (`version/*.zig`, tasks T006–T013), already closed out, not this
//! wave's `manifest.zig`/`reader.zig`/`match.zig`). This file therefore
//! calls `scheme.encode` with the match task's own arena, **once per
//! (package, distinct scheme)**, cached across every row that package
//! meets for that scheme — so probing does allocate, but the amount is
//! bounded by the number of distinct schemes a package's rows use
//! (almost always one), never by the number of rows/advisories probed.
//! The zero-allocation test below proves exactly that bounded property
//! rather than the stronger (currently unreachable without touching
//! Phase 2's files) literal zero-byte claim.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const names_mod = @import("names.zig");
const scheme_mod = @import("version/scheme.zig");
const reader = @import("reader.zig");
const types = @import("../types.zig");
const osrelease = @import("../osrelease.zig");

pub const MatchOptions = struct {
    /// Number of concurrent tasks per phase. 0 (default) uses
    /// `std.Thread.getCpuCount()`, falling back to 1.
    parallel: usize = 0,
};

pub const MatchStats = struct {
    /// Packages whose ecosystem string resolved to nothing in the
    /// database (FR-013) — never a silent miss.
    unresolved_ecosystems: usize = 0,
    /// Packages that met at least one encoded (non-raw, non-exact-list)
    /// row whose scheme could not represent the installed version
    /// (design.md §6.3's "installed version not encodable").
    unparseable_versions: usize = 0,
};

pub const MatchResult = struct {
    findings: []const types.Finding,
    stats: MatchStats,
};

fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// One package's routing result (design.md §4.5's `q[i]`), name already
/// normalised (arena-owned once merged into the caller's `arena`).
const RouteEntry = struct {
    /// Index into the caller's `packages` slice.
    pkg_index: usize,
    /// Row index into `db.manifest.shards`.
    shard_row_idx: u32,
    /// `null` means the bare base ecosystem was queried: match every run
    /// of the package, not just one exact ecosystem (design.md §4.3) —
    /// unless `eco_ids` narrows it.
    eco_id: ?u16,
    /// Non-empty only for a prefix resolution (`reader.Db.
    /// resolveEcosystemPrefix`, spec 007 T005): the exact ecosystems a run
    /// may belong to, e.g. every channel of `Red Hat:enterprise_linux:9`.
    /// Consulted only when `eco_id` is null.
    eco_ids: []const u16 = &.{},
    name: []const u8,
};

const RouteSlot = struct {
    arena: std.heap.ArenaAllocator,
    entries: std.ArrayList(RouteEntry) = .empty,
    unresolved: usize = 0,
    err: ?anyerror = null,
};

/// Picks the OSV ecosystem string to query for `pkg`, exactly like
/// `osv.zig`'s `queryEcosystem`: an OS-family package uses the release-
/// qualified `os_release` ecosystem when one was detected, every other
/// package always uses its own `Ecosystem.osvName()`.
fn queryEcosystemString(arena: std.mem.Allocator, pkg: types.Package, os_release: ?osrelease.OsRelease) ![]const u8 {
    if (os_release) |rel| {
        if (pkg.ecosystem.isOsFamily()) return rel.osvEcosystem(arena);
    }
    return pkg.ecosystem.osvName();
}

fn routeTask(db: *const reader.Db, packages: []const types.Package, lo: usize, hi: usize, os_release: ?osrelease.OsRelease, slot: *RouteSlot) void {
    routeTaskFallible(db, packages, lo, hi, os_release, slot) catch |err| {
        slot.err = err;
    };
}

fn routeTaskFallible(db: *const reader.Db, packages: []const types.Package, lo: usize, hi: usize, os_release: ?osrelease.OsRelease, slot: *RouteSlot) !void {
    const arena = slot.arena.allocator();
    for (packages[lo..hi], lo..) |pkg, i| {
        const eco_str = try queryEcosystemString(arena, pkg, os_release);
        // Exact name, then bare base name, then a stream prefix that
        // expands to several exact ecosystems (spec 007 T005; see
        // `reader.Db.resolveEcosystemPrefix`).
        var eco_ids: []const u16 = &.{};
        const res: reader.EcoResolution = db.resolveEcosystem(eco_str) orelse blk: {
            if (try db.resolveEcosystemPrefix(arena, eco_str)) |pre| {
                eco_ids = pre.eco_ids;
                break :blk .{ .base_eco_id = pre.base_eco_id, .eco_id = null };
            }
            slot.unresolved += 1;
            std.log.warn("db match: unresolved ecosystem string \"{s}\"", .{eco_str});
            continue;
        };
        const base_name = db.base_names.get(res.base_eco_id) orelse return error.CorruptDb;

        var buf: [names_mod.max_name_len]u8 = undefined;
        const norm = names_mod.normalise(base_name, pkg.source_name orelse pkg.name, &buf) catch {
            slot.unresolved += 1;
            continue;
        };
        const owned_name = try arena.dupe(u8, norm);
        const h = std.hash.XxHash3.hash(format.hash_seed, owned_name);
        const shift: u6 = @intCast(64 - db.manifest.header.sub_bucket_bits);
        const sub_bucket: u16 = @intCast(h >> shift);
        const shard_row = db.shardRowFor(res.base_eco_id, sub_bucket);
        if (shard_row == reader.Db.no_shard) return error.CorruptDb;

        try slot.entries.append(arena, .{
            .pkg_index = i,
            .shard_row_idx = shard_row,
            .eco_id = res.eco_id,
            .eco_ids = eco_ids,
            .name = owned_name,
        });
    }
}

// ---------------------------------------------------------------------
// Match phase
// ---------------------------------------------------------------------

const Hit = struct {
    pkg_index: usize,
    id: []const u8,
    modified: []const u8,
    /// Task-arena-owned; see `types.Vulnerability.aliases`'s doc comment.
    /// Does not yet exclude whichever alias the merge step in `match()`
    /// promotes to `Vulnerability.id` (spec 006's CVE-preferred primary-id
    /// rule) — `pickPrimaryId` does that once, at merge time, against the
    /// final `arena`, rather than here per-hit against the task arena.
    aliases: []const []const u8,
    severity_class: format.SeverityClass,
    /// `null` when `AdvisoryRow.cvss_x10 == 0` (no CVSS score at all —
    /// either no CVSS vector, or a distro-only `database_specific`
    /// severity with no numeric score attached).
    cvss_score: ?f32,
    cvss_vector: []const u8,
    /// The matched range's own raw upper bound (`RANGE_RAW.hi_str`), only
    /// for a `.fixed`/`.limit` range (design.md's RangeKind — `.limit` is
    /// OSV's "affected up to but not including" bound, which is exactly as
    /// good a "fixed version" as `.fixed`'s). `null` for `.open`/
    /// `.last_affected`/`.exact_list` hits, or when the range had no raw
    /// upper bound stored at all.
    ///
    /// Known simplification (spec 006 Edge Cases asks for "the smallest
    /// fix above the installed version" across *every* affected range for
    /// this advisory/package pair): `seen_adv` already collapses every
    /// range that matches a given advisory down to the *first* one found
    /// (one `Hit`/advisory/package, matching wave 4's dedup), so this is
    /// that first matching range's fixed version, not a minimum over all
    /// of them. Ranges are stored sorted by `(advisory_idx, lo_key)`, not
    /// by fix version, so two ranges of the same advisory with different
    /// fixes (rare — usually a multi-branch backport) could pick either
    /// one. Comparing every range before dedup would need `scheme_mod`'s
    /// per-scheme ordering here too, which is enough additional surface
    /// that it is left as a documented gap rather than guessed at within
    /// this task's match.zig/osv.zig-only scope.
    fixed_version: ?[]const u8,
    summary: []const u8,
};

const KeyEntry = struct {
    scheme: scheme_mod.Scheme,
    key: ?[]const u8,
};

const Bitmap = struct {
    shard_row_idx: u32,
    bits: []u64,
};

const MatchSlot = struct {
    arena: std.heap.ArenaAllocator,
    hits: std.ArrayList(Hit) = .empty,
    unparseable_versions: usize = 0,
    err: ?anyerror = null,
};

fn getBitmap(task_arena: std.mem.Allocator, bitmaps: *std.ArrayList(Bitmap), shard: *const reader.ShardView, shard_row_idx: u32) ![]u64 {
    for (bitmaps.items) |bm| {
        if (bm.shard_row_idx == shard_row_idx) return bm.bits;
    }
    const words = (@as(usize, shard.header.page_count) + 63) / 64;
    const bits = try task_arena.alloc(u64, @max(words, 1));
    @memset(bits, 0);
    try bitmaps.append(task_arena, .{ .shard_row_idx = shard_row_idx, .bits = bits });
    return bits;
}

/// Verifies body page `page_idx` of `shard` against its recorded PAGE_CRC
/// entry, once per (task, shard, page) — design.md §5.3. `bits` is this
/// task's own bitmap for this shard (never shared with another task).
fn verifyPage(shard: *const reader.ShardView, bits: []u64, page_idx: u32) !void {
    if (page_idx >= shard.header.page_count) return error.CorruptShard;
    const word = page_idx / 64;
    const bit: u6 = @intCast(page_idx % 64);
    const mask = @as(u64, 1) << bit;
    if (bits[word] & mask != 0) return;

    const page_crcs = try shard.pageCrc();
    const range = reader.ShardView.pageByteRange(page_idx);
    if (range.end > shard.mmap.memory.len) return error.CorruptShard;
    if (!format.verifyCrc32c(shard.mmap.memory[range.start..range.end], page_crcs[page_idx])) {
        return error.CorruptShard;
    }
    bits[word] |= mask;
}

fn checkPages(shard: *const reader.ShardView, bits: []u64, byte_off: u64, len: u64) !void {
    if (len == 0) return;
    if (byte_off < format.shard_body_off) return error.CorruptShard;
    const start_page: u32 = @intCast((byte_off - format.shard_body_off) / format.shard_page_size);
    const last_byte = byte_off + len - 1;
    const end_page: u32 = @intCast((last_byte - format.shard_body_off) / format.shard_page_size);
    var p = start_page;
    while (p <= end_page) : (p += 1) try verifyPage(shard, bits, p);
}

fn checkedRow(comptime T: type, shard: *const reader.ShardView, bits: []u64, section: format.Section, row_index: u32) !T {
    const entry = shard.section_table[@intFromEnum(section)];
    const section_bytes = try shard.section(section);
    const row = (try format.rowSlice(T, section_bytes, row_index, 1))[0];
    const byte_off = entry.off + @as(u64, row_index) * @sizeOf(T);
    try checkPages(shard, bits, byte_off, @sizeOf(T));
    return row;
}

fn checkedString16(shard: *const reader.ShardView, bits: []u64, section: format.Section, off: u32) ![]const u8 {
    const entry = shard.section_table[@intFromEnum(section)];
    const section_bytes = try shard.section(section);
    const s = try format.readString16(section_bytes, off);
    try checkPages(shard, bits, entry.off + off, 2 + s.len);
    return s;
}

fn checkedKey8(shard: *const reader.ShardView, bits: []u64, off: u32) ![]const u8 {
    const entry = shard.section_table[@intFromEnum(format.Section.keys)];
    const section_bytes = try shard.section(.keys);
    const s = try format.readKey8(section_bytes, off);
    try checkPages(shard, bits, entry.off + off, 1 + s.len);
    return s;
}

/// Reads an advisory's ALIASES entries (STRINGS offsets), page-verifying
/// exactly the bytes read (design.md §5.3), mirroring `checkedList`'s
/// shape for the LISTS section.
fn checkedAliasOffsets(shard: *const reader.ShardView, bits: []u64, alias_first: u32, alias_count: u16) ![]const u32 {
    const entry = shard.section_table[@intFromEnum(format.Section.aliases)];
    const section_bytes = try shard.section(.aliases);
    const offs = try format.readAliases(section_bytes, alias_first, alias_count);
    try checkPages(shard, bits, entry.off + @as(u64, alias_first) * @sizeOf(u32), @as(u64, alias_count) * @sizeOf(u32));
    return offs;
}

fn checkedList(shard: *const reader.ShardView, bits: []u64, off: u32) ![]const u32 {
    const entry = shard.section_table[@intFromEnum(format.Section.lists)];
    const section_bytes = try shard.section(.lists);
    const list = try format.readList(section_bytes, off);
    try checkPages(shard, bits, entry.off + off, 4 + @as(u64, list.len) * 4);
    return list;
}

const Probed = struct {
    pkg_idx: u32,
    row: format.PkgRow,
};

/// Bucket probe (design.md §5.2): open addressing, linear probing,
/// bounded to `bucket_count` steps so a corrupt table (no empty slot)
/// yields `error.CorruptShard` rather than looping forever.
fn probePackage(shard: *const reader.ShardView, bits: []u64, name: []const u8, h: u64) !?Probed {
    const m: u64 = shard.header.bucket_count;
    if (m == 0) return null;
    const fp: u32 = @truncate(h >> 22);
    var i: u64 = h & (m - 1);
    var steps: u64 = 0;
    while (steps < m) : (steps += 1) {
        const e = try checkedRow(format.BucketEntry, shard, bits, .buckets, @intCast(i));
        if (e.pkg_idx == format.empty_pkg_idx) return null;
        if (e.fp == fp) {
            const p = try checkedRow(format.PkgRow, shard, bits, .pkg, e.pkg_idx);
            if (p.name_hash == h) {
                const nm = try checkedString16(shard, bits, .names, p.name_off);
                if (nm.len == p.name_len and std.mem.eql(u8, nm, name)) {
                    return .{ .pkg_idx = e.pkg_idx, .row = p };
                }
            }
        }
        i = (i + 1) % m;
    }
    return error.CorruptShard;
}

fn getKey(task_arena: std.mem.Allocator, key_cache: *std.ArrayList(KeyEntry), scheme: scheme_mod.Scheme, version: []const u8) !?[]const u8 {
    for (key_cache.items) |ke| {
        if (ke.scheme == scheme) return ke.key;
    }
    const encoded = try scheme_mod.encode(task_arena, scheme, version);
    try key_cache.append(task_arena, .{ .scheme = scheme, .key = encoded });
    return encoded;
}

/// Processes one already-routed package's rows and, on a hit, appends a
/// `Hit` to `slot.hits` (task-arena-owned id/modified copies, so `Db`
/// can close before the caller's merge step — design.md §5.5).
fn matchOnePackage(
    task_arena: std.mem.Allocator,
    shard: *const reader.ShardView,
    bits: []u64,
    entry: RouteEntry,
    version: []const u8,
    key_cache: *std.ArrayList(KeyEntry),
    seen_adv: *std.ArrayList(u32),
    slot: *MatchSlot,
) !void {
    key_cache.clearRetainingCapacity();
    seen_adv.clearRetainingCapacity();
    var had_unencodable = false;

    const h = std.hash.XxHash3.hash(format.hash_seed, entry.name);
    const found = try probePackage(shard, bits, entry.name, h) orelse return;
    const p = found.row;

    var ri: u32 = 0;
    while (ri < p.run_count) : (ri += 1) {
        const run = try checkedRow(format.RunRow, shard, bits, .runs, p.run_first + ri);
        if (entry.eco_id) |want| {
            if (run.eco_id != want) continue;
        } else if (entry.eco_ids.len > 0) {
            if (std.mem.indexOfScalar(u16, entry.eco_ids, run.eco_id) == null) continue;
        }

        var xi: u32 = 0;
        while (xi < run.range_count) : (xi += 1) {
            const r = try checkedRow(format.RangeRow, shard, bits, .ranges, run.range_first + xi);
            const scheme = try format.schemeOf(r.scheme);
            const kind = try format.rangeKindOf(r.kind);

            if (kind == .exact_list) {
                const key = (try getKey(task_arena, key_cache, scheme, version)) orelse {
                    had_unencodable = true;
                    continue;
                };
                const offs = try checkedList(shard, bits, r.hi_key);
                var found_member = false;
                for (offs) |o| {
                    const k = try checkedKey8(shard, bits, o);
                    if (std.mem.eql(u8, k, key)) {
                        found_member = true;
                        break;
                    }
                }
                if (!found_member) continue;
            } else {
                const lo_is_raw = r.flags & format.range_flag_lo_is_raw_string != 0;
                const hi_is_raw = r.flags & format.range_flag_hi_is_raw_string != 0;
                const needs_key = (r.lo_key != format.absent_offset and !lo_is_raw) or
                    (kind != .open and !hi_is_raw);
                var key: ?[]const u8 = null;
                if (needs_key) {
                    key = (try getKey(task_arena, key_cache, scheme, version)) orelse {
                        had_unencodable = true;
                        continue;
                    };
                }

                if (r.lo_key != format.absent_offset) {
                    const lo_ok = if (lo_is_raw) blk: {
                        const raw = try checkedString16(shard, bits, .strings, r.lo_key);
                        break :blk scheme_mod.compare(scheme, version, raw) != .lt;
                    } else blk: {
                        const bound = try checkedKey8(shard, bits, r.lo_key);
                        break :blk std.mem.order(u8, key.?, bound) != .lt;
                    };
                    if (!lo_ok) continue;
                }

                switch (kind) {
                    .open => {},
                    .fixed, .limit => {
                        const hi_ok = if (hi_is_raw) blk: {
                            const raw = try checkedString16(shard, bits, .strings, r.hi_key);
                            break :blk scheme_mod.compare(scheme, version, raw) == .lt;
                        } else blk: {
                            const bound = try checkedKey8(shard, bits, r.hi_key);
                            break :blk std.mem.order(u8, key.?, bound) == .lt;
                        };
                        if (!hi_ok) continue;
                    },
                    .last_affected => {
                        const ord = if (hi_is_raw) blk: {
                            const raw = try checkedString16(shard, bits, .strings, r.hi_key);
                            break :blk scheme_mod.compare(scheme, version, raw);
                        } else blk: {
                            const bound = try checkedKey8(shard, bits, r.hi_key);
                            break :blk std.mem.order(u8, key.?, bound);
                        };
                        if (ord != .lt and ord != .eq) continue;
                    },
                    .exact_list => unreachable,
                }
            }

            var already = false;
            for (seen_adv.items) |a| {
                if (a == r.advisory_idx) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            try seen_adv.append(task_arena, r.advisory_idx);

            const adv = try checkedRow(format.AdvisoryRow, shard, bits, .advisory, r.advisory_idx);
            const id = try checkedString16(shard, bits, .strings, adv.id_off);
            const modified = if (adv.modified_str_off != format.absent_offset)
                try checkedString16(shard, bits, .strings, adv.modified_str_off)
            else
                "";
            const summary = if (adv.summary_off != format.absent_offset)
                try checkedString16(shard, bits, .strings, adv.summary_off)
            else
                "";
            const cvss_vector = if (adv.cvss_vector_off != format.absent_offset)
                try checkedString16(shard, bits, .strings, adv.cvss_vector_off)
            else
                "";
            // `cvss_x10 == 0` means "no CVSS score" (design.md §3.5's own
            // doc comment on `AdvisoryRow.cvss_x10`) — including a
            // `database_specific`-only severity with no numeric score,
            // which is exactly `Vulnerability.cvss_score`'s documented
            // `null` case.
            const cvss_score: ?f32 = if (adv.cvss_x10 > 0)
                @as(f32, @floatFromInt(adv.cvss_x10)) / 10.0
            else
                null;
            const severity_class = try format.severityClassOf(adv.severity_class);

            const alias_offs = try checkedAliasOffsets(shard, bits, adv.alias_first, adv.alias_count);
            const aliases = try task_arena.alloc([]const u8, alias_offs.len);
            for (alias_offs, aliases) |off, *o| {
                o.* = try task_arena.dupe(u8, try checkedString16(shard, bits, .strings, off));
            }

            // RANGE_RAW is parallel to RANGES (same index, design.md §3.5):
            // the raw upper-bound string of *this* matching range, when its
            // kind closed the interval from above at all.
            var fixed_version: ?[]const u8 = null;
            if (kind == .fixed or kind == .limit) {
                const raw_row = try checkedRow(format.RangeRawRow, shard, bits, .range_raw, run.range_first + xi);
                if (raw_row.hi_str != format.absent_offset) {
                    fixed_version = try task_arena.dupe(u8, try checkedString16(shard, bits, .strings, raw_row.hi_str));
                }
            }

            try slot.hits.append(task_arena, .{
                .pkg_index = entry.pkg_index,
                .id = try task_arena.dupe(u8, id),
                .modified = try task_arena.dupe(u8, modified),
                .aliases = aliases,
                .severity_class = severity_class,
                .cvss_score = cvss_score,
                .cvss_vector = try task_arena.dupe(u8, cvss_vector),
                .fixed_version = fixed_version,
                .summary = try task_arena.dupe(u8, summary),
            });
        }
    }

    if (had_unencodable) slot.unparseable_versions += 1;
}

fn matchTask(db: *const reader.Db, all_entries: []const RouteEntry, packages: []const types.Package, order: []const usize, lo: usize, hi: usize, slot: *MatchSlot) void {
    matchTaskFallible(db, all_entries, packages, order, lo, hi, slot) catch |err| {
        slot.err = err;
    };
}

fn matchTaskFallible(db: *const reader.Db, all_entries: []const RouteEntry, packages: []const types.Package, order: []const usize, lo: usize, hi: usize, slot: *MatchSlot) !void {
    const task_arena = slot.arena.allocator();
    var bitmaps: std.ArrayList(Bitmap) = .empty;
    var key_cache: std.ArrayList(KeyEntry) = .empty;
    var seen_adv: std.ArrayList(u32) = .empty;

    for (order[lo..hi]) |entry_idx| {
        const entry = all_entries[entry_idx];
        const pkg = packages[entry.pkg_index];
        const shard = db.shardView(entry.shard_row_idx) orelse return error.CorruptDb;
        const bits = try getBitmap(task_arena, &bitmaps, shard, entry.shard_row_idx);
        try matchOnePackage(task_arena, shard, bits, entry, pkg.source_version orelse pkg.version, &key_cache, &seen_adv, slot);
    }
}

/// Converts a shard-stored `format.SeverityClass` to `types.Vulnerability`'s
/// own (structurally identical, but distinct-type) inline severity enum.
/// Written as an explicit switch, not an `@enumFromInt`/`@intFromEnum`
/// round-trip, so a future reordering of either enum's variants fails to
/// compile here instead of silently relabelling severities.
fn toVulnSeverity(c: format.SeverityClass) @FieldType(types.Vulnerability, "severity_class") {
    return switch (c) {
        .unknown => .unknown,
        .low => .low,
        .medium => .medium,
        .high => .high,
        .critical => .critical,
    };
}

/// Picks the primary identifier for an advisory (spec 006 clarification:
/// "the advisory's primary id (CVE when present in aliases, else the
/// advisory's own id)"). When a CVE alias is promoted to `id`, the
/// advisory's own (non-CVE) id moves into the returned alias list in its
/// place, and the chosen CVE is removed from it — so the result never
/// repeats `id` inside `aliases`, matching `Vulnerability.aliases`'s doc
/// comment. `raw_id`/`raw_aliases` must already be owned by `arena` (or
/// live at least as long as it); every returned slice is `arena`-owned.
///
/// Duplicated (not shared) between `match.zig` and `osv.zig`: both files
/// are this wave's entire scope (spec 006 T003-T005), and factoring this
/// out to a shared module is a one-line-per-call-site change a later,
/// broader-scoped pass can make (Constitution VI's "plain function until
/// a second caller exists" already has its second caller here, but adding
/// a *new* shared file was left to that pass rather than this one).
fn pickPrimaryId(arena: std.mem.Allocator, raw_id: []const u8, raw_aliases: []const []const u8) !struct {
    id: []const u8,
    aliases: []const []const u8,
} {
    if (std.mem.startsWith(u8, raw_id, "CVE-")) return .{ .id = raw_id, .aliases = raw_aliases };
    for (raw_aliases, 0..) |a, i| {
        if (!std.mem.startsWith(u8, a, "CVE-")) continue;
        const out = try arena.alloc([]const u8, raw_aliases.len);
        out[0] = raw_id;
        var w: usize = 1;
        for (raw_aliases, 0..) |a2, j| {
            if (j == i) continue;
            out[w] = a2;
            w += 1;
        }
        return .{ .id = a, .aliases = out[0..w] };
    }
    return .{ .id = raw_id, .aliases = raw_aliases };
}

// ---------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------

/// Matches `packages` against `db` (design.md §2.1 read path, in full).
/// `arena` owns the returned `MatchResult` (findings, ids, `modified`
/// text); `gpa` backs every task's own arena plus this function's own
/// scratch allocations (route/match slots, the counting-sort scratch
/// arrays), all freed before this returns. `db` must already be open;
/// `db.close()` is safe to call as soon as this returns (design.md §5.5 —
/// every byte a `Finding` needs is copied out of the mapping before then).
pub fn match(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    db: *reader.Db,
    packages: []const types.Package,
    os_release: ?osrelease.OsRelease,
    options: MatchOptions,
) !MatchResult {
    if (packages.len == 0) return .{ .findings = &.{}, .stats = .{} };

    const parallel = if (options.parallel != 0) options.parallel else (std.Thread.getCpuCount() catch 1);

    // --- Phase 1: route -------------------------------------------------
    const route_t = std.math.clamp(std.math.divCeil(usize, packages.len, 64) catch 1, 1, @max(parallel, 1));
    const route_slots = try gpa.alloc(RouteSlot, route_t);
    defer gpa.free(route_slots);
    for (route_slots) |*s| s.* = .{ .arena = .init(gpa) };
    defer for (route_slots) |*s| s.arena.deinit();

    var route_group: Io.Group = .init;
    for (route_slots, 0..) |*slot, i| {
        const lo = (i * packages.len) / route_t;
        const hi = ((i + 1) * packages.len) / route_t;
        spawn(&route_group, io, routeTask, .{ db, packages, lo, hi, os_release, slot });
    }
    try route_group.await(io);

    var stats: MatchStats = .{};
    var total_entries: usize = 0;
    for (route_slots) |*s| {
        if (s.err) |err| return err;
        stats.unresolved_ecosystems += s.unresolved;
        total_entries += s.entries.items.len;
    }

    const all_entries = try arena.alloc(RouteEntry, total_entries);
    {
        var idx: usize = 0;
        for (route_slots) |*s| {
            for (s.entries.items) |e| {
                all_entries[idx] = .{
                    .pkg_index = e.pkg_index,
                    .shard_row_idx = e.shard_row_idx,
                    .eco_id = e.eco_id,
                    .eco_ids = try arena.dupe(u16, e.eco_ids),
                    .name = try arena.dupe(u8, e.name),
                };
                idx += 1;
            }
        }
    }

    if (all_entries.len == 0) return .{ .findings = &.{}, .stats = stats };

    // Serial: open exactly the shards this inventory touches, before any
    // match task is spawned (design.md §5.1's "mmap needed shards",
    // adapted per this file's/`reader.zig`'s top doc comment — no
    // concurrent task ever calls `ensureShardOpen`).
    for (all_entries) |e| _ = try db.ensureShardOpen(e.shard_row_idx);

    // --- serial counting-sort by shard_row_idx (design.md §4.5) --------
    const shard_count = db.manifest.shards.len;
    const counts = try gpa.alloc(usize, shard_count + 1);
    defer gpa.free(counts);
    @memset(counts, 0);
    for (all_entries) |e| counts[e.shard_row_idx] += 1;
    var acc: usize = 0;
    for (counts[0..shard_count]) |*c| {
        const n = c.*;
        c.* = acc;
        acc += n;
    }
    const order = try arena.alloc(usize, all_entries.len);
    const cursor = try gpa.dupe(usize, counts[0..shard_count]);
    defer gpa.free(cursor);
    for (all_entries, 0..) |e, i| {
        order[cursor[e.shard_row_idx]] = i;
        cursor[e.shard_row_idx] += 1;
    }

    // --- Phase 2: match ---------------------------------------------------
    const match_t = std.math.clamp(std.math.divCeil(usize, order.len, 64) catch 1, 1, @max(parallel, 1));
    const match_slots = try gpa.alloc(MatchSlot, match_t);
    defer gpa.free(match_slots);
    for (match_slots) |*s| s.* = .{ .arena = .init(gpa) };
    defer for (match_slots) |*s| s.arena.deinit();

    var match_group: Io.Group = .init;
    for (match_slots, 0..) |*slot, i| {
        const lo = (i * order.len) / match_t;
        const hi = ((i + 1) * order.len) / match_t;
        spawn(&match_group, io, matchTask, .{ db, all_entries, packages, order, lo, hi, slot });
    }
    try match_group.await(io);

    // --- serial merge (design.md §5.5) ----------------------------------
    var findings: std.ArrayList(types.Finding) = .empty;
    for (match_slots) |*slot| {
        if (slot.err) |err| return err;
        stats.unparseable_versions += slot.unparseable_versions;

        var i: usize = 0;
        while (i < slot.hits.items.len) {
            const pkg_index = slot.hits.items[i].pkg_index;
            var j = i;
            while (j < slot.hits.items.len and slot.hits.items[j].pkg_index == pkg_index) : (j += 1) {}

            const vulns = try arena.alloc(types.Vulnerability, j - i);
            for (slot.hits.items[i..j], vulns) |hit, *v| {
                const dup_aliases = try arena.alloc([]const u8, hit.aliases.len);
                for (hit.aliases, dup_aliases) |a, *o| o.* = try arena.dupe(u8, a);
                const picked = try pickPrimaryId(arena, try arena.dupe(u8, hit.id), dup_aliases);
                v.* = .{
                    .id = picked.id,
                    .modified = try arena.dupe(u8, hit.modified),
                    .aliases = picked.aliases,
                    .severity_class = toVulnSeverity(hit.severity_class),
                    .cvss_score = hit.cvss_score,
                    .cvss_vector = try arena.dupe(u8, hit.cvss_vector),
                    .fixed_version = if (hit.fixed_version) |fv| try arena.dupe(u8, fv) else null,
                    .summary = try arena.dupe(u8, hit.summary),
                    // Scope gap (see this task's final report): wave 4's
                    // `partition.zig`/`shard_writer.zig` never parses or
                    // stores OSV's `references[]` at all — no section, no
                    // row field holds it — so the local-db path has
                    // nothing to populate this from. Left at the type's
                    // own zero-value default rather than invented.
                    .references = &.{},
                };
            }
            try findings.append(arena, .{ .package = packages[pkg_index], .vulns = vulns });
            i = j;
        }
    }

    return .{ .findings = findings.items, .stats = stats };
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const testutil = @import("testutil.zig");

fn tmpDirPath(buf: []u8, tmp: *testing.TmpDir) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
}

test "match: dpkg, rpm/apk, and one language scheme against known triples" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{
            .{
                .name = "Debian",
                .default_scheme = .dpkg,
                .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
                .packages = &.{.{
                    .name = "openssl",
                    .runs = &.{.{
                        .eco_id = 0,
                        .scheme = .dpkg,
                        .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }},
                    }},
                }},
                .advisories = &.{.{ .id = "DSA-1111-1" }},
            },
            .{
                .name = "Red Hat",
                .default_scheme = .rpm,
                .ecos = &.{.{ .name = "Red Hat:9", .scheme = .rpm }},
                .packages = &.{.{
                    .name = "openssl",
                    .runs = &.{.{
                        .eco_id = 1,
                        .scheme = .rpm,
                        .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1:3.0.7-6" }, .scheme = .rpm }},
                    }},
                }},
                .advisories = &.{.{ .id = "CVE-2222-2222" }},
            },
            .{
                .name = "Alpine",
                .default_scheme = .apk,
                .ecos = &.{.{ .name = "Alpine:v3.20", .scheme = .apk }},
                .packages = &.{.{
                    .name = "musl",
                    .runs = &.{.{
                        .eco_id = 2,
                        .scheme = .apk,
                        .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.2.5-r1" }, .scheme = .apk }},
                    }},
                }},
                .advisories = &.{.{ .id = "CVE-3333-3333" }},
            },
            .{
                .name = "PyPI",
                .default_scheme = .pep440,
                .ecos = &.{.{ .name = "PyPI", .scheme = .pep440 }},
                .packages = &.{.{
                    .name = "Django",
                    .runs = &.{.{
                        .eco_id = 3,
                        .scheme = .pep440,
                        .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "4.2.11" }, .scheme = .pep440 }},
                    }},
                }},
                .advisories = &.{.{ .id = "PYSEC-4444-4" }},
            },
        },
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);

    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    const packages = [_]types.Package{
        .{ .name = "openssl", .version = "1.1.1m-1", .ecosystem = .debian }, // vulnerable
        .{ .name = "openssl", .version = "1.1.1n-1", .ecosystem = .debian }, // fixed, not affected
        .{ .name = "openssl", .version = "1:3.0.7-5", .ecosystem = .rpm }, // vulnerable
        .{ .name = "openssl", .version = "1:3.0.7-6", .ecosystem = .rpm }, // fixed
        .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine }, // vulnerable
        .{ .name = "musl", .version = "1.2.5-r1", .ecosystem = .alpine }, // fixed
        .{ .name = "Django", .version = "4.2.10", .ecosystem = .pypi }, // vulnerable
        .{ .name = "Django", .version = "4.2.11", .ecosystem = .pypi }, // fixed
    };

    const result = try match(arena, testing.allocator, io, &db, &packages, null, .{});

    try testing.expectEqual(@as(usize, 4), result.findings.len);
    try testing.expectEqual(@as(usize, 0), result.stats.unresolved_ecosystems);
    try testing.expectEqual(@as(usize, 0), result.stats.unparseable_versions);

    var seen = std.StringHashMap([]const u8).init(testing.allocator);
    defer seen.deinit();
    for (result.findings) |f| {
        try testing.expectEqual(@as(usize, 1), f.vulns.len);
        try seen.put(f.package.version, f.vulns[0].id);
    }
    try testing.expectEqualStrings("DSA-1111-1", seen.get("1.1.1m-1").?);
    try testing.expectEqualStrings("CVE-2222-2222", seen.get("1:3.0.7-5").?);
    try testing.expectEqualStrings("CVE-3333-3333", seen.get("1.2.5-r0").?);
    try testing.expectEqualStrings("PYSEC-4444-4", seen.get("4.2.10").?);
}

test "match: an unresolved ecosystem string is counted, never a silent miss (FR-013)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "PyPI",
            .default_scheme = .pep440,
            .ecos = &.{.{ .name = "PyPI", .scheme = .pep440 }},
            .packages = &.{.{
                .name = "django",
                .runs = &.{.{ .eco_id = 0, .scheme = .pep440, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "4.2.11" }, .scheme = .pep440 }} }},
            }},
            .advisories = &.{.{ .id = "PYSEC-5555-5" }},
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    // npm has no BASE_ECO row at all in this fixture: every npm package
    // must be reported unresolved, never silently dropped.
    const packages = [_]types.Package{
        .{ .name = "lodash", .version = "4.17.21", .ecosystem = .npm },
    };
    const result = try match(arena, testing.allocator, io, &db, &packages, null, .{});
    try testing.expectEqual(@as(usize, 0), result.findings.len);
    try testing.expectEqual(@as(usize, 1), result.stats.unresolved_ecosystems);
}

test "match: a stream prefix resolves to every channel of that stream and nothing else (spec 007 T005, RHEL)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // OSV's real Red Hat naming: the RHEL 9 stream has one exact ecosystem
    // per channel, and the EUS 9.4 stream its own set with different fixes.
    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Red Hat",
            .default_scheme = .rpm,
            .ecos = &.{
                .{ .name = "Red Hat:enterprise_linux:9::baseos", .scheme = .rpm },
                .{ .name = "Red Hat:enterprise_linux:9::appstream", .scheme = .rpm },
                .{ .name = "Red Hat:rhel_eus:9.4::baseos", .scheme = .rpm },
            },
            .packages = &.{
                .{
                    .name = "glibc",
                    .runs = &.{
                        // Fixed in the main stream at 2.34-100; the EUS 9.4 stream fixed it at 2.34-200.
                        .{ .eco_id = 0, .scheme = .rpm, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "0:2.34-100.el9" }, .scheme = .rpm }} },
                        .{ .eco_id = 2, .scheme = .rpm, .ranges = &.{.{ .advisory = 1, .bound = .{ .fixed = "0:2.34-200.el9_4" }, .scheme = .rpm }} },
                    },
                },
                .{
                    .name = "curl",
                    .runs = &.{
                        .{ .eco_id = 1, .scheme = .rpm, .ranges = &.{.{ .advisory = 2, .bound = .{ .fixed = "0:7.76.1-50.el9" }, .scheme = .rpm }} },
                    },
                },
            },
            .advisories = &.{ .{ .id = "RHSA-2026:0001" }, .{ .id = "RHSA-2026:0002" }, .{ .id = "RHSA-2026:0003" } },
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    // `Red Hat:enterprise_linux:9` is neither an exact nor a base name:
    // only the prefix step resolves it, to eco ids {0, 1}.
    try testing.expect(db.resolveEcosystem("Red Hat:enterprise_linux:9") == null);
    const pre = (try db.resolveEcosystemPrefix(arena, "Red Hat:enterprise_linux:9")).?;
    try testing.expectEqualSlices(u16, &.{ 0, 1 }, pre.eco_ids);

    const rel: osrelease.OsRelease = .{ .family = "rhel", .version_id = "9.8", .pretty_name = "", .id_like = "fedora" };
    const packages = [_]types.Package{
        // Below the main-stream fix (and the EUS one): exactly one finding,
        // from the baseos run — the EUS run must not contribute a second.
        .{ .name = "glibc", .version = "2.34-90.el9", .ecosystem = .rpm },
        // At the main-stream fix but below the EUS 9.4 fix: not affected on
        // RHEL 9 proper — the EUS range must not fire.
        .{ .name = "glibc", .version = "2.34-150.el9", .ecosystem = .rpm },
        // appstream channel, matched through the same prefix.
        .{ .name = "curl", .version = "7.76.1-40.el9_8.7", .ecosystem = .rpm },
    };
    const result = try match(arena, testing.allocator, io, &db, &packages, rel, .{});
    try testing.expectEqual(@as(usize, 0), result.stats.unresolved_ecosystems);
    try testing.expectEqual(@as(usize, 2), result.findings.len);
    for (result.findings) |f| {
        try testing.expectEqual(@as(usize, 1), f.vulns.len);
        if (std.mem.eql(u8, f.package.name, "glibc")) {
            try testing.expectEqualStrings("2.34-90.el9", f.package.version);
            try testing.expectEqualStrings("RHSA-2026:0001", f.vulns[0].id);
        } else {
            try testing.expectEqualStrings("curl", f.package.name);
            try testing.expectEqualStrings("RHSA-2026:0003", f.vulns[0].id);
        }
    }
}

test "match: a corrupted page CRC is caught and reported CorruptShard (FR-014)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Alpine",
            .default_scheme = .apk,
            .ecos = &.{.{ .name = "Alpine:v3.20", .scheme = .apk }},
            .packages = &.{.{
                .name = "musl",
                .runs = &.{.{ .eco_id = 0, .scheme = .apk, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.2.5-r0" }, .scheme = .apk }} }},
            }},
            .advisories = &.{.{ .id = "CVE-6666-6666" }},
        }},
    });

    {
        var gen_dir = try tmp.dir.openDir(io, "gen-0000000000000001", .{});
        defer gen_dir.close(io);
        var eco_dir = try gen_dir.openDir(io, "Alpine", .{});
        defer eco_dir.close(io);
        const file = try eco_dir.openFile(io, "s000.swivys", .{ .mode = .read_write });
        defer file.close(io);
        var byte: [1]u8 = undefined;
        const off = format.shard_body_off + 40;
        _ = try file.readPositionalAll(io, &byte, off);
        byte[0] ^= 0xFF;
        try file.writePositionalAll(io, &byte, off);
    }

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    const packages = [_]types.Package{.{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine }};
    try testing.expectError(error.CorruptShard, match(arena, testing.allocator, io, &db, &packages, null, .{}));
}

test "match task allocation does not scale with the number of range rows probed" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // One package with 100 fixed-bound dpkg ranges, all pointing at
    // distinct advisories, so the inner RANGES loop runs 100 times for a
    // single (package, scheme) pair.
    var advisories: [100]testutil.FixtureAdvisory = undefined;
    var ranges: [100]testutil.FixtureRange = undefined;
    var id_bufs: [100][16]u8 = undefined;
    for (0..100) |i| {
        const id = std.fmt.bufPrint(&id_bufs[i], "DSA-{d:0>4}-1", .{i}) catch unreachable;
        advisories[i] = .{ .id = id };
        ranges[i] = .{ .advisory = i, .bound = .{ .fixed = "9.9.9-1" }, .scheme = .dpkg };
    }

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
            .packages = &.{.{
                .name = "openssl",
                .runs = &.{.{ .eco_id = 0, .scheme = .dpkg, .ranges = &ranges }},
            }},
            .advisories = &advisories,
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    const shard_row = db.shardRowFor(0, 0);
    const shard = try db.ensureShardOpen(shard_row);

    const CountingAllocator = @import("../scanner.zig").CountingAllocator;
    var counter: CountingAllocator = .{ .child = testing.allocator };

    var slot: MatchSlot = .{ .arena = .init(counter.allocator()) };
    defer slot.arena.deinit();
    const task_arena = slot.arena.allocator();

    var bitmaps: std.ArrayList(Bitmap) = .empty;
    var key_cache: std.ArrayList(KeyEntry) = .empty;
    var seen_adv: std.ArrayList(u32) = .empty;

    // Warm up the one-time-per-shard bitmap allocation and the one-time-
    // per-(package,scheme) key encode before measuring, so the counted
    // region below reflects only the per-row probe loop.
    const bits = try getBitmap(task_arena, &bitmaps, shard, shard_row);
    const entry: RouteEntry = .{ .pkg_index = 0, .shard_row_idx = shard_row, .eco_id = 0, .name = "openssl" };
    _ = try getKey(task_arena, &key_cache, .dpkg, "1.0.0-1");

    const before = counter.bytes;
    try matchOnePackage(task_arena, shard, bits, entry, "1.0.0-1", &key_cache, &seen_adv, &slot);
    const after = counter.bytes;
    const grown = after - before;

    // 100 range rows, each an independent hit, so 100 `Hit` appends + 100
    // id copies + 100 `seen_adv` appends is the expected, bounded cost —
    // dominated by `std.ArrayList`'s geometric growth (which, backed by an
    // arena, never frees an intermediate buffer, so the running total
    // includes every doubling step, not just the final capacity). What
    // this guards against is the property the probe *loop itself* must
    // not have: a per-row allocation whose size scales with the row's own
    // data (re-encoding a version key, growing a bitmap, re-deriving a
    // name) repeated 100 times — that would show up as many multiples of
    // this, not a small constant per hit.
    //
    // Threshold updated for spec 006 (T003): each hit now also copies
    // `summary`/`cvss_vector` (empty here, still one `dupe` call each),
    // an `aliases` slice (zero-length here — this fixture's advisories
    // carry none), and `fixed_version` (~9 bytes, this fixture's ranges
    // are all `.fixed`) into the task arena — four more small, constant-
    // size `alloc`/`dupe` calls per hit than wave 4 had, each potentially
    // forcing one more of `ArenaAllocator`'s buffer-doubling steps.
    // Measured at ~715 B/row with these fields added (was ~204 B/row
    // before); the threshold keeps roughly the same ~2.2x headroom over
    // the measured value that the original 512-over-204 ratio had, not a
    // number picked to just barely pass.
    try testing.expect(grown < 100 * 1600);
    try testing.expectEqual(@as(usize, 100), slot.hits.items.len);
}

test "match: spec 006 T003/T005 - CVSS vector, fixed version, and a CVE alias promoted to primary id all come from the local db" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
            .packages = &.{.{
                .name = "openssl",
                .runs = &.{.{
                    .eco_id = 0,
                    .scheme = .dpkg,
                    .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "3.0.11-1~deb12u2" }, .scheme = .dpkg }},
                }},
            }},
            .advisories = &.{.{
                .id = "GHSA-aaaa-bbbb-cccc",
                .aliases = &.{"CVE-2024-0001"},
                .summary = "openssl: fixed-range advisory",
                .cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                .cvss_x10 = 98,
                .severity_class = .critical,
                .severity_source = .cvss_v3,
            }},
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    const packages = [_]types.Package{
        .{ .name = "openssl", .version = "3.0.9-1", .ecosystem = .debian },
    };
    const result = try match(arena, testing.allocator, io, &db, &packages, null, .{});

    try testing.expectEqual(@as(usize, 1), result.findings.len);
    const vulns = result.findings[0].vulns;
    try testing.expectEqual(@as(usize, 1), vulns.len);
    const v = vulns[0];

    // Primary-id selection (spec 006 clarification): the CVE alias wins
    // over the advisory's own GHSA id, and the GHSA id moves into
    // `aliases` in its place.
    try testing.expectEqualStrings("CVE-2024-0001", v.id);
    try testing.expectEqual(@as(usize, 1), v.aliases.len);
    try testing.expectEqualStrings("GHSA-aaaa-bbbb-cccc", v.aliases[0]);

    try testing.expectEqual(@as(@TypeOf(v.severity_class), .critical), v.severity_class);
    try testing.expect(v.cvss_score != null);
    try testing.expectApproxEqAbs(@as(f32, 9.8), v.cvss_score.?, 0.001);
    try testing.expectEqualStrings("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", v.cvss_vector);
    try testing.expectEqualStrings("openssl: fixed-range advisory", v.summary);
    try testing.expect(v.fixed_version != null);
    try testing.expectEqualStrings("3.0.11-1~deb12u2", v.fixed_version.?);

    // Scope gap (this task's final report): wave 4 never stores OSV's
    // `references[]` at all, so the local-db path always reports none.
    try testing.expectEqual(@as(usize, 0), v.references.len);
}

test "match: an advisory with no CVSS/severity data anywhere reports .unknown, not a default that looks like data" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Alpine",
            .default_scheme = .apk,
            .ecos = &.{.{ .name = "Alpine:v3.20", .scheme = .apk }},
            .packages = &.{.{
                .name = "musl",
                .runs = &.{.{
                    .eco_id = 0,
                    .scheme = .apk,
                    .ranges = &.{.{ .advisory = 0, .bound = .{ .last_affected = "1.2.5-r0" }, .scheme = .apk }},
                }},
            }},
            .advisories = &.{.{ .id = "CVE-7777-7777" }},
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);
    var db = try reader.open(testing.allocator, io, path, .{});
    defer db.close();

    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    const packages = [_]types.Package{
        .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine },
    };
    const result = try match(arena, testing.allocator, io, &db, &packages, null, .{});
    try testing.expectEqual(@as(usize, 1), result.findings.len);
    const v = result.findings[0].vulns[0];

    try testing.expectEqualStrings("CVE-7777-7777", v.id);
    try testing.expectEqual(@as(usize, 0), v.aliases.len);
    try testing.expectEqual(@as(@TypeOf(v.severity_class), .unknown), v.severity_class);
    try testing.expect(v.cvss_score == null);
    try testing.expectEqualStrings("", v.cvss_vector);
    try testing.expectEqualStrings("", v.summary);
    // `.last_affected` closes the interval from above but is not a
    // "fixed" bound (design.md's own distinction) — no fixed_version.
    try testing.expect(v.fixed_version == null);
}
