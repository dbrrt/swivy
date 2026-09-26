//! `.zent` — one base ecosystem's zip central-directory table (design.md
//! §8.2/§8.7 level 2, spec 008 T004): what the previous generation's
//! `all.zip` contained, per entry, so the next `db update` can tell which
//! advisories changed without inflating any of them.
//!
//! Written beside the shards as `gen-<seq>/<slug>/entries.zent` by every
//! fresh or incremental build (hard-linked along with the shards when an
//! ecosystem is carried forward) and referenced from `BASE_ECO.zent_len`
//! (`format.zig`, format minor 1). Layout, little-endian:
//!
//! ```
//! Header (64 bytes)
//!   0   4  magic "Z2E" + format_major
//!   4   2  format_minor
//!   6   2  header_len = 64
//!   8   4  entry_count
//!  12   4  hash_algo        (format.hash_algo_xxhash3_64: id hash = XxHash3(format.hash_seed, id))
//!  16   2  byte_order       (format.byte_order_marker)
//!  18   2  reserved
//!  20  32  upstream_zip_blake3   the zip this table lists (must equal the BASE_ECO row's)
//!  52  12  reserved
//! Entries: entry_count × 32 bytes, sorted by id_hash ascending, no duplicates
//!   0   8  id_hash          XxHash3-64 of the advisory id (entry name minus ".json")
//!   8   4  crc32            the entry's CRC-32 from the central directory
//!  12   4  size             uncompressed size
//!  16   8  local_header_offset
//!  24   8  sub_buckets      up to 4 × u16 routing sub-buckets (see below)
//! Trailer: 4 bytes, CRC-32C over everything before it
//! ```
//!
//! `diff` is a merge-join of two sorted tables: an id present in both with
//! a different `(crc32, size)` is *changed*, present only in the new table
//! *added*, only in the old *removed*. The local header offset is not part
//! of the comparison (a re-packed zip moves every entry) — it is stored so
//! a future Range-GET delta (design.md §8.7 level 2's second half) knows
//! where each entry sits in the zip it was listed from.
//!
//! Every function here is pure or single-file I/O; no concurrency. The
//! advisory id is taken from the entry *name* (OSV names every entry
//! `<id>.json`), which is also what `update.zig` hashes when it looks a
//! removed advisory up in a previous shard's ADVISORY table.
//!
//! **Sub-bucket hints (spec 008 F002, format minor 2).** Each entry also
//! carries up to `max_sub_bucket_hints` of the routing sub-buckets (design.md
//! §4.1) its rows landed in the *last time this table was written* — a
//! near-free byproduct of `update.zig`'s own record decoding, not a second
//! parse. Because sub-bucket routing is a pure function of the advisory's
//! affected package names (fixed name-normalisation bits, the routing hash's
//! seed) and never of shard boundaries, a hint stays valid across any number
//! of later generations as long as the encoding identity (`hash_algo`,
//! `name_norm_version`) hasn't changed — the same gate that already governs
//! shard carry-forward (design.md §7.2). `update.zig`'s incremental path
//! uses a dropped/changed advisory's hint to skip reading (never to skip
//! *rebuilding*) a shard whose bucket range the hint proves the advisory's
//! rows cannot reach, instead of opening and scanning every shard the
//! rebuilt ones didn't already cover. On the real Debian corpus, over 99.9%
//! of advisories affect four or fewer distinct package names, so the common
//! case is an exact answer; an advisory with more (or one this table never
//! saw) gets `sub_bucket_overflow` in every slot, meaning "unknown — scan
//! it", the same safe, correctness-preserving fallback `shardHasDroppedAdvisory`
//! already provides. This is purely an at-rest optimisation: `diff`'s
//! semantics (what changed) are unaffected, and a `.zent` from before this
//! format minor simply fails the (unchanged) length check in `parse` and
//! falls back to a full parse, exactly like any other stale/corrupt table.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const zipcd = @import("zipcd.zig");

pub const file_name = "entries.zent";

pub const Header = extern struct {
    magic: [4]u8,
    format_minor: u16,
    header_len: u16,
    entry_count: u32,
    hash_algo: u32,
    byte_order: u16,
    reserved0: u16 = 0,
    upstream_zip_blake3: [32]u8,
    reserved1: [12]u8 = [_]u8{0} ** 12,
};

/// The number of routing sub-buckets tracked inline per entry (see the
/// module doc comment). Chosen from the real Debian corpus's affected-
/// package-name distribution (median 1, over 99.9% at or below 4).
pub const max_sub_bucket_hints = 4;
pub const SubBuckets = [max_sub_bucket_hints]u16;

/// A slot that has never been assigned a real sub-bucket. Distinct from
/// `sub_bucket_overflow` so accumulation (`addSubBucket`) can tell "still
/// room" from "already gave up" — both starting states matter, since an
/// advisory can legitimately touch fewer than `max_sub_bucket_hints`
/// sub-buckets. No valid sub-bucket (`0..1023`, design.md §4.1's
/// `sub_bucket_bits = 10`) can ever equal this.
pub const sub_bucket_empty: u16 = 0xFFFF;
/// "More than `max_sub_bucket_hints` distinct sub-buckets, or never
/// computed at all": the caller must fall back to scanning every shard,
/// exactly as if this table didn't exist.
pub const sub_bucket_overflow: u16 = 0xFFFE;

pub const sub_buckets_empty: SubBuckets = .{sub_bucket_empty} ** max_sub_bucket_hints;
pub const sub_buckets_overflow: SubBuckets = .{sub_bucket_overflow} ** max_sub_bucket_hints;

pub fn isOverflow(hints: SubBuckets) bool {
    return hints[0] == sub_bucket_overflow;
}

/// Records one more sub-bucket a given advisory's rows touched, in place:
/// a no-op if `sub_bucket` is already present or the hint has already
/// overflowed; fills the next empty slot if there is room; overflows
/// (every slot set to `sub_bucket_overflow`) on the `max_sub_bucket_hints
/// + 1`th distinct value. Called once per row while decoding this run's
/// freshly parsed records (`update.zig`) — never from a hot match path.
pub fn addSubBucket(hints: *SubBuckets, sub_bucket: u16) void {
    std.debug.assert(sub_bucket != sub_bucket_empty and sub_bucket != sub_bucket_overflow);
    if (isOverflow(hints.*)) return;
    for (hints) |h| if (h == sub_bucket) return;
    for (hints) |*h| {
        if (h.* == sub_bucket_empty) {
            h.* = sub_bucket;
            return;
        }
    }
    hints.* = sub_buckets_overflow;
}

/// Whether `hints` proves an advisory's rows cannot reach shard range
/// `[lo, hi]` (design.md §4.2: a shard is a contiguous sub-bucket range).
/// `false` ("cannot rule the shard out") on any overflowed or unknown
/// hint — the caller must fall back to actually checking the shard.
pub fn hintRulesOutRange(hints: SubBuckets, lo: u16, hi: u16) bool {
    for (hints) |h| {
        if (h == sub_bucket_overflow) return false;
        if (h == sub_bucket_empty) continue;
        if (h >= lo and h <= hi) return false;
    }
    return true;
}

/// The sub-bucket hint `sorted` (ascending by `id_hash`, as `parse`
/// guarantees) has for `hash`, or `sub_bucket_overflow` in every slot when
/// `hash` isn't in the table at all (an id this table never saw: safe to
/// treat exactly like an unknown/overflowed one).
pub fn subBucketsOf(sorted: []const Entry, hash: u64) SubBuckets {
    const idx = std.sort.binarySearch(Entry, sorted, hash, struct {
        fn cmp(h: u64, item: Entry) std.math.Order {
            return std.math.order(h, item.id_hash);
        }
    }.cmp) orelse return sub_buckets_overflow;
    return sorted[idx].sub_buckets;
}

/// Fills every entry's `sub_buckets` in place: from `fresh` (this run's
/// freshly decoded records — covers every entry on a full/fresh build, and
/// the changed+added subset on an incremental one) when present, else
/// carried forward from `prev_sorted` (the previous generation's table,
/// ascending by `id_hash`) for an id this run didn't re-parse, else
/// `sub_buckets_overflow` (an id neither run has routing for — e.g. one
/// whose only affected entries were all withdrawn, so it produced no
/// records; safe, just conservative).
pub fn mergeSubBucketHints(entries: []Entry, fresh: *const std.AutoHashMap(u64, SubBuckets), prev_sorted: []const Entry) void {
    for (entries) |*e| {
        if (fresh.get(e.id_hash)) |h| {
            e.sub_buckets = h;
        } else if (prev_sorted.len != 0) {
            e.sub_buckets = subBucketsOf(prev_sorted, e.id_hash);
        } else {
            e.sub_buckets = sub_buckets_overflow;
        }
    }
}

pub const Entry = extern struct {
    id_hash: u64,
    crc32: u32,
    size: u32,
    local_header_offset: u64,
    sub_buckets: SubBuckets = sub_buckets_overflow,
};

comptime {
    std.debug.assert(@sizeOf(Header) == 64);
    std.debug.assert(@offsetOf(Header, "upstream_zip_blake3") == 20);
    std.debug.assert(@sizeOf(Entry) == 32);
}

pub const trailer_len: usize = 4;

pub const Error = error{
    /// Two entries hash to the same id: the table cannot name them apart,
    /// so the ecosystem is not diffable this run (a full parse follows).
    DuplicateIdHash,
    /// An entry is larger than 4 GiB, which the `size` field cannot hold.
    EntryTooLarge,
    CorruptZent,
};

/// The advisory id an OSV zip entry name carries: the basename without
/// its `.json` suffix (`"DSA-1234-1.json"` → `"DSA-1234-1"`). A name
/// without the suffix is returned as-is (minus any directory part).
pub fn advisoryIdOf(entry_name: []const u8) []const u8 {
    var base = entry_name;
    if (std.mem.lastIndexOfScalar(u8, base, '/')) |i| base = base[i + 1 ..];
    if (std.mem.endsWith(u8, base, ".json")) base = base[0 .. base.len - ".json".len];
    return base;
}

/// The id hash every `.zent` entry and every removed-advisory lookup use:
/// the routing hash's own algorithm and seed (design.md §4.1), applied to
/// the advisory id bytes.
pub fn idHash(advisory_id: []const u8) u64 {
    return std.hash.XxHash3.hash(format.hash_seed, advisory_id);
}

/// A freshly built table: `entries` sorted by `id_hash`, and `order[k]`
/// the index into the listing that produced `entries[k]` (in memory only,
/// so `update.zig` can find the `zipcd.Entry` to inflate for a changed or
/// added table row).
pub const Table = struct {
    entries: []Entry,
    order: []u32,
};

/// Builds the table for one zip's central directory listing (`zipcd.list`
/// output — the entry names are needed here and nowhere later). `gpa`
/// owns both slices.
pub fn build(gpa: std.mem.Allocator, listed: []const zipcd.Entry) (Error || std.mem.Allocator.Error)!Table {
    const entries = try gpa.alloc(Entry, listed.len);
    errdefer gpa.free(entries);
    const order = try gpa.alloc(u32, listed.len);
    errdefer gpa.free(order);
    for (listed, entries, order, 0..) |e, *out, *o, i| {
        out.* = .{
            .id_hash = idHash(advisoryIdOf(e.name)),
            .crc32 = e.raw.crc32,
            .size = std.math.cast(u32, e.raw.uncompressed_size) orelse return error.EntryTooLarge,
            .local_header_offset = e.raw.file_offset,
        };
        o.* = @intCast(i);
    }
    // Sort a permutation, then apply it, so `order` stays in step.
    std.mem.sort(u32, order, entries, struct {
        fn lessThan(items: []const Entry, a: u32, b: u32) bool {
            return items[a].id_hash < items[b].id_hash;
        }
    }.lessThan);
    const sorted = try gpa.alloc(Entry, listed.len);
    defer gpa.free(sorted);
    for (order, sorted) |src, *dst| dst.* = entries[src];
    @memcpy(entries, sorted);
    for (entries[1..], entries[0..entries.len -| 1]) |b, a| {
        if (a.id_hash == b.id_hash) return error.DuplicateIdHash;
    }
    return .{ .entries = entries, .order = order };
}

/// Serialises a sorted `entries` slice into a complete `.zent` file image
/// (header, rows, CRC-32C trailer), `gpa`-owned.
pub fn encode(gpa: std.mem.Allocator, entries: []const Entry, upstream_zip_blake3: [32]u8) ![]u8 {
    const header: Header = .{
        .magic = format.magic_zent,
        .format_minor = format.format_minor,
        .header_len = @sizeOf(Header),
        .entry_count = std.math.cast(u32, entries.len) orelse return error.CorruptZent,
        .hash_algo = format.hash_algo_xxhash3_64,
        .byte_order = format.byte_order_marker,
        .upstream_zip_blake3 = upstream_zip_blake3,
    };
    const total = @sizeOf(Header) + entries.len * @sizeOf(Entry) + trailer_len;
    const out = try gpa.alloc(u8, total);
    errdefer gpa.free(out);
    @memcpy(out[0..@sizeOf(Header)], std.mem.asBytes(&header));
    @memcpy(out[@sizeOf(Header)..][0 .. entries.len * @sizeOf(Entry)], std.mem.sliceAsBytes(entries));
    const crc = format.crc32c(out[0 .. total - trailer_len]);
    std.mem.writeInt(u32, out[total - trailer_len ..][0..trailer_len], crc, .little);
    return out;
}

/// Writes `entries` as `dir/<name>` through `createFileAtomic` + `link`
/// (never a torn table under its final name) and returns the file's
/// length — the value `BASE_ECO.zent_len` records.
pub fn write(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, name: []const u8, entries: []const Entry, upstream_zip_blake3: [32]u8) !u32 {
    const bytes = try encode(gpa, entries, upstream_zip_blake3);
    defer gpa.free(bytes);
    var atomic = try dir.createFileAtomic(io, name, .{ .replace = true });
    defer atomic.deinit(io);
    try atomic.file.writePositionalAll(io, bytes, 0);
    try atomic.file.sync(io);
    try atomic.link(io);
    return @intCast(bytes.len);
}

pub const Parsed = struct {
    header: Header,
    /// Aliases the input bytes.
    entries: []const Entry,
};

/// Validates and views `bytes` as a `.zent` file: magic/major, header
/// length, byte order, hash algorithm, exact length, the CRC-32C trailer,
/// and the sorted-unique invariant every consumer relies on. `bytes` must
/// be `Entry`-aligned (8 bytes: `readFileAllocOptions` with `.of(Entry)`)
/// so the rows can be viewed in place.
pub fn parse(bytes: []align(@alignOf(Entry)) const u8) Error!Parsed {
    if (bytes.len < @sizeOf(Header) + trailer_len) return error.CorruptZent;
    const header = std.mem.bytesToValue(Header, bytes[0..@sizeOf(Header)]);
    if (!std.mem.eql(u8, header.magic[0..3], "Z2E") or header.magic[3] != format.format_major) return error.CorruptZent;
    if (header.header_len != @sizeOf(Header)) return error.CorruptZent;
    if (header.byte_order != format.byte_order_marker) return error.CorruptZent;
    if (header.hash_algo != format.hash_algo_xxhash3_64) return error.CorruptZent;
    const rows_len = @as(usize, header.entry_count) * @sizeOf(Entry);
    if (bytes.len != @sizeOf(Header) + rows_len + trailer_len) return error.CorruptZent;
    const crc = std.mem.readInt(u32, bytes[bytes.len - trailer_len ..][0..trailer_len], .little);
    if (!format.verifyCrc32c(bytes[0 .. bytes.len - trailer_len], crc)) return error.CorruptZent;
    const entries = format.sliceAt(Entry, bytes, @sizeOf(Header), header.entry_count) catch return error.CorruptZent;
    for (entries[1..], entries[0..entries.len -| 1]) |b, a| {
        if (a.id_hash >= b.id_hash) return error.CorruptZent;
    }
    return .{ .header = header, .entries = entries };
}

/// `diff`'s answer. `changed`/`added` index the *new* table; `removed`
/// holds the ids (hashes) only the previous table had.
pub const Diff = struct {
    changed: []const u32,
    added: []const u32,
    removed: []const u64,

    pub fn touched(self: Diff) usize {
        return self.changed.len + self.added.len + self.removed.len;
    }
};

/// Merge-joins two sorted tables (design.md §8.7 level 2: "diff it against
/// the cached previous zip's central directory by (name, crc32,
/// uncompressed size)"). `gpa` owns the three result slices.
pub fn diff(gpa: std.mem.Allocator, prev: []const Entry, new: []const Entry) !Diff {
    var changed: std.ArrayList(u32) = .empty;
    errdefer changed.deinit(gpa);
    var added: std.ArrayList(u32) = .empty;
    errdefer added.deinit(gpa);
    var removed: std.ArrayList(u64) = .empty;
    errdefer removed.deinit(gpa);

    var i: usize = 0;
    var j: usize = 0;
    while (i < prev.len or j < new.len) {
        if (j == new.len or (i < prev.len and prev[i].id_hash < new[j].id_hash)) {
            try removed.append(gpa, prev[i].id_hash);
            i += 1;
        } else if (i == prev.len or new[j].id_hash < prev[i].id_hash) {
            try added.append(gpa, @intCast(j));
            j += 1;
        } else {
            if (prev[i].crc32 != new[j].crc32 or prev[i].size != new[j].size) try changed.append(gpa, @intCast(j));
            i += 1;
            j += 1;
        }
    }
    return .{
        .changed = try changed.toOwnedSlice(gpa),
        .added = try added.toOwnedSlice(gpa),
        .removed = try removed.toOwnedSlice(gpa),
    };
}

/// Whether `hash` is in `sorted` (ascending, as `diff` returns and
/// `update.zig` keeps its drop set).
pub fn containsHash(sorted: []const u64, hash: u64) bool {
    return std.sort.binarySearch(u64, sorted, hash, struct {
        fn cmp(h: u64, item: u64) std.math.Order {
            return std.math.order(h, item);
        }
    }.cmp) != null;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn fakeListed(gpa: std.mem.Allocator, specs: []const struct { name: []const u8, crc: u32, size: u32 }) ![]zipcd.Entry {
    const out = try gpa.alloc(zipcd.Entry, specs.len);
    for (specs, out, 0..) |s, *e, i| {
        e.* = .{ .name = s.name, .raw = .{
            .version_needed_to_extract = 20,
            .flags = @bitCast(@as(u16, 0)),
            .compression_method = .store,
            .last_modification_time = 0,
            .last_modification_date = 0,
            .header_zip_offset = 0,
            .crc32 = s.crc,
            .filename_len = @intCast(s.name.len),
            .compressed_size = s.size,
            .uncompressed_size = s.size,
            .file_offset = i * 100,
        } };
    }
    return out;
}

test "advisoryIdOf strips .json and any directory part" {
    try testing.expectEqualStrings("DSA-1234-1", advisoryIdOf("DSA-1234-1.json"));
    try testing.expectEqualStrings("GHSA-x", advisoryIdOf("sub/GHSA-x.json"));
    try testing.expectEqualStrings("README", advisoryIdOf("README"));
}

test "build sorts by id hash, keeps the listing order map, encode/parse round-trips with the CRC trailer" {
    const gpa = testing.allocator;
    const listed = try fakeListed(gpa, &.{
        .{ .name = "CVE-2024-0002.json", .crc = 2, .size = 20 },
        .{ .name = "CVE-2024-0001.json", .crc = 1, .size = 10 },
        .{ .name = "CVE-2024-0003.json", .crc = 3, .size = 30 },
    });
    defer gpa.free(listed);
    const table = try build(gpa, listed);
    defer gpa.free(table.entries);
    defer gpa.free(table.order);
    try testing.expectEqual(@as(usize, 3), table.entries.len);
    for (table.entries[1..], table.entries[0..2]) |b, a| try testing.expect(a.id_hash < b.id_hash);
    for (table.entries, table.order) |e, o| {
        try testing.expectEqual(idHash(advisoryIdOf(listed[o].name)), e.id_hash);
        try testing.expectEqual(listed[o].raw.crc32, e.crc32);
        try testing.expectEqual(listed[o].raw.file_offset, e.local_header_offset);
    }

    const blake = [_]u8{0xAB} ** 32;
    const bytes = try encode(gpa, table.entries, blake);
    defer gpa.free(bytes);
    try testing.expectEqual(@sizeOf(Header) + 3 * @sizeOf(Entry) + trailer_len, bytes.len);
    const aligned = try gpa.alignedAlloc(u8, .of(Entry), bytes.len);
    defer gpa.free(aligned);
    @memcpy(aligned, bytes);
    const parsed = try parse(aligned);
    try testing.expectEqual(@as(u32, 3), parsed.header.entry_count);
    try testing.expectEqualSlices(u8, &blake, &parsed.header.upstream_zip_blake3);
    try testing.expectEqualSlices(Entry, table.entries, parsed.entries);

    // A flipped byte in a row is caught by the trailer; a truncated file
    // by the length check.
    aligned[@sizeOf(Header) + 9] ^= 0x01;
    try testing.expectError(error.CorruptZent, parse(aligned));
    aligned[@sizeOf(Header) + 9] ^= 0x01;
    try testing.expectError(error.CorruptZent, parse(aligned[0 .. aligned.len - 1]));
}

test "build rejects two entries with the same id hash" {
    const gpa = testing.allocator;
    const listed = try fakeListed(gpa, &.{
        .{ .name = "CVE-1.json", .crc = 1, .size = 1 },
        .{ .name = "CVE-1.json", .crc = 2, .size = 2 },
    });
    defer gpa.free(listed);
    try testing.expectError(error.DuplicateIdHash, build(gpa, listed));
}

test "diff: changed by crc or size, added, removed; identical tables diff to nothing" {
    const gpa = testing.allocator;
    const prev_listed = try fakeListed(gpa, &.{
        .{ .name = "A.json", .crc = 1, .size = 10 },
        .{ .name = "B.json", .crc = 2, .size = 20 },
        .{ .name = "C.json", .crc = 3, .size = 30 },
        .{ .name = "D.json", .crc = 4, .size = 40 },
    });
    defer gpa.free(prev_listed);
    const new_listed = try fakeListed(gpa, &.{
        .{ .name = "A.json", .crc = 1, .size = 10 }, // same
        .{ .name = "B.json", .crc = 9, .size = 20 }, // crc changed
        .{ .name = "C.json", .crc = 3, .size = 31 }, // size changed
        .{ .name = "E.json", .crc = 5, .size = 50 }, // added; D removed
    });
    defer gpa.free(new_listed);
    const prev = try build(gpa, prev_listed);
    defer gpa.free(prev.entries);
    defer gpa.free(prev.order);
    const new = try build(gpa, new_listed);
    defer gpa.free(new.entries);
    defer gpa.free(new.order);

    const d = try diff(gpa, prev.entries, new.entries);
    defer gpa.free(d.changed);
    defer gpa.free(d.added);
    defer gpa.free(d.removed);
    try testing.expectEqual(@as(usize, 2), d.changed.len);
    try testing.expectEqual(@as(usize, 1), d.added.len);
    try testing.expectEqual(@as(usize, 1), d.removed.len);
    try testing.expectEqual(@as(usize, 4), d.touched());
    var saw_b = false;
    var saw_c = false;
    for (d.changed) |k| {
        const name = new_listed[new.order[k]].name;
        if (std.mem.eql(u8, name, "B.json")) saw_b = true;
        if (std.mem.eql(u8, name, "C.json")) saw_c = true;
    }
    try testing.expect(saw_b and saw_c);
    try testing.expectEqualStrings("E.json", new_listed[new.order[d.added[0]]].name);
    try testing.expectEqual(idHash("D"), d.removed[0]);
    try testing.expect(containsHash(d.removed, idHash("D")));
    try testing.expect(!containsHash(d.removed, idHash("A")));

    const same = try diff(gpa, prev.entries, prev.entries);
    defer gpa.free(same.changed);
    defer gpa.free(same.added);
    defer gpa.free(same.removed);
    try testing.expectEqual(@as(usize, 0), same.touched());

    const from_empty = try diff(gpa, &.{}, new.entries);
    defer gpa.free(from_empty.changed);
    defer gpa.free(from_empty.added);
    defer gpa.free(from_empty.removed);
    try testing.expectEqual(@as(usize, 4), from_empty.added.len);
}

test "write then read back through a directory" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const listed = try fakeListed(gpa, &.{.{ .name = "X.json", .crc = 7, .size = 70 }});
    defer gpa.free(listed);
    const table = try build(gpa, listed);
    defer gpa.free(table.entries);
    defer gpa.free(table.order);
    const len = try write(gpa, io, tmp.dir, file_name, table.entries, [_]u8{1} ** 32);
    const bytes = try tmp.dir.readFileAllocOptions(io, file_name, gpa, .unlimited, .of(Entry), null);
    defer gpa.free(bytes);
    try testing.expectEqual(@as(usize, len), bytes.len);
    const parsed = try parse(bytes);
    try testing.expectEqual(idHash("X"), parsed.entries[0].id_hash);
}

test "addSubBucket/hintRulesOutRange/subBucketsOf/mergeSubBucketHints: overflow past 4 distinct, empty slots are harmless, exact lookups" {
    var hints: SubBuckets = sub_buckets_empty;
    addSubBucket(&hints, 10);
    addSubBucket(&hints, 20);
    addSubBucket(&hints, 10); // duplicate: no-op
    try testing.expectEqualSlices(u16, &.{ 10, 20, sub_bucket_empty, sub_bucket_empty }, &hints);
    try testing.expect(!isOverflow(hints));
    try testing.expect(hintRulesOutRange(hints, 100, 200));
    try testing.expect(!hintRulesOutRange(hints, 0, 15));
    try testing.expect(!hintRulesOutRange(hints, 20, 20));

    addSubBucket(&hints, 30);
    addSubBucket(&hints, 40);
    try testing.expect(!isOverflow(hints)); // exactly 4 distinct: still precise
    try testing.expect(hintRulesOutRange(hints, 50, 60));
    addSubBucket(&hints, 50); // a 5th distinct value: overflow
    try testing.expect(isOverflow(hints));
    try testing.expect(!hintRulesOutRange(hints, 900, 1023)); // overflow never rules anything out
    addSubBucket(&hints, 60); // still overflowed: idempotent
    try testing.expect(isOverflow(hints));

    const gpa = testing.allocator;
    const listed = try fakeListed(gpa, &.{
        .{ .name = "A.json", .crc = 1, .size = 10 },
        .{ .name = "B.json", .crc = 2, .size = 20 },
    });
    defer gpa.free(listed);
    const table = try build(gpa, listed);
    defer gpa.free(table.entries);
    defer gpa.free(table.order);
    const sorted = try gpa.dupe(Entry, table.entries);
    defer gpa.free(sorted);
    for (sorted) |*e| if (e.id_hash == idHash("A")) {
        e.sub_buckets = sub_buckets_empty; // a fresh accumulation always starts empty, never overflow
        addSubBucket(&e.sub_buckets, 5);
    };
    try testing.expectEqualSlices(u16, &.{ 5, sub_bucket_empty, sub_bucket_empty, sub_bucket_empty }, &subBucketsOf(sorted, idHash("A")));
    try testing.expectEqual(sub_buckets_overflow, subBucketsOf(sorted, idHash("A") +% 1)); // not in the table at all

    // mergeSubBucketHints: fresh wins, then the previous table, then overflow.
    const entries = try gpa.dupe(Entry, table.entries);
    defer gpa.free(entries);
    var fresh: std.AutoHashMap(u64, SubBuckets) = .init(gpa);
    defer fresh.deinit();
    try fresh.put(idHash("B"), .{ 7, sub_bucket_empty, sub_bucket_empty, sub_bucket_empty });
    mergeSubBucketHints(entries, &fresh, sorted); // sorted has A's hint (5, ...), not B's
    for (entries) |e| {
        if (e.id_hash == idHash("A")) try testing.expectEqualSlices(u16, &.{ 5, sub_bucket_empty, sub_bucket_empty, sub_bucket_empty }, &e.sub_buckets);
        if (e.id_hash == idHash("B")) try testing.expectEqualSlices(u16, &.{ 7, sub_bucket_empty, sub_bucket_empty, sub_bucket_empty }, &e.sub_buckets);
    }
    // Neither fresh nor a previous table (empty slice): overflow, the safe default.
    const entries2 = try gpa.dupe(Entry, table.entries);
    defer gpa.free(entries2);
    var empty_fresh: std.AutoHashMap(u64, SubBuckets) = .init(gpa);
    defer empty_fresh.deinit();
    mergeSubBucketHints(entries2, &empty_fresh, &.{});
    for (entries2) |e| try testing.expect(isOverflow(e.sub_buckets));
}

test "Entry defaults to an overflow hint (unknown routing is always the safe default)" {
    const e: Entry = .{ .id_hash = 0, .crc32 = 0, .size = 0, .local_header_offset = 0 };
    try testing.expect(isOverflow(e.sub_buckets));
}
