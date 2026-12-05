//! `MANIFEST.swivym` read/validate/write (design.md §3.4).
//!
//! `parse` operates on a plain `[]const u8` — in production that slice is
//! `reader.zig`'s `mmap.memory` (the whole manifest file, mapped read-only
//! and kept alive for as long as the `Manifest` it returns is used), but
//! nothing here requires an mmap: any owned buffer works too, which is what
//! lets `parse`/`encode` round-trip in an ordinary offline unit test below
//! and lets `testutil.zig`'s fixture builder use `encode` directly.
//!
//! `encode` is the "thin write path... used by the builder" design.md's
//! module table describes: it takes already-finalised rows (name/shard
//! offsets already resolved against a caller-built STRINGS blob) and lays
//! them out at the fixed table order design.md §3.4 specifies, computing
//! `header_crc32c` and the trailing whole-manifest-body BLAKE3. Phase 4's
//! `publish.zig` (not this wave) is expected to be `encode`'s only
//! production caller; `testutil.zig`'s fixture builder is its other one.

const std = @import("std");
const format = @import("format.zig");

/// Parsed, bounds-checked view over one `MANIFEST.swivym`'s bytes. Every slice
/// here aliases `bytes` (the caller's buffer/mapping) — nothing is copied.
pub const Manifest = struct {
    header: format.ManifestHeader,
    base_ecos: []const format.BaseEcoRow,
    ecos: []const format.EcoRow,
    shards: []const format.ShardRow,
    strings: []const u8,

    /// Reads a `u16`-length-prefixed STRINGS entry at `off` (design.md
    /// §3.4's `name_off`/`upstream_url_off`/etc. fields). Callers check
    /// `format.absent_offset` themselves first, same convention as
    /// `format.readString16`.
    pub fn name(self: Manifest, off: u32) format.Error![]const u8 {
        return format.readString16(self.strings, off);
    }
};

/// Parses and validates `bytes` as a complete `MANIFEST.swivym`: header magic/
/// major/`header_len`/`byte_order`, `header_crc32c` over `[0, 124)`, every
/// table in bounds, and the trailing 32-byte BLAKE3-256 self-check over
/// `[0, len-32)` (design.md §3.4's "Trailer"). This trailer is a
/// self-contained integrity check independent of `CURRENT` — useful to
/// `db verify` and to this function itself — distinct from
/// `CURRENT.manifest_blake3`, which `reader.zig` separately checks against
/// the *whole* file (header through trailer inclusive) once it has read a
/// `CURRENT` record to compare against.
pub fn parse(bytes: []const u8) format.Error!Manifest {
    if (bytes.len < @sizeOf(format.ManifestHeader)) return error.CorruptShard;
    const header = (try format.sliceAt(format.ManifestHeader, bytes, 0, 1))[0];

    if (!std.mem.eql(u8, header.magic[0..3], "Z2M") or header.magic[3] != format.format_major) {
        return error.CorruptShard;
    }
    if (header.header_len != @sizeOf(format.ManifestHeader)) return error.CorruptShard;
    if (header.byte_order != format.byte_order_marker) return error.CorruptShard;
    if (!format.verifyCrc32c(bytes[0..124], header.header_crc32c)) return error.CorruptShard;

    const base_eco_off = std.math.cast(usize, header.base_eco_table_off) orelse return error.CorruptShard;
    const base_ecos = try format.sliceAt(format.BaseEcoRow, bytes, base_eco_off, header.base_eco_count);

    const eco_off = std.math.cast(usize, header.eco_table_off) orelse return error.CorruptShard;
    const ecos = try format.sliceAt(format.EcoRow, bytes, eco_off, header.eco_count);

    const shard_off = std.math.cast(usize, header.shard_table_off) orelse return error.CorruptShard;
    const shards = try format.sliceAt(format.ShardRow, bytes, shard_off, header.shard_count);

    const str_off = std.math.cast(usize, header.string_blob_off) orelse return error.CorruptShard;
    const str_len = std.math.cast(usize, header.string_blob_len) orelse return error.CorruptShard;
    const str_end = std.math.add(usize, str_off, str_len) catch return error.CorruptShard;
    if (str_end > bytes.len) return error.CorruptShard;
    const strings = bytes[str_off..str_end];

    // Trailer: exactly 32 bytes must follow the STRINGS blob, nothing more.
    if (bytes.len != str_end + 32) return error.CorruptShard;
    const trailer_off = str_end;
    var expected: [32]u8 = undefined;
    @memcpy(&expected, bytes[trailer_off..][0..32]);
    if (!format.verifyBlake3(bytes[0..trailer_off], expected)) return error.CorruptShard;

    return .{ .header = header, .base_ecos = base_ecos, .ecos = ecos, .shards = shards, .strings = strings };
}

/// Inputs to `encode`: every row already has its `name_off`/etc. STRINGS
/// offsets resolved against `strings` (the caller built both together).
pub const EncodeInput = struct {
    generation: u64,
    previous_generation: u64 = 0,
    built_unix_ns: u64 = 0,
    hash_algo: u32 = format.hash_algo_xxhash3_64,
    name_norm_version: u32,
    encoders_version: u32,
    swivy_version: u32 = 0,
    sub_bucket_bits: u16 = format.sub_bucket_bits,
    total_advisories: u64 = 0,
    total_packages: u64 = 0,
    total_ranges: u64 = 0,
    base_ecos: []const format.BaseEcoRow,
    ecos: []const format.EcoRow,
    shards: []const format.ShardRow,
    strings: []const u8,
};

/// Serialises `input` into a complete `MANIFEST.swivym` byte buffer (header +
/// BASE_ECO + ECO + SHARD + STRINGS + 32-byte trailer), `gpa`-owned. The
/// table order and offsets are exactly design.md §3.4's.
pub fn encode(gpa: std.mem.Allocator, input: EncodeInput) ![]u8 {
    const base_eco_count = std.math.cast(u16, input.base_ecos.len) orelse return error.TooManyBaseEcosystems;
    const eco_count = std.math.cast(u16, input.ecos.len) orelse return error.TooManyEcosystems;
    const shard_count = std.math.cast(u32, input.shards.len) orelse return error.TooManyShards;

    const header_len: u64 = @sizeOf(format.ManifestHeader);
    const base_eco_table_off = header_len;
    const eco_table_off = base_eco_table_off + @as(u64, input.base_ecos.len) * @sizeOf(format.BaseEcoRow);
    const shard_table_off = eco_table_off + @as(u64, input.ecos.len) * @sizeOf(format.EcoRow);
    const string_blob_off = shard_table_off + @as(u64, input.shards.len) * @sizeOf(format.ShardRow);

    var header = format.ManifestHeader{
        .magic = format.magic_manifest,
        .format_minor = format.format_minor,
        .header_len = @intCast(header_len),
        .generation = input.generation,
        .previous_generation = input.previous_generation,
        .built_unix_ns = input.built_unix_ns,
        .hash_algo = input.hash_algo,
        .name_norm_version = input.name_norm_version,
        .encoders_version = input.encoders_version,
        .swivy_version = input.swivy_version,
        .base_eco_count = base_eco_count,
        .eco_count = eco_count,
        .shard_count = shard_count,
        .base_eco_table_off = base_eco_table_off,
        .eco_table_off = eco_table_off,
        .shard_table_off = shard_table_off,
        .string_blob_off = string_blob_off,
        .string_blob_len = input.strings.len,
        .total_advisories = input.total_advisories,
        .total_packages = input.total_packages,
        .total_ranges = input.total_ranges,
        .byte_order = format.byte_order_marker,
        .sub_bucket_bits = input.sub_bucket_bits,
        .header_crc32c = 0,
    };
    header.header_crc32c = format.crc32c(std.mem.asBytes(&header)[0..124]);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, std.mem.asBytes(&header));
    try out.appendSlice(gpa, std.mem.sliceAsBytes(input.base_ecos));
    try out.appendSlice(gpa, std.mem.sliceAsBytes(input.ecos));
    try out.appendSlice(gpa, std.mem.sliceAsBytes(input.shards));
    try out.appendSlice(gpa, input.strings);

    const trailer = format.blake3(out.items);
    try out.appendSlice(gpa, &trailer);

    return out.toOwnedSlice(gpa);
}

/// Re-encodes an already parsed manifest with `base_ecos` in place of its
/// BASE_ECO table (same row count and order, same ECO/SHARD tables, same
/// STRINGS blob and header fields). `update.zig` uses this to stamp
/// `BaseEcoRow.zent_len` (format minor 1) onto the bytes
/// `publish.buildManifestBytes` assembled, which knows nothing about
/// central-directory tables; every other field, including the trailer,
/// is recomputed by `encode`.
pub fn reencode(gpa: std.mem.Allocator, m: Manifest, base_ecos: []const format.BaseEcoRow) ![]u8 {
    if (base_ecos.len != m.base_ecos.len) return error.BaseEcoCountMismatch;
    return encode(gpa, .{
        .generation = m.header.generation,
        .previous_generation = m.header.previous_generation,
        .built_unix_ns = m.header.built_unix_ns,
        .hash_algo = m.header.hash_algo,
        .name_norm_version = m.header.name_norm_version,
        .encoders_version = m.header.encoders_version,
        .swivy_version = m.header.swivy_version,
        .sub_bucket_bits = m.header.sub_bucket_bits,
        .total_advisories = m.header.total_advisories,
        .total_packages = m.header.total_packages,
        .total_ranges = m.header.total_ranges,
        .base_ecos = base_ecos,
        .ecos = m.ecos,
        .shards = m.shards,
        .strings = m.strings,
    });
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

test "reencode: replaces the BASE_ECO rows and nothing else" {
    const gpa = testing.allocator;
    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(gpa);
    try strings.appendSlice(gpa, &[_]u8{ 6, 0 } ++ "Debian");
    const base_ecos = [_]format.BaseEcoRow{.{
        .base_eco_id = 0,
        .default_scheme = 2,
        .name_norm = 0,
        .status = 0,
        .upstream_last_modified_unix = 0,
        .upstream_zip_len = 0,
        .built_generation = 7,
        .built_unix_ns = 0,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
        .name_off = 0,
        .shard_first = 0,
        .shard_count = 0,
        .eco_first = 0,
        .eco_count = 0,
        .upstream_url_off = format.absent_offset,
        .upstream_etag_off = format.absent_offset,
        .zip_entry_count = 3,
        .advisory_count = 0,
        .package_count = 0,
        .range_count = 0,
        .dropped_git_ranges = 0,
        .raw_fallback_rows = 0,
    }};
    const bytes = try encode(gpa, .{
        .generation = 7,
        .previous_generation = 6,
        .built_unix_ns = 123,
        .name_norm_version = 1,
        .encoders_version = 3,
        .base_ecos = &base_ecos,
        .ecos = &.{},
        .shards = &.{},
        .strings = strings.items,
    });
    defer gpa.free(bytes);
    const parsed = try parse(bytes);
    try testing.expectEqual(@as(u32, 0), parsed.base_ecos[0].zent_len);

    var rows = [_]format.BaseEcoRow{parsed.base_ecos[0]};
    rows[0].zent_len = 4096;
    const again = try reencode(gpa, parsed, &rows);
    defer gpa.free(again);
    const parsed2 = try parse(again);
    try testing.expectEqual(@as(u32, 4096), parsed2.base_ecos[0].zent_len);
    try testing.expectEqual(@as(u64, 7), parsed2.header.generation);
    try testing.expectEqual(@as(u64, 6), parsed2.header.previous_generation);
    try testing.expectEqual(@as(u64, 123), parsed2.header.built_unix_ns);
    try testing.expectEqualStrings("Debian", try parsed2.name(parsed2.base_ecos[0].name_off));
    try testing.expectEqual(bytes.len, again.len);
    try testing.expectError(error.BaseEcoCountMismatch, reencode(gpa, parsed, &.{}));
}

test "encode then parse round-trips a small manifest" {
    const gpa = testing.allocator;

    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(gpa);
    const name_off: u32 = @intCast(strings.items.len);
    {
        var len_bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_bytes, 6, .little);
        try strings.appendSlice(gpa, &len_bytes);
        try strings.appendSlice(gpa, "Debian");
    }
    const eco_name_off: u32 = @intCast(strings.items.len);
    {
        var len_bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_bytes, 9, .little);
        try strings.appendSlice(gpa, &len_bytes);
        try strings.appendSlice(gpa, "Debian:12");
    }

    const base_ecos = [_]format.BaseEcoRow{.{
        .base_eco_id = 0,
        .default_scheme = 2, // dpkg
        .name_norm = 0,
        .status = 0,
        .upstream_last_modified_unix = 0,
        .upstream_zip_len = 0,
        .built_generation = 1,
        .built_unix_ns = 0,
        .upstream_zip_blake3 = [_]u8{0} ** 32,
        .name_off = name_off,
        .shard_first = 0,
        .shard_count = 1,
        .eco_first = 0,
        .eco_count = 1,
        .upstream_url_off = format.absent_offset,
        .upstream_etag_off = format.absent_offset,
        .zip_entry_count = 0,
        .advisory_count = 1,
        .package_count = 1,
        .range_count = 1,
        .dropped_git_ranges = 0,
        .raw_fallback_rows = 0,
    }};
    const ecos = [_]format.EcoRow{.{ .eco_id = 0, .base_eco_id = 0, .scheme = 2, .name_off = eco_name_off, .advisory_count = 1 }};
    const shards = [_]format.ShardRow{.{
        .base_eco_id = 0,
        .shard_index = 0,
        .bucket_lo = 0,
        .bucket_hi = 1023,
        .file_len = 8192,
        .built_generation = 1,
        .body_blake3 = [_]u8{0xAB} ** 32,
        .package_count = 1,
        .range_count = 1,
        .advisory_count = 1,
        .hot_len = 100,
        .page_crc_crc32c = 0x1234,
    }};

    const bytes = try encode(gpa, .{
        .generation = 1,
        .name_norm_version = 1,
        .encoders_version = 1,
        .total_advisories = 1,
        .total_packages = 1,
        .total_ranges = 1,
        .base_ecos = &base_ecos,
        .ecos = &ecos,
        .shards = &shards,
        .strings = strings.items,
    });
    defer gpa.free(bytes);

    const parsed = try parse(bytes);
    try testing.expectEqual(@as(u64, 1), parsed.header.generation);
    try testing.expectEqual(@as(usize, 1), parsed.base_ecos.len);
    try testing.expectEqual(@as(usize, 1), parsed.ecos.len);
    try testing.expectEqual(@as(usize, 1), parsed.shards.len);
    try testing.expectEqualStrings("Debian", try parsed.name(parsed.base_ecos[0].name_off));
    try testing.expectEqualStrings("Debian:12", try parsed.name(parsed.ecos[0].name_off));
    try testing.expectEqual(@as(u64, 8192), parsed.shards[0].file_len);
}

test "parse: wrong magic is CorruptShard" {
    var bytes = [_]u8{0} ** (@sizeOf(format.ManifestHeader) + 32);
    try testing.expectError(error.CorruptShard, parse(&bytes));
}

test "parse: a hand-corrupted header CRC is caught" {
    const gpa = testing.allocator;
    const bytes = try encode(gpa, .{
        .generation = 1,
        .name_norm_version = 1,
        .encoders_version = 1,
        .base_ecos = &.{},
        .ecos = &.{},
        .shards = &.{},
        .strings = &.{},
    });
    defer gpa.free(bytes);

    const corrupted = try gpa.dupe(u8, bytes);
    defer gpa.free(corrupted);
    corrupted[8] ^= 0xFF; // inside `generation`, covered by header_crc32c
    try testing.expectError(error.CorruptShard, parse(corrupted));
}

test "parse: a corrupted trailer BLAKE3 is caught" {
    const gpa = testing.allocator;
    const bytes = try encode(gpa, .{
        .generation = 1,
        .name_norm_version = 1,
        .encoders_version = 1,
        .base_ecos = &.{},
        .ecos = &.{},
        .shards = &.{},
        .strings = "hello",
    });
    defer gpa.free(bytes);

    const corrupted = try gpa.dupe(u8, bytes);
    defer gpa.free(corrupted);
    // Flip a byte inside the STRINGS blob (before the trailer): the
    // trailer's own BLAKE3 must then fail to match.
    corrupted[corrupted.len - 32 - 1] ^= 0xFF;
    try testing.expectError(error.CorruptShard, parse(corrupted));
}

test "parse: an out-of-bounds table offset is CorruptShard, not a fault" {
    const gpa = testing.allocator;
    const base_ecos = [_]format.BaseEcoRow{undefined};
    const bytes = try encode(gpa, .{
        .generation = 1,
        .name_norm_version = 1,
        .encoders_version = 1,
        .base_ecos = &base_ecos,
        .ecos = &.{},
        .shards = &.{},
        .strings = &.{},
    });
    defer gpa.free(bytes);

    // Truncate the buffer so the BASE_ECO table (declared as 1 row) no
    // longer fits.
    const truncated = bytes[0 .. bytes.len - @sizeOf(format.BaseEcoRow) - 32];
    // header_crc32c/trailer no longer match either way, but the table
    // bounds check must fire first with CorruptShard, never a fault.
    try testing.expectError(error.CorruptShard, parse(truncated));
}
