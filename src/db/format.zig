//! On-disk byte layout for Strata, the swivy local vulnerability database
//! (design.md §3). This file owns every extern row struct, the magic
//! bytes and format-identity constants, CRC-32C/BLAKE3 checksum helpers,
//! and the bounds-checked section accessors that `reader.zig`/`match.zig`
//! (Phase 3) and `shard_writer.zig`/`manifest.zig` (Phase 4) build on.
//!
//! Every accessor here operates on a plain `[]const u8` — no mmap is
//! needed to exercise it, so its tests are ordinary offline unit tests
//! (design.md §11 item 1). An accessor never `@alignCast`-faults or
//! reads out of bounds: any violation of a section's declared bounds or
//! a row's required alignment yields `error.CorruptShard` (design.md
//! §3.2), because the bytes it reads may come from a corrupted file or a
//! hostile mapping, never from a value this process itself constructed.
//!
//! Byte layout note (see the report for the one deliberate exception):
//! every row struct below reproduces its design.md table with Zig's
//! *default* `extern struct` field layout (each field at its own natural
//! alignment, no explicit `align()`), because every table in §3.4/§3.5
//! was authored offset-by-offset to already be naturally aligned — this
//! is verified for every field with an `@offsetOf` assertion below, so any
//! future edit that breaks that (here or in design.md) fails `zig build
//! test` immediately rather than silently drifting. The one struct where
//! natural layout does **not** reproduce the table — `Current`, whose
//! `generation: u64` sits at byte offset 4, four bytes short of `u64`'s
//! natural 8-byte alignment — needs one explicit `align(4)` override,
//! called out at its definition below.

const std = @import("std");
const scheme_mod = @import("version/scheme.zig");

/// Every accessor in this file returns this error (never a fault) on any
/// out-of-range offset/count, misaligned pointer, or malformed length
/// prefix. Higher layers (`reader.zig`) turn it into "this base ecosystem
/// falls back online" (FR-014); nothing in this file ever `unreachable`s
/// or `@panic`s on file-provided bytes.
pub const Error = error{CorruptShard};

// ---------------------------------------------------------------------
// Format identity (design.md §3.2, §3.7)
// ---------------------------------------------------------------------

/// The only format major this build reads or writes. A mismatch (or a
/// big-endian host, see `byte_order_marker`) means "no database" plus an
/// automatic rebuild hint — never an attempt to interpret the bytes.
pub const format_major: u8 = 0x01;

/// Additive-only format minor. Bumped when a shard/manifest gains a new
/// section or reserved field without changing any existing byte's
/// meaning.
///
/// 1 (spec 008 T004): `BaseEcoRow.zent_len` (formerly `reserved1`, always
/// zero) references the base ecosystem's central-directory table
/// `<slug>/entries.zent` (`zent.zig`, design.md §8.7 level 2) so the next
/// `db update` can diff zip entries instead of re-parsing every one. A
/// minor-0 manifest reads as "no table" (zero) and is otherwise identical.
///
/// 2 (spec 008 F002): `zent.Entry` grows from 24 to 32 bytes, adding a
/// per-advisory sub-bucket routing hint (`zent.zig`'s doc comment) so an
/// incremental update can skip *reading* a shard it can prove a dropped or
/// changed advisory's rows never reached, instead of scanning every shard
/// the rebuild didn't already cover. This is a `.zent`-only change: it does
/// not touch `ManifestHeader`/`ShardHeader` layout or the encoding-identity
/// triple (`hash_algo`/`name_norm_version`/`encoders_version`), so it never
/// affects shard carry-forward eligibility (design.md §7.2) — only whether
/// an old `.zent` file's *length* still matches its own `entry_count`,
/// which a minor-1 (24-byte-entry) table now fails, exactly like any other
/// stale/corrupt table (`zent.parse`'s existing `error.CorruptZent`),
/// falling back to a full parse for that one ecosystem on the first update
/// after upgrading — a one-time cost, not a correctness issue.
pub const format_minor: u16 = 0x0002;

/// Stored in every manifest and shard header (`byte_order` field). A
/// little-endian host reading a file written by a big-endian one (or vice
/// versa) sees a value other than this and refuses the file outright
/// rather than byte-swapping (design.md §3.2).
pub const byte_order_marker: u16 = 0x0102;

/// Default `MANIFEST.sub_bucket_bits` / `ShardHeader.sub_bucket_bits`:
/// the routing hash's top 10 bits select one of 1024 sub-buckets
/// (design.md §4.1).
pub const sub_bucket_bits: u16 = 10;

/// `XxHash3-64` with `hash_algo = 1` is the only routing hash this format
/// defines today (design.md §3.4 `MANIFEST.hash_algo`).
pub const hash_algo_xxhash3_64: u32 = 1;
/// The fixed seed `names.zig`/`match.zig` pass to `std.hash.XxHash3.hash`
/// when `hash_algo == hash_algo_xxhash3_64` (design.md §4.1).
pub const hash_seed: u64 = 0x5A32_0001;

/// The name-normalisation and version-encoder ruleset this build of swivy
/// produces, the other two legs of the "encoding identity triple"
/// (design.md §3.2, alongside `hash_algo_xxhash3_64` above). Every shard
/// `shard_writer.zig` writes stamps these into its header, and
/// `update.zig`'s carry-forward gate (design.md §7.2: "the previous
/// shard's header is read and its ... must equal the running builder's;
/// otherwise carry-forward is refused and the ecosystem is rebuilt")
/// compares a previous generation's manifest against these same constants
/// before reusing (hard-linking) any of its shards. Bumping either forces
/// a full rebuild of every base ecosystem.
pub const current_name_norm_version: u32 = 1;
/// 2 (spec 007 T005): Go `SEMVER` ranges are encoded with the `gomod`
/// scheme instead of strict `semver` (`partition.zig`), so a database
/// built by an encoders_version-1 swivy is rebuilt rather than carried forward.
/// 3 (same wave): the range sweep keeps OSV's `introduced: "0"` sentinel
/// ahead of a fix that is a pre-release of 0.0.0 (`stableSortEvents`),
/// which changes the rows every Go pseudo-version fix produces.
pub const current_encoders_version: u32 = 3;

/// `[4]u8` magic + `format_major` fields (offset 0 of every top-level
/// file) are four bytes: three ASCII magic bytes followed by
/// `format_major`, so a major-version bump is visible in the same
/// comparison as the magic itself.
pub fn magic(comptime three: *const [3]u8) [4]u8 {
    return three.* ++ [1]u8{format_major};
}

pub const magic_current = magic("Z2C");
pub const magic_manifest = magic("Z2M");
pub const magic_shard = magic("Z2S");
/// `entries.zent` central-directory table (`zent.zig`, format minor 1).
pub const magic_zent = magic("Z2E");

/// Sentinel for every optional `u32` offset field: "this value is absent"
/// (design.md §3.2). Callers check for this *before* calling a byte
/// accessor with the offset — it is not itself a corruption signal.
pub const absent_offset: u32 = 0xFFFF_FFFF;

// ---------------------------------------------------------------------
// §3.3 CURRENT (64 bytes)
// ---------------------------------------------------------------------

/// The 64-byte pointer record at `$db_dir/CURRENT` (design.md §3.3). Its
/// size is chosen so one `pread` is atomic with respect to the single
/// `rename(2)` that ever replaces it (design.md §7.3 P3): a reader always
/// sees the whole old record or the whole new one, never a mix.
///
/// `generation`'s offset (4) is 4 bytes short of `u64`'s natural 8-byte
/// alignment, so it carries an explicit `align(4)` — the one field in
/// this whole file that needs one; see the file-level doc comment.
pub const Current = extern struct {
    /// `magic_current`: `"Z2C"` + `format_major`.
    magic: [4]u8,
    /// Generation sequence number; the directory is `gen-%016x`.
    generation: u64 align(4),
    reserved0: [4]u8 = [_]u8{0} ** 4,
    /// BLAKE3-256 of the whole `MANIFEST.swivym` this record points at.
    manifest_blake3: [32]u8,
    /// `MANIFEST.swivym`'s length; cross-checked with `fstat` at open.
    manifest_len: u64,
    reserved1: [4]u8 = [_]u8{0} ** 4,
    /// CRC-32C over bytes `[0, 60)`.
    crc32c: u32,
};

comptime {
    std.debug.assert(@sizeOf(Current) == 64);
    std.debug.assert(@offsetOf(Current, "magic") == 0);
    std.debug.assert(@offsetOf(Current, "generation") == 4);
    std.debug.assert(@offsetOf(Current, "reserved0") == 12);
    std.debug.assert(@offsetOf(Current, "manifest_blake3") == 16);
    std.debug.assert(@offsetOf(Current, "manifest_len") == 48);
    std.debug.assert(@offsetOf(Current, "reserved1") == 56);
    std.debug.assert(@offsetOf(Current, "crc32c") == 60);
}

/// Computes and stamps `record.crc32c` from every other field. Callers
/// building a `Current` to write call this last.
pub fn finishCurrent(record: *Current) void {
    record.crc32c = crc32c(std.mem.asBytes(record)[0..60]);
}

/// Verifies `record.magic`/`format_major` and `record.crc32c`. Does not
/// check `manifest_blake3`/`manifest_len` against an actual manifest —
/// that is `reader.zig`'s job once it has read one.
pub fn verifyCurrent(record: *const Current) Error!void {
    if (!std.mem.eql(u8, &record.magic, &magic_current)) return error.CorruptShard;
    if (!verifyCrc32c(std.mem.asBytes(record)[0..60], record.crc32c)) return error.CorruptShard;
}

// ---------------------------------------------------------------------
// §3.4 MANIFEST.swivym
// ---------------------------------------------------------------------

/// The 192-byte `MANIFEST.swivym` header (design.md §3.4).
pub const ManifestHeader = extern struct {
    /// `magic_manifest`: `"Z2M"` + `format_major`.
    magic: [4]u8,
    format_minor: u16,
    /// Always 192 (`@sizeOf(ManifestHeader)`).
    header_len: u16,
    generation: u64,
    /// 0 on the first build; drives GC and `db rollback`.
    previous_generation: u64,
    /// Publish time; also `previous_generation`'s supersession time.
    built_unix_ns: u64,
    /// `hash_algo_xxhash3_64` today.
    hash_algo: u32,
    name_norm_version: u32,
    encoders_version: u32,
    /// Packed semver of the builder; informational only.
    swivy_version: u32,
    base_eco_count: u16,
    /// Exact ecosystem strings (`"Debian:12"`, ...).
    eco_count: u16,
    shard_count: u32,
    base_eco_table_off: u64,
    eco_table_off: u64,
    shard_table_off: u64,
    string_blob_off: u64,
    string_blob_len: u64,
    total_advisories: u64,
    total_packages: u64,
    total_ranges: u64,
    /// `byte_order_marker`; a mismatch means a foreign-endian host.
    byte_order: u16,
    /// `sub_bucket_bits` this generation used (1024 sub-buckets at 10).
    sub_bucket_bits: u16,
    /// CRC-32C over bytes `[0, 124)`.
    header_crc32c: u32,
    reserved: [64]u8 = [_]u8{0} ** 64,
};

comptime {
    std.debug.assert(@sizeOf(ManifestHeader) == 192);
    std.debug.assert(@offsetOf(ManifestHeader, "magic") == 0);
    std.debug.assert(@offsetOf(ManifestHeader, "format_minor") == 4);
    std.debug.assert(@offsetOf(ManifestHeader, "header_len") == 6);
    std.debug.assert(@offsetOf(ManifestHeader, "generation") == 8);
    std.debug.assert(@offsetOf(ManifestHeader, "previous_generation") == 16);
    std.debug.assert(@offsetOf(ManifestHeader, "built_unix_ns") == 24);
    std.debug.assert(@offsetOf(ManifestHeader, "hash_algo") == 32);
    std.debug.assert(@offsetOf(ManifestHeader, "name_norm_version") == 36);
    std.debug.assert(@offsetOf(ManifestHeader, "encoders_version") == 40);
    std.debug.assert(@offsetOf(ManifestHeader, "swivy_version") == 44);
    std.debug.assert(@offsetOf(ManifestHeader, "base_eco_count") == 48);
    std.debug.assert(@offsetOf(ManifestHeader, "eco_count") == 50);
    std.debug.assert(@offsetOf(ManifestHeader, "shard_count") == 52);
    std.debug.assert(@offsetOf(ManifestHeader, "base_eco_table_off") == 56);
    std.debug.assert(@offsetOf(ManifestHeader, "eco_table_off") == 64);
    std.debug.assert(@offsetOf(ManifestHeader, "shard_table_off") == 72);
    std.debug.assert(@offsetOf(ManifestHeader, "string_blob_off") == 80);
    std.debug.assert(@offsetOf(ManifestHeader, "string_blob_len") == 88);
    std.debug.assert(@offsetOf(ManifestHeader, "total_advisories") == 96);
    std.debug.assert(@offsetOf(ManifestHeader, "total_packages") == 104);
    std.debug.assert(@offsetOf(ManifestHeader, "total_ranges") == 112);
    std.debug.assert(@offsetOf(ManifestHeader, "byte_order") == 120);
    std.debug.assert(@offsetOf(ManifestHeader, "sub_bucket_bits") == 122);
    std.debug.assert(@offsetOf(ManifestHeader, "header_crc32c") == 124);
    std.debug.assert(@offsetOf(ManifestHeader, "reserved") == 128);
}

/// One `BASE_ECO` table row (128 bytes, design.md §3.4): one per upstream
/// download unit (`Debian`, `Alpine`, `Red Hat`, `PyPI`, ...).
pub const BaseEcoRow = extern struct {
    base_eco_id: u16,
    /// Raw `version.Scheme` byte; convert with `schemeOf`.
    default_scheme: u8,
    /// Raw `names.NameNorm` byte; convert with `@bitCast(names.NameNorm)`.
    name_norm: u8,
    /// Raw status byte; convert with `baseEcoStatusOf`.
    status: u8,
    reserved0: [3]u8 = [_]u8{0} ** 3,
    upstream_last_modified_unix: u64,
    upstream_zip_len: u64,
    /// Generation that built these shards (differs from the manifest's
    /// own `generation` when carried forward).
    built_generation: u64,
    built_unix_ns: u64,
    upstream_zip_blake3: [32]u8,
    /// STRINGS offset of the base ecosystem name (`"Debian"`).
    name_off: u32,
    shard_first: u32,
    shard_count: u32,
    eco_first: u32,
    eco_count: u32,
    upstream_url_off: u32,
    /// STRINGS offset, or `absent_offset`.
    upstream_etag_off: u32,
    zip_entry_count: u32,
    advisory_count: u32,
    package_count: u32,
    range_count: u32,
    /// `db status` data-quality counter: `GIT`-typed ranges dropped.
    dropped_git_ranges: u32,
    /// `db status` data-quality counter: rows stored raw (unencodable).
    raw_fallback_rows: u32,
    /// Format minor 1 (`reserved1` before): byte length of this base
    /// ecosystem's `<slug>/entries.zent` central-directory table (`zent.zig`)
    /// in the same generation directory, or 0 when none was written. The
    /// table binds itself to `upstream_zip_blake3` in its own header, so
    /// this is a presence/size reference, not an integrity one.
    zent_len: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(BaseEcoRow) == 128);
    std.debug.assert(@offsetOf(BaseEcoRow, "base_eco_id") == 0);
    std.debug.assert(@offsetOf(BaseEcoRow, "default_scheme") == 2);
    std.debug.assert(@offsetOf(BaseEcoRow, "name_norm") == 3);
    std.debug.assert(@offsetOf(BaseEcoRow, "status") == 4);
    std.debug.assert(@offsetOf(BaseEcoRow, "reserved0") == 5);
    std.debug.assert(@offsetOf(BaseEcoRow, "upstream_last_modified_unix") == 8);
    std.debug.assert(@offsetOf(BaseEcoRow, "upstream_zip_len") == 16);
    std.debug.assert(@offsetOf(BaseEcoRow, "built_generation") == 24);
    std.debug.assert(@offsetOf(BaseEcoRow, "built_unix_ns") == 32);
    std.debug.assert(@offsetOf(BaseEcoRow, "upstream_zip_blake3") == 40);
    std.debug.assert(@offsetOf(BaseEcoRow, "name_off") == 72);
    std.debug.assert(@offsetOf(BaseEcoRow, "shard_first") == 76);
    std.debug.assert(@offsetOf(BaseEcoRow, "shard_count") == 80);
    std.debug.assert(@offsetOf(BaseEcoRow, "eco_first") == 84);
    std.debug.assert(@offsetOf(BaseEcoRow, "eco_count") == 88);
    std.debug.assert(@offsetOf(BaseEcoRow, "upstream_url_off") == 92);
    std.debug.assert(@offsetOf(BaseEcoRow, "upstream_etag_off") == 96);
    std.debug.assert(@offsetOf(BaseEcoRow, "zip_entry_count") == 100);
    std.debug.assert(@offsetOf(BaseEcoRow, "advisory_count") == 104);
    std.debug.assert(@offsetOf(BaseEcoRow, "package_count") == 108);
    std.debug.assert(@offsetOf(BaseEcoRow, "range_count") == 112);
    std.debug.assert(@offsetOf(BaseEcoRow, "dropped_git_ranges") == 116);
    std.debug.assert(@offsetOf(BaseEcoRow, "raw_fallback_rows") == 120);
    std.debug.assert(@offsetOf(BaseEcoRow, "zent_len") == 124);
}

/// `BASE_ECO.status` values (design.md §3.4).
pub const BaseEcoStatus = enum(u8) { fresh = 0, carried_forward = 1, carried_forward_after_failure = 2 };
pub fn baseEcoStatusOf(raw: u8) Error!BaseEcoStatus {
    return std.enums.fromInt(BaseEcoStatus, raw) orelse error.CorruptShard;
}

/// One `ECO` table row (16 bytes, design.md §3.4): one per distinct
/// `affected[].package.ecosystem` string (`"Debian:12"`, `"PyPI"`, ...).
pub const EcoRow = extern struct {
    /// Global, dense id.
    eco_id: u16,
    base_eco_id: u16,
    /// Raw `version.Scheme` byte.
    scheme: u8,
    reserved0: [3]u8 = [_]u8{0} ** 3,
    /// STRINGS offset of the full ecosystem string.
    name_off: u32,
    advisory_count: u32,
};

comptime {
    std.debug.assert(@sizeOf(EcoRow) == 16);
    std.debug.assert(@offsetOf(EcoRow, "eco_id") == 0);
    std.debug.assert(@offsetOf(EcoRow, "base_eco_id") == 2);
    std.debug.assert(@offsetOf(EcoRow, "scheme") == 4);
    std.debug.assert(@offsetOf(EcoRow, "reserved0") == 5);
    std.debug.assert(@offsetOf(EcoRow, "name_off") == 8);
    std.debug.assert(@offsetOf(EcoRow, "advisory_count") == 12);
}

/// One manifest `SHARD` table row (80 bytes, design.md §3.4) — not to be
/// confused with `ShardHeader`, the 256-byte header inside the shard
/// file itself. This row is the manifest's own record of the shard,
/// checked against the shard file's header at open without a rehash
/// (design.md §5.1 step 4: `body_blake3` is a 32-byte compare).
pub const ShardRow = extern struct {
    base_eco_id: u16,
    /// File name is `s%03d.swivys`.
    shard_index: u16,
    /// Inclusive sub-bucket range this shard owns.
    bucket_lo: u16,
    bucket_hi: u16,
    /// Must equal `st_size`.
    file_len: u64,
    /// Must equal the shard header's.
    built_generation: u64,
    /// Must equal the shard header's.
    body_blake3: [32]u8,
    package_count: u32,
    range_count: u32,
    advisory_count: u32,
    /// Bytes of the hot index (sections 0–2), for prefetch sizing.
    hot_len: u32,
    /// Must equal the shard header's.
    page_crc_crc32c: u32,
    reserved: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(ShardRow) == 80);
    std.debug.assert(@offsetOf(ShardRow, "base_eco_id") == 0);
    std.debug.assert(@offsetOf(ShardRow, "shard_index") == 2);
    std.debug.assert(@offsetOf(ShardRow, "bucket_lo") == 4);
    std.debug.assert(@offsetOf(ShardRow, "bucket_hi") == 6);
    std.debug.assert(@offsetOf(ShardRow, "file_len") == 8);
    std.debug.assert(@offsetOf(ShardRow, "built_generation") == 16);
    std.debug.assert(@offsetOf(ShardRow, "body_blake3") == 24);
    std.debug.assert(@offsetOf(ShardRow, "package_count") == 56);
    std.debug.assert(@offsetOf(ShardRow, "range_count") == 60);
    std.debug.assert(@offsetOf(ShardRow, "advisory_count") == 64);
    std.debug.assert(@offsetOf(ShardRow, "hot_len") == 68);
    std.debug.assert(@offsetOf(ShardRow, "page_crc_crc32c") == 72);
    std.debug.assert(@offsetOf(ShardRow, "reserved") == 76);
}

// ---------------------------------------------------------------------
// §3.5 Shard file `sNNN.swivys`
// ---------------------------------------------------------------------

/// Byte offset of the section table within a shard file.
pub const shard_section_table_off: u64 = 256;
/// Byte length of the 16-entry section table.
pub const shard_section_table_len: u64 = 256;
/// Number of section-table entries (12 defined, 4 reserved).
pub const shard_section_count: usize = 16;
/// The body (sections 0–11) starts at this file offset: one 4096-byte
/// page holds the header and section table, so body page `k` is file
/// range `[4096 + 4096k, 4096 + 4096(k+1))`.
pub const shard_body_off: u64 = 4096;
pub const shard_page_size: u64 = 4096;

/// Section indices, in file order (design.md §3.5 table).
pub const Section = enum(u4) {
    buckets = 0,
    pkg = 1,
    names = 2,
    runs = 3,
    ranges = 4,
    keys = 5,
    lists = 6,
    advisory = 7,
    aliases = 8,
    strings = 9,
    range_raw = 10,
    page_crc = 11,
    // 12–15 reserved.
};

/// The 256-byte shard file header (design.md §3.5).
pub const ShardHeader = extern struct {
    /// `magic_shard`: `"Z2S"` + `format_major`.
    magic: [4]u8,
    format_minor: u16,
    /// Always 256 (`@sizeOf(ShardHeader)`).
    header_len: u16,
    base_eco_id: u16,
    shard_index: u16,
    bucket_lo: u16,
    bucket_hi: u16,
    /// Encoding identity triple (with `name_norm_version`,
    /// `encoders_version` below): must equal the manifest's.
    hash_algo: u32,
    name_norm_version: u32,
    encoders_version: u32,
    /// Raw `version.Scheme` byte.
    default_scheme: u8,
    /// Raw `names.NameNorm` byte.
    name_norm: u8,
    /// bit0: has raw-fallback rows. bit1: has exact-version lists.
    flags: u8,
    reserved0: u8 = 0,
    byte_order: u16,
    sub_bucket_bits: u16,
    /// `n`: PKG/NAMES row count.
    package_count: u32,
    /// `m`: BUCKETS row count, power of two, `m >= 2n`.
    bucket_count: u32,
    run_count: u32,
    range_count: u32,
    advisory_count: u32,
    /// Exact-version lists.
    list_count: u32,
    /// Body pages covered by PAGE_CRC.
    page_count: u32,
    file_len: u64,
    built_generation: u64,
    built_unix_ns: u64,
    /// The input (upstream `all.zip`) this shard was built from — the
    /// resume/reuse key.
    upstream_zip_blake3: [32]u8,
    /// BLAKE3-256 over `[shard_body_off, file_len)`.
    body_blake3: [32]u8,
    /// Bytes of sections 0–2 (the hot index), for prefetch sizing.
    hot_len: u32,
    /// CRC-32C over the PAGE_CRC section.
    page_crc_crc32c: u32,
    /// CRC-32C over bytes `[0, 160)`.
    header_crc32c: u32,
    reserved1: [92]u8 = [_]u8{0} ** 92,
};

comptime {
    std.debug.assert(@sizeOf(ShardHeader) == 256);
    std.debug.assert(@offsetOf(ShardHeader, "magic") == 0);
    std.debug.assert(@offsetOf(ShardHeader, "format_minor") == 4);
    std.debug.assert(@offsetOf(ShardHeader, "header_len") == 6);
    std.debug.assert(@offsetOf(ShardHeader, "base_eco_id") == 8);
    std.debug.assert(@offsetOf(ShardHeader, "shard_index") == 10);
    std.debug.assert(@offsetOf(ShardHeader, "bucket_lo") == 12);
    std.debug.assert(@offsetOf(ShardHeader, "bucket_hi") == 14);
    std.debug.assert(@offsetOf(ShardHeader, "hash_algo") == 16);
    std.debug.assert(@offsetOf(ShardHeader, "name_norm_version") == 20);
    std.debug.assert(@offsetOf(ShardHeader, "encoders_version") == 24);
    std.debug.assert(@offsetOf(ShardHeader, "default_scheme") == 28);
    std.debug.assert(@offsetOf(ShardHeader, "name_norm") == 29);
    std.debug.assert(@offsetOf(ShardHeader, "flags") == 30);
    std.debug.assert(@offsetOf(ShardHeader, "reserved0") == 31);
    std.debug.assert(@offsetOf(ShardHeader, "byte_order") == 32);
    std.debug.assert(@offsetOf(ShardHeader, "sub_bucket_bits") == 34);
    std.debug.assert(@offsetOf(ShardHeader, "package_count") == 36);
    std.debug.assert(@offsetOf(ShardHeader, "bucket_count") == 40);
    std.debug.assert(@offsetOf(ShardHeader, "run_count") == 44);
    std.debug.assert(@offsetOf(ShardHeader, "range_count") == 48);
    std.debug.assert(@offsetOf(ShardHeader, "advisory_count") == 52);
    std.debug.assert(@offsetOf(ShardHeader, "list_count") == 56);
    std.debug.assert(@offsetOf(ShardHeader, "page_count") == 60);
    std.debug.assert(@offsetOf(ShardHeader, "file_len") == 64);
    std.debug.assert(@offsetOf(ShardHeader, "built_generation") == 72);
    std.debug.assert(@offsetOf(ShardHeader, "built_unix_ns") == 80);
    std.debug.assert(@offsetOf(ShardHeader, "upstream_zip_blake3") == 88);
    std.debug.assert(@offsetOf(ShardHeader, "body_blake3") == 120);
    std.debug.assert(@offsetOf(ShardHeader, "hot_len") == 152);
    std.debug.assert(@offsetOf(ShardHeader, "page_crc_crc32c") == 156);
    std.debug.assert(@offsetOf(ShardHeader, "header_crc32c") == 160);
    std.debug.assert(@offsetOf(ShardHeader, "reserved1") == 164);
}

/// `ShardHeader.flags` bits.
pub const shard_flag_has_raw_fallback: u8 = 1 << 0;
pub const shard_flag_has_exact_lists: u8 = 1 << 1;

/// One `SECTION` table entry (16 bytes): `{ off: u64, len: u64 }`,
/// file-absolute. There are exactly `shard_section_count` of these,
/// starting at `shard_section_table_off`.
pub const SectionEntry = extern struct {
    off: u64,
    len: u64,
};

comptime {
    std.debug.assert(@sizeOf(SectionEntry) == 16);
    std.debug.assert(@offsetOf(SectionEntry, "off") == 0);
    std.debug.assert(@offsetOf(SectionEntry, "len") == 8);
}

/// One `BUCKETS` entry (8 bytes): open-addressed, linear probing.
/// `pkg_idx == empty_pkg_idx` marks an empty slot.
pub const BucketEntry = extern struct {
    /// `@truncate(u32, h >> 22)` — hash bits 22–53, disjoint from both
    /// the table index (bits 0–21) and the sub-bucket (bits 54–63).
    fp: u32,
    pkg_idx: u32,
};

pub const empty_pkg_idx: u32 = 0xFFFF_FFFF;

comptime {
    std.debug.assert(@sizeOf(BucketEntry) == 8);
    std.debug.assert(@offsetOf(BucketEntry, "fp") == 0);
    std.debug.assert(@offsetOf(BucketEntry, "pkg_idx") == 4);
}

/// One `PKG` row (32 bytes), in bucket-index order.
pub const PkgRow = extern struct {
    /// Full 64-bit hash of the normalised name; compared before the byte
    /// compare.
    name_hash: u64,
    /// NAMES section offset.
    name_off: u32,
    /// Lets the compare skip a prefix load.
    name_len: u16,
    run_count: u16,
    /// RUNS section index.
    run_first: u32,
    /// For `db status`.
    range_total: u32,
    /// Bitset of `version.Scheme`s appearing in this package's rows
    /// (usually one bit): bit `(i - 1)` set means the non-`.none` scheme
    /// whose `Scheme` enum value is `i` appears at least once (`.none`
    /// itself is never a set bit — a `.none`-scheme row never exists in
    /// the first place, per `partition.zig`'s `if (scheme == .none)
    /// continue`). The `- 1` shift (not the bare enum value) is load-
    /// bearing: `Scheme` has 9 variants (0..8), one more than a `u8` mask
    /// has bit positions for, so `.gomod` (value 8) needs the shift to
    /// fit at all — `shard_writer.zig`'s builder and `testutil.zig`'s
    /// fixture builder both apply it when setting a bit.
    schemes_mask: u8,
    reserved: [7]u8 = [_]u8{0} ** 7,
};

comptime {
    std.debug.assert(@sizeOf(PkgRow) == 32);
    std.debug.assert(@offsetOf(PkgRow, "name_hash") == 0);
    std.debug.assert(@offsetOf(PkgRow, "name_off") == 8);
    std.debug.assert(@offsetOf(PkgRow, "name_len") == 12);
    std.debug.assert(@offsetOf(PkgRow, "run_count") == 14);
    std.debug.assert(@offsetOf(PkgRow, "run_first") == 16);
    std.debug.assert(@offsetOf(PkgRow, "range_total") == 20);
    std.debug.assert(@offsetOf(PkgRow, "schemes_mask") == 24);
    std.debug.assert(@offsetOf(PkgRow, "reserved") == 25);
}

/// One `RUN` row (16 bytes): one per `(package, exact ecosystem)`. Runs
/// of a package are contiguous, sorted by `eco_id`.
pub const RunRow = extern struct {
    eco_id: u16,
    /// Raw `version.Scheme` byte: the native scheme for this run's
    /// `ECOSYSTEM`-typed ranges.
    scheme: u8,
    flags: u8,
    /// RANGES section index.
    range_first: u32,
    range_count: u32,
    reserved: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(RunRow) == 16);
    std.debug.assert(@offsetOf(RunRow, "eco_id") == 0);
    std.debug.assert(@offsetOf(RunRow, "scheme") == 2);
    std.debug.assert(@offsetOf(RunRow, "flags") == 3);
    std.debug.assert(@offsetOf(RunRow, "range_first") == 4);
    std.debug.assert(@offsetOf(RunRow, "range_count") == 8);
    std.debug.assert(@offsetOf(RunRow, "reserved") == 12);
}

/// One `RANGE` row (16 bytes): rows of a run are contiguous, sorted by
/// `(advisory_idx, lo_key bytes)`.
pub const RangeRow = extern struct {
    /// ADVISORY section index.
    advisory_idx: u32,
    /// KEYS offset of the `introduced` key, or `absent_offset` (open
    /// below: `introduced: "0"`).
    lo_key: u32,
    /// KEYS offset of the upper bound; for `kind == .exact_list` this is
    /// the LISTS section offset instead.
    hi_key: u32,
    /// Raw `RangeKind` byte; convert with `rangeKindOf`.
    kind: u8,
    /// Raw `version.Scheme` byte: `.semver` for `SEMVER`-typed ranges,
    /// else the run's native scheme (design.md §6.1).
    scheme: u8,
    /// bit0: `lo_key` is a STRINGS offset of a raw string (native
    /// comparator fallback). bit1: same for `hi_key`.
    flags: u8,
    reserved: u8 = 0,
};

comptime {
    std.debug.assert(@sizeOf(RangeRow) == 16);
    std.debug.assert(@offsetOf(RangeRow, "advisory_idx") == 0);
    std.debug.assert(@offsetOf(RangeRow, "lo_key") == 4);
    std.debug.assert(@offsetOf(RangeRow, "hi_key") == 8);
    std.debug.assert(@offsetOf(RangeRow, "kind") == 12);
    std.debug.assert(@offsetOf(RangeRow, "scheme") == 13);
    std.debug.assert(@offsetOf(RangeRow, "flags") == 14);
    std.debug.assert(@offsetOf(RangeRow, "reserved") == 15);
}

/// `RangeRow.kind` values (design.md §3.5).
pub const RangeKind = enum(u8) {
    open = 0,
    fixed = 1,
    last_affected = 2,
    limit = 3,
    exact_list = 4,
};
pub fn rangeKindOf(raw: u8) Error!RangeKind {
    return std.enums.fromInt(RangeKind, raw) orelse error.CorruptShard;
}

/// `RangeRow.flags` / `RunRow`-adjacent raw-fallback bits.
pub const range_flag_lo_is_raw_string: u8 = 1 << 0;
pub const range_flag_hi_is_raw_string: u8 = 1 << 1;

/// One `ADVISORY` row (32 bytes), sorted by id bytes, deduplicated per
/// shard.
pub const AdvisoryRow = extern struct {
    /// STRINGS offset (`CVE-…`, `GHSA-…`, `DSA-…`, `PYSEC-…`).
    id_off: u32,
    /// ALIASES section index.
    alias_first: u32,
    /// STRINGS offset, RFC 3339 as OSV sends it.
    modified_str_off: u32,
    /// STRINGS offset, or `absent_offset`.
    summary_off: u32,
    /// STRINGS offset, or `absent_offset`.
    cvss_vector_off: u32,
    published_unix: u32,
    /// Score × 10; 0 = none. Computed at build time by `cvss.zig`.
    cvss_x10: u16,
    alias_count: u16,
    /// Raw `SeverityClass` byte; convert with `severityClassOf`.
    severity_class: u8,
    /// Raw `SeveritySource` byte; convert with `severitySourceOf`.
    severity_source: u8,
    /// Reserved (withdrawn advisories are never written to a shard).
    flags: u8 = 0,
    reserved: u8 = 0,
};

comptime {
    std.debug.assert(@sizeOf(AdvisoryRow) == 32);
    std.debug.assert(@offsetOf(AdvisoryRow, "id_off") == 0);
    std.debug.assert(@offsetOf(AdvisoryRow, "alias_first") == 4);
    std.debug.assert(@offsetOf(AdvisoryRow, "modified_str_off") == 8);
    std.debug.assert(@offsetOf(AdvisoryRow, "summary_off") == 12);
    std.debug.assert(@offsetOf(AdvisoryRow, "cvss_vector_off") == 16);
    std.debug.assert(@offsetOf(AdvisoryRow, "published_unix") == 20);
    std.debug.assert(@offsetOf(AdvisoryRow, "cvss_x10") == 24);
    std.debug.assert(@offsetOf(AdvisoryRow, "alias_count") == 26);
    std.debug.assert(@offsetOf(AdvisoryRow, "severity_class") == 28);
    std.debug.assert(@offsetOf(AdvisoryRow, "severity_source") == 29);
    std.debug.assert(@offsetOf(AdvisoryRow, "flags") == 30);
    std.debug.assert(@offsetOf(AdvisoryRow, "reserved") == 31);
}

/// `AdvisoryRow.severity_class` values (design.md §3.5), shared with
/// `cvss.zig`'s CVSS-derived classification.
pub const SeverityClass = enum(u8) { unknown = 0, low = 1, medium = 2, high = 3, critical = 4 };
pub fn severityClassOf(raw: u8) Error!SeverityClass {
    return std.enums.fromInt(SeverityClass, raw) orelse error.CorruptShard;
}

/// `AdvisoryRow.severity_source` values.
pub const SeveritySource = enum(u8) { none = 0, cvss_v3 = 1, cvss_v4 = 2, database_specific = 3 };
pub fn severitySourceOf(raw: u8) Error!SeveritySource {
    return std.enums.fromInt(SeveritySource, raw) orelse error.CorruptShard;
}

/// One `RANGE_RAW` row (8 bytes): raw bound strings for reporting, the
/// raw-compare fallback, and re-encoding. Parallel to `RANGES` (same
/// index).
pub const RangeRawRow = extern struct {
    /// STRINGS offset, or `absent_offset`.
    lo_str: u32,
    /// STRINGS offset, or `absent_offset`.
    hi_str: u32,
};

comptime {
    std.debug.assert(@sizeOf(RangeRawRow) == 8);
    std.debug.assert(@offsetOf(RangeRawRow, "lo_str") == 0);
    std.debug.assert(@offsetOf(RangeRawRow, "hi_str") == 4);
}

/// Converts a raw `RunRow`/`RangeRow`/`BaseEcoRow`/`EcoRow` `scheme` byte,
/// rejecting anything outside `version.Scheme` as `error.CorruptShard`
/// rather than trusting file-provided bytes as a valid enum tag.
pub fn schemeOf(raw: u8) Error!scheme_mod.Scheme {
    return scheme_mod.fromByte(raw) catch error.CorruptShard;
}

// ---------------------------------------------------------------------
// Checksums (design.md §3.2, §3.7)
// ---------------------------------------------------------------------

/// CRC-32C (Castagnoli) over `bytes`, `std.hash.crc.Crc32Iscsi` — the
/// iSCSI polynomial is CRC-32C (design.md §3.2 names the algorithm this
/// way; `Crc32Iscsi` is Zig std's name for the same polynomial).
pub fn crc32c(bytes: []const u8) u32 {
    return std.hash.crc.Crc32Iscsi.hash(bytes);
}

pub fn verifyCrc32c(bytes: []const u8, expected: u32) bool {
    return crc32c(bytes) == expected;
}

/// BLAKE3-256 of `bytes`, `std.crypto.hash.Blake3`.
pub fn blake3(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(bytes, &out, .{});
    return out;
}

pub fn verifyBlake3(bytes: []const u8, expected: [32]u8) bool {
    return std.mem.eql(u8, &blake3(bytes), &expected);
}

// ---------------------------------------------------------------------
// Bounds-checked accessors (design.md §3.2)
// ---------------------------------------------------------------------
//
// Every function below takes a `[]const u8` section slice plus an
// index/byte-offset and returns `error.CorruptShard` on anything that
// would otherwise be an out-of-bounds read, an integer overflow, or an
// `@alignCast` of a pointer that is not actually aligned for `T`. None of
// them ever trusts a file-provided count or offset to be in range.

/// Bounds- and alignment-checked view of `count` `T`s starting at byte
/// offset `byte_off` in `section`.
pub fn sliceAt(comptime T: type, section: []const u8, byte_off: usize, count: usize) Error![]const T {
    const byte_len = std.math.mul(usize, count, @sizeOf(T)) catch return error.CorruptShard;
    const end = std.math.add(usize, byte_off, byte_len) catch return error.CorruptShard;
    if (end > section.len) return error.CorruptShard;
    const ptr = section.ptr + byte_off;
    if (@intFromPtr(ptr) % @alignOf(T) != 0) return error.CorruptShard;
    const aligned: [*]const T = @ptrCast(@alignCast(ptr));
    return aligned[0..count];
}

/// Bounds- and alignment-checked view of `count` `T`s, indexed as a
/// dense row array (row `i` at byte offset `i * @sizeOf(T)`) starting at
/// row index `first`.
pub fn rowSlice(comptime T: type, section: []const u8, first: usize, count: usize) Error![]const T {
    const byte_off = std.math.mul(usize, first, @sizeOf(T)) catch return error.CorruptShard;
    return sliceAt(T, section, byte_off, count);
}

/// A single bounds- and alignment-checked `T` at row index `index`.
pub fn rowAt(comptime T: type, section: []const u8, index: usize) Error!*const T {
    const s = try rowSlice(T, section, index, 1);
    return &s[0];
}

/// Reads a `u16`-length-prefixed string at byte offset `off` in
/// `section` (the NAMES/STRINGS encoding). Does not special-case
/// `absent_offset` — callers check for that themselves before calling.
pub fn readString16(section: []const u8, off: u32) Error![]const u8 {
    const start: usize = off;
    if ((std.math.add(usize, start, 2) catch return error.CorruptShard) > section.len) return error.CorruptShard;
    const len = std.mem.readInt(u16, section[start..][0..2], .little);
    const data_start = start + 2;
    const data_end = std.math.add(usize, data_start, len) catch return error.CorruptShard;
    if (data_end > section.len) return error.CorruptShard;
    return section[data_start..data_end];
}

/// Reads a `u8`-length-prefixed version key at byte offset `off` in the
/// KEYS section.
pub fn readKey8(section: []const u8, off: u32) Error![]const u8 {
    const start: usize = off;
    if (start + 1 > section.len) return error.CorruptShard;
    const len: usize = section[start];
    const data_start = start + 1;
    const data_end = data_start + len;
    if (data_end > section.len) return error.CorruptShard;
    return section[data_start..data_end];
}

/// Reads an exact-version LISTS entry (`{ count: u32, key_off:
/// [count]u32 }`, design.md §3.5) at byte offset `off` in the LISTS
/// section, returning the `count` KEYS offsets.
pub fn readList(section: []const u8, off: u32) Error![]const u32 {
    const start: usize = off;
    if ((std.math.add(usize, start, 4) catch return error.CorruptShard) > section.len) return error.CorruptShard;
    const count = std.mem.readInt(u32, section[start..][0..4], .little);
    return sliceAt(u32, section, start + 4, count);
}

/// Reads the ALIASES entries (`u32` STRINGS offsets, contiguous per
/// advisory) for an advisory with `alias_first`/`alias_count`.
pub fn readAliases(section: []const u8, alias_first: u32, alias_count: u16) Error![]const u32 {
    return rowSlice(u32, section, alias_first, alias_count);
}

/// Reads the PAGE_CRC table (one `u32` CRC-32C per body page).
pub fn pageCrcs(section: []const u8, page_count: u32) Error![]const u32 {
    return rowSlice(u32, section, 0, page_count);
}

/// Returns section `index`'s byte slice of `file`, bounds-checked
/// against the file's own length (not just trusted from the table).
pub fn sectionBytes(file: []const u8, table: []const SectionEntry, index: usize) Error![]const u8 {
    if (index >= table.len) return error.CorruptShard;
    const entry = table[index];
    const off = std.math.cast(usize, entry.off) orelse return error.CorruptShard;
    const len = std.math.cast(usize, entry.len) orelse return error.CorruptShard;
    const end = std.math.add(usize, off, len) catch return error.CorruptShard;
    if (end > file.len) return error.CorruptShard;
    return file[off..end];
}

test "Current round-trips through a byte buffer" {
    var record = Current{
        .magic = magic_current,
        .generation = 0x42,
        .manifest_blake3 = [_]u8{0xAB} ** 32,
        .manifest_len = 12345,
        .crc32c = 0,
    };
    finishCurrent(&record);
    const bytes = std.mem.toBytes(record);
    try std.testing.expectEqual(64, bytes.len);
    const back = std.mem.bytesToValue(Current, &bytes);
    try std.testing.expectEqualSlices(u8, &record.magic, &back.magic);
    try std.testing.expectEqual(record.generation, back.generation);
    try std.testing.expectEqualSlices(u8, &record.manifest_blake3, &back.manifest_blake3);
    try std.testing.expectEqual(record.manifest_len, back.manifest_len);
    try std.testing.expectEqual(record.crc32c, back.crc32c);
    try verifyCurrent(&back);
}

test "Current: a hand-corrupted byte is caught by the CRC" {
    var record = Current{
        .magic = magic_current,
        .generation = 7,
        .manifest_blake3 = [_]u8{0x11} ** 32,
        .manifest_len = 99,
        .crc32c = 0,
    };
    finishCurrent(&record);
    var bytes = std.mem.toBytes(record);
    // Flip one bit inside the manifest_blake3 field.
    bytes[20] ^= 0x01;
    const corrupted = std.mem.bytesToValue(Current, &bytes);
    try std.testing.expectError(error.CorruptShard, verifyCurrent(&corrupted));
}

test "Current: wrong magic is caught" {
    var record = Current{
        .magic = .{ 'X', 'X', 'X', format_major },
        .generation = 1,
        .manifest_blake3 = [_]u8{0} ** 32,
        .manifest_len = 0,
        .crc32c = 0,
    };
    finishCurrent(&record);
    try std.testing.expectError(error.CorruptShard, verifyCurrent(&record));
}

test "ManifestHeader round-trips" {
    const hdr = ManifestHeader{
        .magic = magic_manifest,
        .format_minor = format_minor,
        .header_len = @sizeOf(ManifestHeader),
        .generation = 42,
        .previous_generation = 41,
        .built_unix_ns = 1_000_000,
        .hash_algo = hash_algo_xxhash3_64,
        .name_norm_version = 1,
        .encoders_version = 1,
        .swivy_version = 1,
        .base_eco_count = 3,
        .eco_count = 5,
        .shard_count = 4,
        .base_eco_table_off = 192,
        .eco_table_off = 192 + 3 * 128,
        .shard_table_off = 192 + 3 * 128 + 5 * 16,
        .string_blob_off = 1000,
        .string_blob_len = 200,
        .total_advisories = 10,
        .total_packages = 20,
        .total_ranges = 30,
        .byte_order = byte_order_marker,
        .sub_bucket_bits = sub_bucket_bits,
        .header_crc32c = 0,
    };
    const bytes = std.mem.toBytes(hdr);
    try std.testing.expectEqual(192, bytes.len);
    const back = std.mem.bytesToValue(ManifestHeader, &bytes);
    try std.testing.expectEqual(hdr.generation, back.generation);
    try std.testing.expectEqual(hdr.shard_table_off, back.shard_table_off);
    try std.testing.expectEqual(hdr.sub_bucket_bits, back.sub_bucket_bits);
}

test "BaseEcoRow, EcoRow, ShardRow round-trip" {
    const base = BaseEcoRow{
        .base_eco_id = 1,
        .default_scheme = @intFromEnum(scheme_mod.Scheme.dpkg),
        .name_norm = 0,
        .status = @intFromEnum(BaseEcoStatus.fresh),
        .upstream_last_modified_unix = 1,
        .upstream_zip_len = 2,
        .built_generation = 3,
        .built_unix_ns = 4,
        .upstream_zip_blake3 = [_]u8{0xCC} ** 32,
        .name_off = 0,
        .shard_first = 0,
        .shard_count = 1,
        .eco_first = 0,
        .eco_count = 1,
        .upstream_url_off = 10,
        .upstream_etag_off = absent_offset,
        .zip_entry_count = 5,
        .advisory_count = 6,
        .package_count = 7,
        .range_count = 8,
        .dropped_git_ranges = 0,
        .raw_fallback_rows = 0,
    };
    const base_back = std.mem.bytesToValue(BaseEcoRow, &std.mem.toBytes(base));
    try std.testing.expectEqual(base.built_generation, base_back.built_generation);
    try std.testing.expectEqual(BaseEcoStatus.fresh, try baseEcoStatusOf(base_back.status));
    try std.testing.expectEqual(scheme_mod.Scheme.dpkg, try schemeOf(base_back.default_scheme));

    const eco = EcoRow{ .eco_id = 2, .base_eco_id = 1, .scheme = @intFromEnum(scheme_mod.Scheme.dpkg), .name_off = 20, .advisory_count = 9 };
    const eco_back = std.mem.bytesToValue(EcoRow, &std.mem.toBytes(eco));
    try std.testing.expectEqual(eco.eco_id, eco_back.eco_id);

    const shard = ShardRow{
        .base_eco_id = 1,
        .shard_index = 0,
        .bucket_lo = 0,
        .bucket_hi = 511,
        .file_len = 4096 * 3,
        .built_generation = 42,
        .body_blake3 = [_]u8{0xDD} ** 32,
        .package_count = 100,
        .range_count = 200,
        .advisory_count = 50,
        .hot_len = 4096,
        .page_crc_crc32c = 0xDEADBEEF,
    };
    const shard_back = std.mem.bytesToValue(ShardRow, &std.mem.toBytes(shard));
    try std.testing.expectEqual(shard.file_len, shard_back.file_len);
    try std.testing.expectEqual(shard.page_crc_crc32c, shard_back.page_crc_crc32c);
}

test "ShardHeader round-trips" {
    const hdr = ShardHeader{
        .magic = magic_shard,
        .format_minor = format_minor,
        .header_len = @sizeOf(ShardHeader),
        .base_eco_id = 1,
        .shard_index = 0,
        .bucket_lo = 0,
        .bucket_hi = 1023,
        .hash_algo = hash_algo_xxhash3_64,
        .name_norm_version = 1,
        .encoders_version = 1,
        .default_scheme = @intFromEnum(scheme_mod.Scheme.semver),
        .name_norm = 0,
        .flags = 0,
        .byte_order = byte_order_marker,
        .sub_bucket_bits = sub_bucket_bits,
        .package_count = 10,
        .bucket_count = 32,
        .run_count = 12,
        .range_count = 15,
        .advisory_count = 8,
        .list_count = 0,
        .page_count = 2,
        .file_len = shard_body_off + shard_page_size * 2,
        .built_generation = 42,
        .built_unix_ns = 123456,
        .upstream_zip_blake3 = [_]u8{0x01} ** 32,
        .body_blake3 = [_]u8{0x02} ** 32,
        .hot_len = 2048,
        .page_crc_crc32c = 0,
        .header_crc32c = 0,
    };
    const bytes = std.mem.toBytes(hdr);
    try std.testing.expectEqual(256, bytes.len);
    const back = std.mem.bytesToValue(ShardHeader, &bytes);
    try std.testing.expectEqual(hdr.file_len, back.file_len);
    try std.testing.expectEqual(hdr.bucket_count, back.bucket_count);
    try std.testing.expectEqualSlices(u8, &hdr.body_blake3, &back.body_blake3);
}

test "SectionEntry, BucketEntry, PkgRow, RunRow, RangeRow, AdvisoryRow, RangeRawRow round-trip" {
    const se = SectionEntry{ .off = 4096, .len = 128 };
    try std.testing.expectEqual(se, std.mem.bytesToValue(SectionEntry, &std.mem.toBytes(se)));

    const be = BucketEntry{ .fp = 0x1234, .pkg_idx = 7 };
    try std.testing.expectEqual(be, std.mem.bytesToValue(BucketEntry, &std.mem.toBytes(be)));

    const pkg = PkgRow{
        .name_hash = 0xDEAD_BEEF_0000_0001,
        .name_off = 4,
        .name_len = 6,
        .run_count = 1,
        .run_first = 0,
        .range_total = 2,
        .schemes_mask = 1 << @intFromEnum(scheme_mod.Scheme.dpkg),
    };
    try std.testing.expectEqual(pkg, std.mem.bytesToValue(PkgRow, &std.mem.toBytes(pkg)));

    const run = RunRow{ .eco_id = 3, .scheme = @intFromEnum(scheme_mod.Scheme.dpkg), .flags = 0, .range_first = 0, .range_count = 2 };
    try std.testing.expectEqual(run, std.mem.bytesToValue(RunRow, &std.mem.toBytes(run)));

    const rng = RangeRow{
        .advisory_idx = 5,
        .lo_key = absent_offset,
        .hi_key = 40,
        .kind = @intFromEnum(RangeKind.fixed),
        .scheme = @intFromEnum(scheme_mod.Scheme.dpkg),
        .flags = 0,
    };
    const rng_back = std.mem.bytesToValue(RangeRow, &std.mem.toBytes(rng));
    try std.testing.expectEqual(rng, rng_back);
    try std.testing.expectEqual(RangeKind.fixed, try rangeKindOf(rng_back.kind));

    const adv = AdvisoryRow{
        .id_off = 0,
        .alias_first = 0,
        .modified_str_off = 10,
        .summary_off = absent_offset,
        .cvss_vector_off = 30,
        .published_unix = 1_700_000_000,
        .cvss_x10 = 98,
        .alias_count = 2,
        .severity_class = @intFromEnum(SeverityClass.critical),
        .severity_source = @intFromEnum(SeveritySource.cvss_v3),
    };
    const adv_back = std.mem.bytesToValue(AdvisoryRow, &std.mem.toBytes(adv));
    try std.testing.expectEqual(adv, adv_back);
    try std.testing.expectEqual(SeverityClass.critical, try severityClassOf(adv_back.severity_class));
    try std.testing.expectEqual(SeveritySource.cvss_v3, try severitySourceOf(adv_back.severity_source));

    const raw = RangeRawRow{ .lo_str = absent_offset, .hi_str = 50 };
    try std.testing.expectEqual(raw, std.mem.bytesToValue(RangeRawRow, &std.mem.toBytes(raw)));
}

test "rangeKindOf/severityClassOf/severitySourceOf/schemeOf reject out-of-range bytes" {
    try std.testing.expectError(error.CorruptShard, rangeKindOf(5));
    try std.testing.expectError(error.CorruptShard, rangeKindOf(255));
    try std.testing.expectError(error.CorruptShard, severityClassOf(5));
    try std.testing.expectError(error.CorruptShard, severitySourceOf(4));
    try std.testing.expectError(error.CorruptShard, schemeOf(9));
    try std.testing.expectError(error.CorruptShard, baseEcoStatusOf(3));
}

test "crc32c / blake3 compute and verify" {
    const data = "the quick brown fox jumps over the lazy dog";
    const c = crc32c(data);
    try std.testing.expect(verifyCrc32c(data, c));
    try std.testing.expect(!verifyCrc32c(data, c ^ 1));

    const h = blake3(data);
    try std.testing.expect(verifyBlake3(data, h));
    var bad = h;
    bad[0] ^= 1;
    try std.testing.expect(!verifyBlake3(data, bad));
}

test "rowAt/rowSlice: out-of-bounds index is CorruptShard, not a fault" {
    // 3 PkgRows worth of bytes (32 * 3 = 96), naturally 8-aligned.
    var buf: [96]u8 align(8) = [_]u8{0} ** 96;
    const section: []const u8 = &buf;

    const first = try rowAt(PkgRow, section, 0);
    try std.testing.expectEqual(@as(u64, 0), first.name_hash);
    _ = try rowAt(PkgRow, section, 2); // last valid row
    try std.testing.expectError(error.CorruptShard, rowAt(PkgRow, section, 3));
    try std.testing.expectError(error.CorruptShard, rowSlice(PkgRow, section, 1, 3));
    try std.testing.expectError(error.CorruptShard, rowSlice(PkgRow, section, std.math.maxInt(usize), 2));
}

test "sliceAt: misaligned section pointer is CorruptShard, not a fault" {
    // An 8-aligned backing array, sliced from byte offset 4 so the
    // resulting section pointer is only 4-byte aligned: too little for
    // PkgRow/BucketEntry's 8-byte-aligned name_hash/fp+pkg_idx pair.
    var raw: [48]u8 align(8) = [_]u8{0} ** 48;
    const misaligned: []const u8 = raw[4..];
    try std.testing.expectError(error.CorruptShard, rowAt(PkgRow, misaligned, 0));
    // A naturally 8-aligned slice at the same size succeeds.
    const aligned: []const u8 = raw[0..44];
    _ = try rowAt(PkgRow, aligned, 0);
}

test "readString16 / readKey8: bounds and length-prefix corruption are CorruptShard" {
    // STRINGS-style section: u16 length prefix, then bytes.
    var strings_buf: [8]u8 = undefined;
    std.mem.writeInt(u16, strings_buf[0..2], 4, .little);
    @memcpy(strings_buf[2..6], "abcd");
    const s = try readString16(&strings_buf, 0);
    try std.testing.expectEqualStrings("abcd", s);
    // A length prefix claiming more bytes than the section has.
    std.mem.writeInt(u16, strings_buf[0..2], 0xFFFF, .little);
    try std.testing.expectError(error.CorruptShard, readString16(&strings_buf, 0));
    try std.testing.expectError(error.CorruptShard, readString16(&strings_buf, 100));

    // KEYS-style section: u8 length prefix, then bytes.
    var keys_buf: [4]u8 = .{ 3, 'a', 'b', 'c' };
    try std.testing.expectEqualStrings("abc", try readKey8(&keys_buf, 0));
    keys_buf[0] = 200; // claims 200 bytes in a 4-byte section
    try std.testing.expectError(error.CorruptShard, readKey8(&keys_buf, 0));
}

test "readList: count larger than the section is CorruptShard" {
    var buf: [12]u8 align(4) = undefined;
    std.mem.writeInt(u32, buf[0..4], 2, .little);
    std.mem.writeInt(u32, buf[4..8], 0x1111, .little);
    std.mem.writeInt(u32, buf[8..12], 0x2222, .little);
    const list = try readList(&buf, 0);
    try std.testing.expectEqual(@as(usize, 2), list.len);
    try std.testing.expectEqual(@as(u32, 0x1111), list[0]);

    std.mem.writeInt(u32, buf[0..4], 100, .little);
    try std.testing.expectError(error.CorruptShard, readList(&buf, 0));
}

test "sectionBytes: an entry pointing past the file is CorruptShard" {
    var file: [4096 + 64]u8 = [_]u8{0} ** (4096 + 64);
    const table = [_]SectionEntry{
        .{ .off = shard_body_off, .len = 64 },
        .{ .off = shard_body_off, .len = 1_000_000 }, // past the "file"
    };
    const ok = try sectionBytes(&file, &table, 0);
    try std.testing.expectEqual(@as(usize, 64), ok.len);
    try std.testing.expectError(error.CorruptShard, sectionBytes(&file, &table, 1));
    try std.testing.expectError(error.CorruptShard, sectionBytes(&file, &table, 5)); // index >= table.len
}

test "magic bytes and identity constants" {
    try std.testing.expectEqualSlices(u8, "Z2C", magic_current[0..3]);
    try std.testing.expectEqual(format_major, magic_current[3]);
    try std.testing.expectEqualSlices(u8, "Z2M", magic_manifest[0..3]);
    try std.testing.expectEqualSlices(u8, "Z2S", magic_shard[0..3]);
    try std.testing.expectEqual(@as(u16, 0x0102), byte_order_marker);
    try std.testing.expectEqual(@as(u16, 10), sub_bucket_bits);
}
