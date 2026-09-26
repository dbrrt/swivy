//! S2 of the update pipeline (design.md §8.3): OSV advisory JSON → flattened
//! affected-range rows → routed, hashed records, streamed into on-disk
//! pack files (design.md §3.6) for `shard_writer.zig` to read back by
//! sub-bucket range. One `partitionSliceToPacks` call is one parse task's
//! disjoint slice of a base ecosystem's `all.zip` central directory
//! (`update.zig` spawns `K = clamp(entries / 2000, 1, parallel)` of these
//! per changed ecosystem via `Io.Group`, each on its own fd with its own
//! arena and its own output files — Constitution II).
//!
//! Memory per parse task is bounded independently of corpus size (design.md
//! §8.9, SC-005): one fixed `pack_buffer_bytes` record buffer (16 MiB by
//! default), a small `(sub-bucket, offset)` index over it, and one inflated
//! advisory plus its JSON tree in a per-advisory arena that is reset after
//! every advisory. Records are serialised straight out of that scratch
//! arena into the pack buffer, so nothing an advisory produced outlives the
//! next advisory except the bytes in the buffer. When the buffer is full
//! (or the slice ends) the index is counting-sorted by sub-bucket and the
//! records are gather-written, grouped by sub-bucket, to
//! `tmp/<gen>/<slug>/pKK-NNNN.pack` behind a 1025-entry offset directory.
//!
//! Pack file layout (builder-private, native byte order, never read by a
//! scanner and deleted once the generation is published):
//!
//! ```
//! PackHeader (32 bytes): magic "Z2PK", format_major, hash_algo,
//!     sub_bucket_bits, name_norm_version, encoders_version, record_count,
//!     data_len
//! directory: [1025]u32 — records of sub-bucket `b` occupy data bytes
//!     [dir[b], dir[b+1]); dir[1024] == data_len
//! data: records, sorted by sub-bucket (stable within a bucket)
//! ```
//!
//! Each record is self-delimiting (`u32` total length first — see
//! `encodeRecord`/`decodeRecord`) and carries the full 64-bit name hash,
//! not a sub-bucket number, so a pack survives a change of
//! `sub_bucket_bits` or shard plan.
//!
//! `partitionEntries` (records into memory, no pack) is kept for unit tests
//! and any caller that wants a small slice's records directly; the
//! production path is `partitionSliceToPacks`.

const std = @import("std");
const format = @import("format.zig");
const names = @import("names.zig");
const scheme_mod = @import("version/scheme.zig");
const cvss = @import("cvss.zig");
const zipcd = @import("zipcd.zig");
const Io = std.Io;
const Scheme = scheme_mod.Scheme;

/// One flattened `versions[]` entry: the raw string plus its
/// order-preserving key, or `null` when the scheme's encoder rejected it
/// (raw-fallback — design.md §6.2; such entries are dropped from the
/// shard's LISTS section and counted in `Stats.raw_fallback_rows`, since
/// `LISTS` assumes every stored key is comparable by `memcmp` — see the
/// file doc comment on the exact-list raw-fallback simplification below).
pub const ExactVersion = struct {
    raw: []const u8,
    key: ?[]const u8,
};

/// One flattened affected-range row (design.md §6.1). `kind`/`scheme` are
/// always set; the rest depend on `kind`:
///
/// - `.open`: `lo_raw`/`lo_key` set (unless the introduced bound was `"0"`,
///   in which case both are `null` — unbounded below), `hi_*` unused.
/// - `.fixed`/`.last_affected`/`.limit`: `hi_raw`/`hi_key` set; `lo_*` as
///   above.
/// - `.exact_list`: neither `lo_*`/`hi_*` set; `exact_versions` holds the
///   OR-ed membership list (design.md §6.1: "always stored... whether or
///   not ranges exist").
pub const Row = struct {
    kind: format.RangeKind,
    scheme: Scheme,
    lo_raw: ?[]const u8 = null,
    hi_raw: ?[]const u8 = null,
    lo_key: ?[]const u8 = null,
    hi_key: ?[]const u8 = null,
    /// Whether `lo_key`/`hi_key` is `null` because the encoder rejected a
    /// non-unbounded bound (raw-fallback: `shard_writer.zig` stores the raw
    /// string and sets `RangeRow.flags` bit0/bit1 so the reader falls back
    /// to `scheme_mod.compare`), as opposed to `null` because the bound
    /// itself is absent (unbounded below, or `.open`'s/`.exact_list`'s
    /// unused half).
    lo_is_raw_fallback: bool = false,
    hi_is_raw_fallback: bool = false,
    exact_versions: []const ExactVersion = &.{},
};

/// One `(advisory, affected[] entry)` record — design.md §3.6's pack row.
/// Everything a shard needs; nothing here is JSON or a parse tree.
pub const Record = struct {
    name_hash: u64,
    sub_bucket: u16,
    /// The *exact* ecosystem string (`"Debian:12"`, `"PyPI"`).
    eco_string: []const u8,
    /// Text before the first `:` of `eco_string` (`"Debian"`, `"PyPI"`).
    base_eco: []const u8,
    /// Normalised (design.md §4.4) package name.
    name: []const u8,
    advisory_id: []const u8,
    aliases: []const []const u8,
    /// RFC 3339 text, stored as OSV sent it (never parsed).
    modified: []const u8,
    published_unix: u32,
    summary: ?[]const u8,
    cvss_vector: ?[]const u8,
    severity_class: format.SeverityClass,
    severity_source: format.SeveritySource,
    cvss_x10: u16,
    rows: []const Row,
};

pub const Stats = struct {
    advisory_count: u32 = 0,
    withdrawn_count: u32 = 0,
    parse_error_count: u32 = 0,
    dropped_git_ranges: u32 = 0,
    raw_fallback_rows: u32 = 0,
    unresolvable_ecosystems: u32 = 0,

    /// Sums `other` into `self` (the parent merging its K parse slots).
    pub fn add(self: *Stats, other: Stats) void {
        self.advisory_count += other.advisory_count;
        self.withdrawn_count += other.withdrawn_count;
        self.parse_error_count += other.parse_error_count;
        self.dropped_git_ranges += other.dropped_git_ranges;
        self.raw_fallback_rows += other.raw_fallback_rows;
        self.unresolvable_ecosystems += other.unresolvable_ecosystems;
    }
};

/// design.md §6.1's table: the base ecosystem's native scheme for
/// `ECOSYSTEM`-typed ranges and for `versions[]` (which carries no OSV
/// range `type` of its own — design.md's Acceptance Scenario 3 says
/// membership lists use "the ecosystem's native version ordering" the
/// same as ranges do). `.none` means "store the row for exact-list
/// membership only" — see `partitionAdvisory`'s handling.
pub fn nativeSchemeForBase(base_eco: []const u8) Scheme {
    const T = struct {
        const apk_families = [_][]const u8{ "Alpine", "Wolfi", "Chainguard" };
        const dpkg_families = [_][]const u8{ "Debian", "Ubuntu" };
        const rpm_families = [_][]const u8{
            "Red Hat",      "CentOS",   "Fedora", "Rocky Linux", "AlmaLinux",
            "Amazon Linux", "openSUSE", "SUSE",   "Mageia",      "Photon OS",
        };
        const semver_families = [_][]const u8{ "npm", "crates.io", "Hex", "Pub" };
    };
    for (T.apk_families) |b| if (std.mem.eql(u8, b, base_eco)) return .apk;
    for (T.dpkg_families) |b| if (std.mem.eql(u8, b, base_eco)) return .dpkg;
    for (T.rpm_families) |b| if (std.mem.eql(u8, b, base_eco)) return .rpm;
    for (T.semver_families) |b| if (std.mem.eql(u8, b, base_eco)) return .semver;
    if (std.mem.eql(u8, base_eco, "PyPI")) return .pep440;
    if (std.mem.eql(u8, base_eco, "Maven")) return .maven;
    if (std.mem.eql(u8, base_eco, "RubyGems")) return .gem;
    if (std.mem.eql(u8, base_eco, "Go")) return .gomod;
    return .none;
}

/// Text before the first `:` of an exact ecosystem string (`"Debian:12"`
/// → `"Debian"`; `"PyPI"` → `"PyPI"`).
pub fn baseEcoOf(eco_string: []const u8) []const u8 {
    const i = std.mem.indexOfScalar(u8, eco_string, ':') orelse return eco_string;
    return eco_string[0..i];
}

fn subBucketOf(name_hash: u64) u16 {
    return @intCast(name_hash >> (64 - format.sub_bucket_bits));
}

// ---------------------------------------------------------------------
// OSV advisory JSON (design.md §8.3 step 2: a minimal struct,
// `ignore_unknown_fields`)
// ---------------------------------------------------------------------

/// `pub` since trivy-db ingestion (wave 013) builds its own `OsvEvent`
/// slices out of `VulnerableVersions` range-string clauses (there is no
/// OSV JSON on that path) and feeds them through the same `sweepRange`
/// interval-sweep below, rather than a second, parallel implementation.
pub const OsvEvent = struct {
    introduced: ?[]const u8 = null,
    fixed: ?[]const u8 = null,
    last_affected: ?[]const u8 = null,
    limit: ?[]const u8 = null,
};
const OsvRange = struct {
    type: []const u8 = "",
    events: []const OsvEvent = &.{},
};
const OsvPackage = struct {
    ecosystem: []const u8 = "",
    name: []const u8 = "",
};
const OsvAffected = struct {
    package: OsvPackage = .{},
    ranges: []const OsvRange = &.{},
    versions: []const []const u8 = &.{},
};
const OsvSeverity = struct {
    type: []const u8 = "",
    score: []const u8 = "",
};
const OsvDatabaseSpecific = struct {
    severity: ?[]const u8 = null,
};
pub const OsvAdvisory = struct {
    id: []const u8 = "",
    aliases: []const []const u8 = &.{},
    modified: []const u8 = "",
    published: ?[]const u8 = null,
    withdrawn: ?[]const u8 = null,
    summary: ?[]const u8 = null,
    severity: []const OsvSeverity = &.{},
    database_specific: ?OsvDatabaseSpecific = null,
    affected: []const OsvAffected = &.{},
};

// ---------------------------------------------------------------------
// Entry points (one parse task's slice)
// ---------------------------------------------------------------------

/// The shared inflate → parse → flatten loop behind both entry points.
/// `records_in_scratch` selects where a record's strings/rows live: the
/// per-advisory scratch arena (pack path — the record is consumed by `cb`
/// before the next advisory resets it) or `gpa` (in-memory path — the
/// record outlives this call). A malformed entry (bad JSON, CRC mismatch)
/// is counted in `stats.parse_error_count` and skipped rather than failing
/// the task — one bad advisory should not lose an entire ecosystem.
fn forEachRecord(
    gpa: std.mem.Allocator,
    scratch_backing: std.mem.Allocator,
    fr: *Io.File.Reader,
    entries: []const zipcd.Entry,
    records_in_scratch: bool,
    stats: *Stats,
    ctx: anytype,
    comptime cb: fn (@TypeOf(ctx), Record) anyerror!void,
) !void {
    var scratch: std.heap.ArenaAllocator = .init(scratch_backing);
    defer scratch.deinit();

    const inflate_buf = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(inflate_buf);

    for (entries) |entry| {
        _ = scratch.reset(.retain_capacity);
        const sa = scratch.allocator();

        var body: std.Io.Writer.Allocating = .init(sa);
        zipcd.inflateEntry(sa, fr, entry, &body, inflate_buf) catch {
            stats.parse_error_count += 1;
            continue;
        };

        const advisory = std.json.parseFromSliceLeaky(OsvAdvisory, sa, body.written(), .{
            .ignore_unknown_fields = true,
        }) catch {
            stats.parse_error_count += 1;
            continue;
        };

        if (advisory.withdrawn != null) {
            stats.withdrawn_count += 1;
            continue;
        }
        stats.advisory_count += 1;

        var recs: std.ArrayList(Record) = .empty;
        const ra = if (records_in_scratch) sa else gpa;
        try partitionAdvisory(ra, sa, advisory, &recs, stats);
        for (recs.items) |rec| try cb(ctx, rec);
    }
}

/// Parses and flattens every entry in `entries` (this task's disjoint
/// central-directory slice), appending one or more `Record`s per
/// non-withdrawn advisory to `out` (allocated from `gpa` — the task's own
/// arena, never shared). `scratch_backing` backs a per-advisory arena that
/// is reset after every advisory (design.md §8.3 step 2); `fr` is this
/// task's own `File.Reader` over the zip (never shared with another task).
/// Holds every record in memory — for tests and small slices; the
/// production path is `partitionSliceToPacks`.
pub fn partitionEntries(
    gpa: std.mem.Allocator,
    scratch_backing: std.mem.Allocator,
    fr: *Io.File.Reader,
    entries: []const zipcd.Entry,
    out: *std.ArrayList(Record),
    stats: *Stats,
) !void {
    const Ctx = struct {
        gpa: std.mem.Allocator,
        out: *std.ArrayList(Record),
        fn cb(self: @This(), rec: Record) anyerror!void {
            try self.out.append(self.gpa, rec);
        }
    };
    try forEachRecord(gpa, scratch_backing, fr, entries, false, stats, Ctx{ .gpa = gpa, .out = out }, Ctx.cb);
}

/// Distinct exact ecosystem strings seen by one parse task with their
/// record counts (design.md §8.3 step 3: provisional per-task ids, merged
/// and renumbered by the parent after `await`). Keys are owned by the
/// map's allocator.
pub const EcoCounts = std.StringHashMap(u32);

/// The production S2 entry point: parses this task's slice and streams
/// every record into `writer` (design.md §8.3 steps 1–4). When
/// `base_eco_filter` is set, records whose `base_eco` differs are dropped:
/// an advisory whose `affected[]` spans several ecosystems appears in
/// every one of those ecosystems' own `all.zip` (design.md §4.1), so each
/// ecosystem's shards take only the affected-entries that truly belong
/// to it — otherwise Alpine's zip would hand a `"Debian:12"` record into
/// Alpine's own shard build, mislabelling it and shadowing the genuine
/// `"Debian:12"` ECO row Debian's build produces. `eco_counts` collects
/// this task's distinct ecosystem strings (keys duplicated into the map's
/// allocator, since the record's own string dies with the advisory's
/// scratch arena). The writer is flushed at the end; the caller owns it.
pub fn partitionSliceToPacks(
    gpa: std.mem.Allocator,
    fr: *Io.File.Reader,
    entries: []const zipcd.Entry,
    base_eco_filter: ?[]const u8,
    writer: *PackWriter,
    eco_counts: *EcoCounts,
    stats: *Stats,
) !void {
    const Ctx = struct {
        filter: ?[]const u8,
        writer: *PackWriter,
        eco_counts: *EcoCounts,
        fn cb(self: @This(), rec: Record) anyerror!void {
            if (self.filter) |f| if (!std.mem.eql(u8, rec.base_eco, f)) return;
            const gop = try self.eco_counts.getOrPut(rec.eco_string);
            if (!gop.found_existing) {
                gop.key_ptr.* = try self.eco_counts.allocator.dupe(u8, rec.eco_string);
                gop.value_ptr.* = 0;
            }
            gop.value_ptr.* += 1;
            try self.writer.append(rec);
        }
    };
    try forEachRecord(gpa, gpa, fr, entries, true, stats, Ctx{ .filter = base_eco_filter, .writer = writer, .eco_counts = eco_counts }, Ctx.cb);
    try writer.flush();
}

fn partitionAdvisory(
    gpa: std.mem.Allocator,
    sa: std.mem.Allocator,
    advisory: OsvAdvisory,
    out: *std.ArrayList(Record),
    stats: *Stats,
) !void {
    const cvss_info = pickCvss(advisory);
    const published_unix: u32 = if (advisory.published) |p| parseRfc3339(p) orelse 0 else 0;

    for (advisory.affected) |aff| {
        if (aff.package.ecosystem.len == 0 or aff.package.name.len == 0) continue;
        const base_eco = baseEcoOf(aff.package.ecosystem);
        const native_scheme = nativeSchemeForBase(base_eco);

        var rows: std.ArrayList(Row) = .empty;

        for (aff.ranges) |range| {
            if (std.mem.eql(u8, range.type, "GIT")) {
                stats.dropped_git_ranges += 1;
                continue;
            }
            // A `SEMVER` range takes the strict semver scheme — except for
            // Go, whose native `gomod` scheme *is* semver plus the `v`
            // prefix and the shorthand Go module versions carry: every Go
            // advisory in OSV is `SEMVER`-typed, and an installed Go
            // module (or the `stdlib` pseudo-package) is always spelled
            // `v1.22.12`, which the strict encoder rejects. Spec 007 T005
            // found this made every Go package "unresolvable" on the
            // local-db path (golang:1.22 matched 0 of Trivy's 52 stdlib
            // CVEs). Any other base ecosystem keeps strict semver.
            const scheme: Scheme = if (std.mem.eql(u8, range.type, "SEMVER"))
                (if (native_scheme == .gomod) .gomod else .semver)
            else
                native_scheme;
            if (scheme == .none) continue; // §6.1: scheme 0 rows carry no RANGE row.
            try sweepRange(gpa, sa, scheme, range.events, &rows, stats);
        }

        if (aff.versions.len > 0 and native_scheme != .none) {
            const list = try gpa.alloc(ExactVersion, aff.versions.len);
            var n: usize = 0;
            for (aff.versions) |v| {
                const key = scheme_mod.encode(gpa, native_scheme, v) catch null;
                if (key == null) stats.raw_fallback_rows += 1;
                list[n] = .{ .raw = try gpa.dupe(u8, v), .key = key };
                n += 1;
            }
            try rows.append(gpa, .{ .kind = .exact_list, .scheme = native_scheme, .exact_versions = list[0..n] });
        }

        if (rows.items.len == 0) continue;

        var name_buf: [names.max_name_len]u8 = undefined;
        const normalised = names.normalise(base_eco, aff.package.name, &name_buf) catch continue;
        const name = try gpa.dupe(u8, normalised);
        const h = std.hash.XxHash3.hash(format.hash_seed, name);

        try out.append(sa, .{
            .name_hash = h,
            .sub_bucket = subBucketOf(h),
            .eco_string = try gpa.dupe(u8, aff.package.ecosystem),
            .base_eco = try gpa.dupe(u8, base_eco),
            .name = name,
            .advisory_id = try gpa.dupe(u8, advisory.id),
            .aliases = try dupeStrings(gpa, advisory.aliases),
            .modified = try gpa.dupe(u8, advisory.modified),
            .published_unix = published_unix,
            .summary = if (advisory.summary) |s| try gpa.dupe(u8, s) else null,
            .cvss_vector = if (cvss_info.vector) |v| try gpa.dupe(u8, v) else null,
            .severity_class = cvss_info.class,
            .severity_source = cvss_info.source,
            .cvss_x10 = cvss_info.x10,
            .rows = try rows.toOwnedSlice(gpa),
        });
    }
}

fn dupeStrings(gpa: std.mem.Allocator, in: []const []const u8) ![]const []const u8 {
    const out = try gpa.alloc([]const u8, in.len);
    for (in, out) |s, *o| o.* = try gpa.dupe(u8, s);
    return out;
}

// ---------------------------------------------------------------------
// design.md §3.6: pack files
// ---------------------------------------------------------------------

pub const pack_magic = [4]u8{ 'Z', '2', 'P', 'K' };
pub const sub_bucket_count: usize = @as(usize, 1) << format.sub_bucket_bits;
/// 1025 entries: `dir[b]..dir[b+1]` bounds sub-bucket `b`'s records.
pub const pack_dir_entries: usize = sub_bucket_count + 1;
/// Default `--pack-buffer` (design.md §8.3 step 3: "a 16 MiB pack buffer").
pub const default_pack_buffer_bytes: usize = 16 * 1024 * 1024;

pub const PackHeader = extern struct {
    magic: [4]u8,
    format_major: u8,
    hash_algo: u8,
    sub_bucket_bits: u16,
    name_norm_version: u32,
    encoders_version: u32,
    record_count: u32,
    data_len: u32,
    reserved: [8]u8 = [_]u8{0} ** 8,
};

comptime {
    std.debug.assert(@sizeOf(PackHeader) == 32);
}

/// Byte offset of the first record: header + directory.
pub const pack_data_off: u64 = @sizeOf(PackHeader) + pack_dir_entries * @sizeOf(u32);

/// One written pack: its file name inside the ecosystem's tmp directory
/// and its offset directory (relative to `pack_data_off`), kept in memory
/// so S3 can sum bytes per sub-bucket and S4 can seek straight to its
/// range without re-reading any header (design.md §8.4/§8.5).
pub const PackInfo = struct {
    name: []const u8,
    dir: *const [pack_dir_entries]u32,

    /// Byte range (relative to `pack_data_off`) of sub-buckets
    /// `lo..=hi`.
    pub fn range(self: PackInfo, lo: u16, hi: u16) struct { off: u64, len: u64 } {
        const a = self.dir[lo];
        const b = self.dir[@as(usize, hi) + 1];
        return .{ .off = a, .len = b - a };
    }
};

const IndexEntry = struct {
    offset: u32,
    sub_bucket: u16,
};

/// Streams records into a fixed-size buffer and writes one pack file per
/// full buffer (design.md §8.3 step 4). `gpa` backs the buffer, the index
/// and the file write buffer (all freed by `deinit`); `infos_gpa` (the
/// task's slot arena) owns the `PackInfo`s that outlive the task.
pub const PackWriter = struct {
    gpa: std.mem.Allocator,
    infos_gpa: std.mem.Allocator,
    io: Io,
    dir: Io.Dir,
    slice_index: u16,
    seq: u32 = 0,
    buffer: []u8,
    len: usize = 0,
    index: std.ArrayList(IndexEntry) = .empty,
    write_buf: []u8,
    packs: std.ArrayList(PackInfo) = .empty,
    /// Total record bytes written across every pack (informational).
    bytes_written: u64 = 0,

    const write_buf_len = 256 * 1024;

    pub fn init(
        gpa: std.mem.Allocator,
        infos_gpa: std.mem.Allocator,
        io: Io,
        dir: Io.Dir,
        slice_index: u16,
        buffer_bytes: usize,
    ) !PackWriter {
        const buffer = try gpa.alloc(u8, @max(buffer_bytes, 64 * 1024));
        errdefer gpa.free(buffer);
        const write_buf = try gpa.alloc(u8, write_buf_len);
        return .{
            .gpa = gpa,
            .infos_gpa = infos_gpa,
            .io = io,
            .dir = dir,
            .slice_index = slice_index,
            .buffer = buffer,
            .write_buf = write_buf,
        };
    }

    pub fn deinit(self: *PackWriter) void {
        self.gpa.free(self.buffer);
        self.gpa.free(self.write_buf);
        self.index.deinit(self.gpa);
        self.packs.deinit(self.infos_gpa);
    }

    /// The packs written so far, owned by `infos_gpa`. Call after `flush`.
    pub fn toOwnedPacks(self: *PackWriter) ![]PackInfo {
        return self.packs.toOwnedSlice(self.infos_gpa);
    }

    /// Serialises `rec` into the buffer, flushing first when it would not
    /// fit. A single record larger than the whole buffer (a pathological
    /// `versions[]` list) becomes a pack of its own through a one-off
    /// allocation of exactly its size — the "one advisory" term of
    /// design.md §8.9's per-task bound.
    pub fn append(self: *PackWriter, rec: Record) !void {
        const size = encodedSize(rec);
        if (size > self.buffer.len - self.len) try self.flush();
        if (size > self.buffer.len) {
            const tmp = try self.gpa.alloc(u8, size);
            defer self.gpa.free(tmp);
            encodeRecord(tmp, rec);
            try self.writePack(tmp, &.{.{ .offset = 0, .sub_bucket = rec.sub_bucket }});
            return;
        }
        encodeRecord(self.buffer[self.len..][0..size], rec);
        try self.index.append(self.gpa, .{ .offset = @intCast(self.len), .sub_bucket = rec.sub_bucket });
        self.len += size;
    }

    /// Writes the buffered records (if any) as one pack file.
    pub fn flush(self: *PackWriter) !void {
        if (self.len == 0) return;
        try self.writePack(self.buffer[0..self.len], self.index.items);
        self.len = 0;
        self.index.clearRetainingCapacity();
    }

    /// Counting-sorts `index` by sub-bucket (one pass over the 8-byte
    /// entries, no second data buffer) and gather-writes the records in
    /// that order behind the offset directory, via `createFileAtomic` +
    /// `link` so a crash never leaves a half-written pack under its final
    /// name.
    fn writePack(self: *PackWriter, data: []const u8, index: []const IndexEntry) !void {
        const dir = try self.infos_gpa.create([pack_dir_entries]u32);
        var counts: [sub_bucket_count]u32 = @splat(0);
        var bytes: [sub_bucket_count]u32 = @splat(0);
        for (index) |e| {
            counts[e.sub_bucket] += 1;
            bytes[e.sub_bucket] += recordLenAt(data, e.offset);
        }
        var acc: u32 = 0;
        var first: [sub_bucket_count]u32 = undefined;
        var n_acc: u32 = 0;
        for (0..sub_bucket_count) |b| {
            dir[b] = acc;
            acc += bytes[b];
            first[b] = n_acc;
            n_acc += counts[b];
        }
        dir[sub_bucket_count] = acc;
        std.debug.assert(acc == data.len);

        const order = try self.gpa.alloc(u32, index.len);
        defer self.gpa.free(order);
        for (index, 0..) |e, i| {
            order[first[e.sub_bucket]] = @intCast(i);
            first[e.sub_bucket] += 1;
        }

        var name_buf: [32]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "p{d:0>2}-{d:0>4}.pack", .{ self.slice_index, self.seq }) catch unreachable;

        var atomic = try self.dir.createFileAtomic(self.io, name, .{ .replace = false });
        defer atomic.deinit(self.io);
        var fw = atomic.file.writer(self.io, self.write_buf);
        const w = &fw.interface;
        const header: PackHeader = .{
            .magic = pack_magic,
            .format_major = format.format_major,
            .hash_algo = @intCast(format.hash_algo_xxhash3_64),
            .sub_bucket_bits = format.sub_bucket_bits,
            .name_norm_version = format.current_name_norm_version,
            .encoders_version = format.current_encoders_version,
            .record_count = @intCast(index.len),
            .data_len = acc,
        };
        try w.writeAll(std.mem.asBytes(&header));
        try w.writeAll(std.mem.sliceAsBytes(dir[0..]));
        for (order) |i| {
            const off = index[i].offset;
            try w.writeAll(data[off..][0..recordLenAt(data, off)]);
        }
        try w.flush();
        try atomic.link(self.io);

        try self.packs.append(self.infos_gpa, .{ .name = try self.infos_gpa.dupe(u8, name), .dir = dir });
        self.seq += 1;
        self.bytes_written += acc;
    }
};

fn recordLenAt(data: []const u8, offset: u32) u32 {
    return std.mem.readInt(u32, data[offset..][0..4], .little);
}

// --- record encoding -----------------------------------------------------
//
// Little-endian, self-delimiting:
//   u32 total_len (this field included)
//   u64 name_hash · u32 published_unix · u16 cvss_x10 · u8 severity_class ·
//   u8 severity_source
//   str eco_string · str name · str advisory_id · str modified ·
//   ostr summary · ostr cvss_vector
//   u32 alias_count · str × alias_count
//   u32 row_count · row × row_count:
//     u8 kind · u8 scheme · u8 flags (bit0 lo_is_raw_fallback, bit1 hi_is_raw_fallback)
//     ostr lo_raw · ostr hi_raw · ostr lo_key · ostr hi_key
//     u32 exact_count · (str raw · ostr key) × exact_count
// where `str` is `u32 len + bytes` and `ostr` is the same with
// `absent_len` meaning null. `base_eco` and `sub_bucket` are derived on
// decode (from `eco_string` and `name_hash`), never stored.

const absent_len: u32 = 0xFFFF_FFFF;
const row_flag_lo_raw: u8 = 1;
const row_flag_hi_raw: u8 = 2;

fn strSize(s: []const u8) usize {
    return 4 + s.len;
}

fn optStrSize(s: ?[]const u8) usize {
    return 4 + (if (s) |v| v.len else 0);
}

/// Exact byte length `encodeRecord` will write for `rec`.
pub fn encodedSize(rec: Record) usize {
    var n: usize = 4 + 8 + 4 + 2 + 1 + 1;
    n += strSize(rec.eco_string) + strSize(rec.name) + strSize(rec.advisory_id) + strSize(rec.modified);
    n += optStrSize(rec.summary) + optStrSize(rec.cvss_vector);
    n += 4;
    for (rec.aliases) |a| n += strSize(a);
    n += 4;
    for (rec.rows) |row| {
        n += 3 + optStrSize(row.lo_raw) + optStrSize(row.hi_raw) + optStrSize(row.lo_key) + optStrSize(row.hi_key) + 4;
        for (row.exact_versions) |ev| n += strSize(ev.raw) + optStrSize(ev.key);
    }
    return n;
}

const Cursor = struct {
    buf: []u8,
    pos: usize = 0,

    fn int(self: *Cursor, comptime T: type, v: T) void {
        std.mem.writeInt(T, self.buf[self.pos..][0..@sizeOf(T)], v, .little);
        self.pos += @sizeOf(T);
    }
    fn byte(self: *Cursor, v: u8) void {
        self.buf[self.pos] = v;
        self.pos += 1;
    }
    fn str(self: *Cursor, s: []const u8) void {
        self.int(u32, @intCast(s.len));
        @memcpy(self.buf[self.pos..][0..s.len], s);
        self.pos += s.len;
    }
    fn optStr(self: *Cursor, s: ?[]const u8) void {
        if (s) |v| self.str(v) else self.int(u32, absent_len);
    }
};

/// Serialises `rec` into `out`, which must be exactly `encodedSize(rec)`
/// bytes.
pub fn encodeRecord(out: []u8, rec: Record) void {
    var c: Cursor = .{ .buf = out };
    c.int(u32, @intCast(out.len));
    c.int(u64, rec.name_hash);
    c.int(u32, rec.published_unix);
    c.int(u16, rec.cvss_x10);
    c.byte(@intFromEnum(rec.severity_class));
    c.byte(@intFromEnum(rec.severity_source));
    c.str(rec.eco_string);
    c.str(rec.name);
    c.str(rec.advisory_id);
    c.str(rec.modified);
    c.optStr(rec.summary);
    c.optStr(rec.cvss_vector);
    c.int(u32, @intCast(rec.aliases.len));
    for (rec.aliases) |a| c.str(a);
    c.int(u32, @intCast(rec.rows.len));
    for (rec.rows) |row| {
        c.byte(@intFromEnum(row.kind));
        c.byte(@intFromEnum(row.scheme));
        c.byte((if (row.lo_is_raw_fallback) row_flag_lo_raw else 0) | (if (row.hi_is_raw_fallback) row_flag_hi_raw else 0));
        c.optStr(row.lo_raw);
        c.optStr(row.hi_raw);
        c.optStr(row.lo_key);
        c.optStr(row.hi_key);
        c.int(u32, @intCast(row.exact_versions.len));
        for (row.exact_versions) |ev| {
            c.str(ev.raw);
            c.optStr(ev.key);
        }
    }
    std.debug.assert(c.pos == out.len);
}

pub const DecodeError = error{ CorruptPack, OutOfMemory };

const ReadCursor = struct {
    buf: []const u8,
    pos: usize = 0,

    fn int(self: *ReadCursor, comptime T: type) DecodeError!T {
        if (self.buf.len - self.pos < @sizeOf(T)) return error.CorruptPack;
        const v = std.mem.readInt(T, self.buf[self.pos..][0..@sizeOf(T)], .little);
        self.pos += @sizeOf(T);
        return v;
    }
    fn str(self: *ReadCursor) DecodeError![]const u8 {
        const len = try self.int(u32);
        if (len == absent_len or self.buf.len - self.pos < len) return error.CorruptPack;
        const s = self.buf[self.pos..][0..len];
        self.pos += len;
        return s;
    }
    fn optStr(self: *ReadCursor) DecodeError!?[]const u8 {
        const len = try self.int(u32);
        if (len == absent_len) return null;
        if (self.buf.len - self.pos < len) return error.CorruptPack;
        const s = self.buf[self.pos..][0..len];
        self.pos += len;
        return s;
    }
};

pub const Decoded = struct {
    record: Record,
    /// Bytes consumed from the input (the next record starts here).
    len: usize,
};

/// Decodes the record at the start of `bytes`. Strings borrow from
/// `bytes` (zero-copy — the caller keeps the pack bytes alive as long as
/// the record); the alias/row/exact-version arrays come from `gpa`.
pub fn decodeRecord(gpa: std.mem.Allocator, bytes: []const u8) DecodeError!Decoded {
    if (bytes.len < 4) return error.CorruptPack;
    const total = std.mem.readInt(u32, bytes[0..4], .little);
    if (total < 4 or total > bytes.len) return error.CorruptPack;
    var c: ReadCursor = .{ .buf = bytes[0..total], .pos = 4 };

    const name_hash = try c.int(u64);
    const published_unix = try c.int(u32);
    const cvss_x10 = try c.int(u16);
    const severity_class = std.enums.fromInt(format.SeverityClass, try c.int(u8)) orelse return error.CorruptPack;
    const severity_source = std.enums.fromInt(format.SeveritySource, try c.int(u8)) orelse return error.CorruptPack;
    const eco_string = try c.str();
    const name = try c.str();
    const advisory_id = try c.str();
    const modified = try c.str();
    const summary = try c.optStr();
    const cvss_vector = try c.optStr();

    const alias_count = try c.int(u32);
    if (alias_count > c.buf.len) return error.CorruptPack;
    const aliases = try gpa.alloc([]const u8, alias_count);
    for (aliases) |*a| a.* = try c.str();

    const row_count = try c.int(u32);
    if (row_count > c.buf.len) return error.CorruptPack;
    const rows = try gpa.alloc(Row, row_count);
    for (rows) |*row| {
        const kind = format.rangeKindOf(try c.int(u8)) catch return error.CorruptPack;
        const scheme = scheme_mod.fromByte(try c.int(u8)) catch return error.CorruptPack;
        const flags = try c.int(u8);
        const lo_raw = try c.optStr();
        const hi_raw = try c.optStr();
        const lo_key = try c.optStr();
        const hi_key = try c.optStr();
        const exact_count = try c.int(u32);
        if (exact_count > c.buf.len) return error.CorruptPack;
        const exact = try gpa.alloc(ExactVersion, exact_count);
        for (exact) |*ev| {
            ev.* = .{ .raw = try c.str(), .key = try c.optStr() };
        }
        row.* = .{
            .kind = kind,
            .scheme = scheme,
            .lo_raw = lo_raw,
            .hi_raw = hi_raw,
            .lo_key = lo_key,
            .hi_key = hi_key,
            .lo_is_raw_fallback = flags & row_flag_lo_raw != 0,
            .hi_is_raw_fallback = flags & row_flag_hi_raw != 0,
            .exact_versions = exact,
        };
    }
    if (c.pos != total) return error.CorruptPack;

    return .{
        .record = .{
            .name_hash = name_hash,
            .sub_bucket = subBucketOf(name_hash),
            .eco_string = eco_string,
            .base_eco = baseEcoOf(eco_string),
            .name = name,
            .advisory_id = advisory_id,
            .aliases = aliases,
            .modified = modified,
            .published_unix = published_unix,
            .summary = summary,
            .cvss_vector = cvss_vector,
            .severity_class = severity_class,
            .severity_source = severity_source,
            .cvss_x10 = cvss_x10,
            .rows = rows,
        },
        .len = total,
    };
}

pub const CvssInfo = struct {
    vector: ?[]const u8 = null,
    x10: u16 = 0,
    class: format.SeverityClass = .unknown,
    source: format.SeveritySource = .none,
};

/// Maps OSV's `database_specific.severity` free-text string to a severity
/// bucket, `null` when it doesn't match a known value. Kept in sync with
/// `osv.zig`'s `severityClassFromString` (the online path's equivalent).
/// `pub` since trivy-db ingestion (wave 013) needs the same mapping for
/// trivy-db's own `Severity` string field.
pub fn severityClassFromString(sev: []const u8) ?format.SeverityClass {
    if (std.ascii.eqlIgnoreCase(sev, "low")) return .low;
    if (std.ascii.eqlIgnoreCase(sev, "medium") or std.ascii.eqlIgnoreCase(sev, "moderate")) return .medium;
    if (std.ascii.eqlIgnoreCase(sev, "high")) return .high;
    if (std.ascii.eqlIgnoreCase(sev, "critical")) return .critical;
    return null;
}

/// Picks the CVSS vector/score to store (v3 preferred over v4 when both are
/// present and parse), then decides the severity *class*/`severity_source`
/// separately: `severity_str` (OSV's `database_specific.severity`, or a
/// caller-supplied equivalent) wins over the CVSS-derived class whenever
/// it's present and maps to a known bucket, falling back to the
/// CVSS-derived class otherwise (spec 006 clarification — this now matches
/// `osv.zig`'s `buildVulnerability` online-path precedence exactly; see
/// docs/report-schema.md for the shard-rebuild note this flip implies).
/// The stored CVSS vector/score always reflect the best available CVSS
/// data regardless of which source wins the class, mirroring `osv.zig`
/// keeping `cvss_vector`/`cvss_score` independent of `severity_class`'s
/// winner.
///
/// This is the source-agnostic precedence logic, factored out of
/// `pickCvss` (which unpacks OSV's `OsvAdvisory` shape into these three
/// inputs) so trivy-db ingestion (wave 013) can drive the same precedence
/// from its own `Severity`-string/`CVSS`-map shape without a fake
/// `OsvAdvisory` shim.
pub fn pickCvssCore(severity_str: ?[]const u8, v3_vector: ?[]const u8, v4_vector: ?[]const u8) CvssInfo {
    var result: CvssInfo = .{};
    if (v3_vector) |v| {
        if (cvss.baseScore(v)) |score| {
            result = .{ .vector = v, .x10 = cvss.scoreX10(score), .class = cvss.severityClass(score), .source = .cvss_v3 };
        } else |_| {}
    }
    if (result.vector == null) {
        if (v4_vector) |v| {
            if (cvss.baseScore(v)) |score| {
                result = .{ .vector = v, .x10 = cvss.scoreX10(score), .class = cvss.severityClass(score), .source = .cvss_v4 };
            } else |_| {}
        }
    }

    if (severity_str) |sev| {
        if (severityClassFromString(sev)) |c| {
            return .{ .vector = result.vector, .x10 = result.x10, .class = c, .source = .database_specific };
        }
    }
    return result;
}

fn pickCvss(advisory: OsvAdvisory) CvssInfo {
    var v3_vector: ?[]const u8 = null;
    var v4_vector: ?[]const u8 = null;
    for (advisory.severity) |s| {
        if (std.mem.eql(u8, s.type, "CVSS_V3") and v3_vector == null) v3_vector = s.score;
        if (std.mem.eql(u8, s.type, "CVSS_V4") and v4_vector == null) v4_vector = s.score;
    }

    const severity_str = if (advisory.database_specific) |ds| ds.severity else null;
    return pickCvssCore(severity_str, v3_vector, v4_vector);
}

// ---------------------------------------------------------------------
// design.md §6.1: the interval-sweep algorithm
// ---------------------------------------------------------------------

const EventKind = enum { introduced, fixed, last_affected, limit };
const Event = struct { kind: EventKind, value: []const u8 };

fn flattenEvents(sa: std.mem.Allocator, raw: []const OsvEvent) ![]Event {
    var out: std.ArrayList(Event) = .empty;
    for (raw) |e| {
        if (e.introduced) |v| try out.append(sa, .{ .kind = .introduced, .value = v });
        if (e.fixed) |v| try out.append(sa, .{ .kind = .fixed, .value = v });
        if (e.last_affected) |v| try out.append(sa, .{ .kind = .last_affected, .value = v });
        if (e.limit) |v| try out.append(sa, .{ .kind = .limit, .value = v });
    }
    return out.toOwnedSlice(sa);
}

/// Stable insertion sort by the scheme's native `compare` (event counts per
/// range are tiny — almost always 1-4 — so O(n²) is irrelevant; stability
/// matters for OSV's "should be sorted" events that already arrive in file
/// order and must not be needlessly reordered when they compare equal).
///
/// The literal `"0"` is OSV's "since the beginning" sentinel, not a
/// version, and sorts first unconditionally (`eventLessThan`): under
/// semver/gomod a pre-release of 0.0.0 — every Go pseudo-version
/// `0.0.0-2022...-abcdef` — compares *below* `0` (= `0.0.0`), so ordering
/// by `compare` alone put `fixed 0.0.0-20220412211240-33da011f77ad`
/// ahead of `introduced 0`, the sweep then closed an interval from below
/// nothing and left `introduced 0` pending as an unbounded `.open` row,
/// and every version of golang.org/x/sys matched CVE-2022-29526 (spec 007
/// T005, eclipse-temurin's pebble binary at v0.47.0).
fn stableSortEvents(scheme: Scheme, events: []Event) void {
    var i: usize = 1;
    while (i < events.len) : (i += 1) {
        const key = events[i];
        var j = i;
        while (j > 0 and eventLessThan(scheme, key.value, events[j - 1].value)) : (j -= 1) {
            events[j] = events[j - 1];
        }
        events[j] = key;
    }
}

/// `a < b` for the sweep's sort: the `"0"` sentinel is below everything
/// (and equal only to itself), otherwise the scheme's native order.
fn eventLessThan(scheme: Scheme, a: []const u8, b: []const u8) bool {
    const a_zero = std.mem.eql(u8, a, "0");
    const b_zero = std.mem.eql(u8, b, "0");
    if (a_zero or b_zero) return a_zero and !b_zero;
    return scheme_mod.compare(scheme, a, b) == .lt;
}

test "sweepRange: `introduced 0` stays first even when the fix is a pre-release of 0.0.0 (spec 007 T005)" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const sa = arena_state.allocator();

    // GHSA-p782-xgp4-8hr8 / GO-2022-0493 on golang.org/x/sys, verbatim.
    const events = [_]OsvEvent{
        .{ .introduced = "0" },
        .{ .fixed = "0.0.0-20220412211240-33da011f77ad" },
    };
    var rows: std.ArrayList(Row) = .empty;
    var stats: Stats = .{};
    try sweepRange(sa, sa, .gomod, &events, &rows, &stats);
    // Exactly one interval, `[0, fixed)`: lower bound unbounded, upper the
    // pseudo-version, and no dangling `.open` row.
    try testing.expectEqual(@as(usize, 1), rows.items.len);
    try testing.expectEqual(format.RangeKind.fixed, rows.items[0].kind);
    try testing.expect(rows.items[0].lo_raw == null);
    try testing.expectEqualStrings("0.0.0-20220412211240-33da011f77ad", rows.items[0].hi_raw.?);
    try testing.expect(rows.items[0].hi_key != null);

    // The same shape under strict semver (an npm advisory fixed in a 0.0.0
    // pre-release) and with the events given out of order.
    const reversed = [_]OsvEvent{
        .{ .fixed = "0.0.0-beta.1" },
        .{ .introduced = "0" },
    };
    var rows2: std.ArrayList(Row) = .empty;
    try sweepRange(sa, sa, .semver, &reversed, &rows2, &stats);
    try testing.expectEqual(@as(usize, 1), rows2.items.len);
    try testing.expectEqual(format.RangeKind.fixed, rows2.items[0].kind);
    try testing.expect(rows2.items[0].lo_raw == null);
}

/// `pub` for the same reason as `OsvEvent` above: trivy-db ingestion
/// (wave 013) reuses this exact interval-sweep for language-ecosystem
/// `VulnerableVersions` range strings, per-clause-parsed into `OsvEvent`s,
/// rather than re-deriving the sweep's introduced/fixed/last_affected/
/// limit pairing logic a second time.
pub fn sweepRange(
    gpa: std.mem.Allocator,
    sa: std.mem.Allocator,
    scheme: Scheme,
    raw_events: []const OsvEvent,
    rows: *std.ArrayList(Row),
    stats: *Stats,
) !void {
    const events = try flattenEvents(sa, raw_events);
    stableSortEvents(scheme, events);

    var pending: std.ArrayList([]const u8) = .empty;
    defer pending.deinit(sa);

    for (events) |ev| {
        switch (ev.kind) {
            .introduced => try pending.append(sa, ev.value),
            .fixed, .last_affected, .limit => {
                const kind: format.RangeKind = switch (ev.kind) {
                    .fixed => .fixed,
                    .last_affected => .last_affected,
                    .limit => .limit,
                    .introduced => unreachable,
                };
                if (pending.items.len == 0) {
                    try rows.append(gpa, try makeRow(gpa, scheme, kind, null, ev.value, stats));
                } else {
                    for (pending.items) |lo| try rows.append(gpa, try makeRow(gpa, scheme, kind, lo, ev.value, stats));
                    pending.clearRetainingCapacity();
                }
            },
        }
    }
    for (pending.items) |lo| try rows.append(gpa, try makeRow(gpa, scheme, .open, lo, null, stats));
}

fn makeRow(
    gpa: std.mem.Allocator,
    scheme: Scheme,
    kind: format.RangeKind,
    lo_raw: ?[]const u8,
    hi_raw: ?[]const u8,
    stats: *Stats,
) !Row {
    var row: Row = .{ .kind = kind, .scheme = scheme };
    var fell_back = false;

    const lo_unbounded = lo_raw == null or std.mem.eql(u8, lo_raw.?, "0");
    if (!lo_unbounded) {
        row.lo_raw = try gpa.dupe(u8, lo_raw.?);
        row.lo_key = scheme_mod.encode(gpa, scheme, lo_raw.?) catch null;
        if (row.lo_key == null) {
            row.lo_is_raw_fallback = true;
            fell_back = true;
        }
    }
    if (hi_raw) |hi| {
        row.hi_raw = try gpa.dupe(u8, hi);
        row.hi_key = scheme_mod.encode(gpa, scheme, hi) catch null;
        if (row.hi_key == null) {
            row.hi_is_raw_fallback = true;
            fell_back = true;
        }
    }
    if (fell_back) stats.raw_fallback_rows += 1;
    return row;
}

// ---------------------------------------------------------------------
// RFC 3339 → Unix seconds (informational `ADVISORY.published_unix` only;
// `modified` is always stored as raw text, never parsed)
// ---------------------------------------------------------------------

/// Parses `"YYYY-MM-DDTHH:MM:SS"` (with an optional fractional-seconds
/// suffix and an optional trailing `Z`/`+00:00`-style offset, both
/// ignored) into Unix seconds. Returns `null` for anything else — every
/// OSV timestamp seen in practice is UTC (`Z`), so this covers the corpus
/// without a full RFC 3339 offset parser.
fn parseRfc3339(s: []const u8) ?u32 {
    if (s.len < 19 or s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != ' ') or s[13] != ':' or s[16] != ':')
        return null;
    const year = std.fmt.parseInt(u16, s[0..4], 10) catch return null;
    const month = std.fmt.parseInt(u8, s[5..7], 10) catch return null;
    const day = std.fmt.parseInt(u8, s[8..10], 10) catch return null;
    const hour = std.fmt.parseInt(u8, s[11..13], 10) catch return null;
    const minute = std.fmt.parseInt(u8, s[14..16], 10) catch return null;
    const second = std.fmt.parseInt(u8, s[17..19], 10) catch return null;
    if (month == 0 or month > 12 or day == 0) return null;

    const days = daysFromCivil(year, month, day);
    const secs = days * std.time.epoch.secs_per_day + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + second;
    if (secs < 0 or secs > std.math.maxInt(u32)) return null;
    return @intCast(secs);
}

/// Days since the Unix epoch for a proleptic-Gregorian y/m/d (Howard
/// Hinnant's `days_from_civil`, public domain) — duplicated from
/// `fetch.zig`'s identical private helper (both files are self-contained
/// leaves with no third shared module to hold one copy without expanding
/// this wave's file list beyond its assignment).
fn daysFromCivil(year: u16, month: u8, day: u8) i64 {
    const y: i64 = @as(i64, year) - @intFromBool(month <= 2);
    const era: i64 = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe: i64 = y - era * 400;
    const mp: i64 = @mod(@as(i64, month) + 9, 12);
    const doy: i64 = @divFloor(153 * mp + 2, 5) + @as(i64, day) - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

test "nativeSchemeForBase covers design.md §6.1's table" {
    try testing.expectEqual(Scheme.apk, nativeSchemeForBase("Alpine"));
    try testing.expectEqual(Scheme.dpkg, nativeSchemeForBase("Debian"));
    try testing.expectEqual(Scheme.dpkg, nativeSchemeForBase("Ubuntu"));
    try testing.expectEqual(Scheme.rpm, nativeSchemeForBase("Red Hat"));
    try testing.expectEqual(Scheme.pep440, nativeSchemeForBase("PyPI"));
    try testing.expectEqual(Scheme.maven, nativeSchemeForBase("Maven"));
    try testing.expectEqual(Scheme.gem, nativeSchemeForBase("RubyGems"));
    try testing.expectEqual(Scheme.gomod, nativeSchemeForBase("Go"));
    try testing.expectEqual(Scheme.semver, nativeSchemeForBase("npm"));
    try testing.expectEqual(Scheme.none, nativeSchemeForBase("NuGet"));
}

test "parseRfc3339 parses a UTC timestamp" {
    try testing.expectEqual(@as(?u32, 1_445_412_480), parseRfc3339("2015-10-21T07:28:00Z"));
    try testing.expectEqual(@as(?u32, 0), parseRfc3339("1970-01-01T00:00:00Z"));
    try testing.expectEqual(@as(?u32, null), parseRfc3339("not a date"));
}

fn withZip(gpa: std.mem.Allocator, io: Io, advisories: []const zipcd.ZipEntrySource, cb: fn (gpa: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) anyerror!void) !void {
    const zip_bytes = try zipcd.buildZip(gpa, advisories);
    defer gpa.free(zip_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });

    var read_buf: [8192]u8 = undefined;
    const file = try tmp.dir.openFile(io, "all.zip", .{ .mode = .read_only });
    defer file.close(io);
    var fr = file.reader(io, &read_buf);

    const entries = try zipcd.list(gpa, &fr);
    defer {
        for (entries) |e| gpa.free(e.name);
        gpa.free(entries);
    }

    // `cb` receives an arena allocator standing in for one parse task's own
    // arena (Constitution II): every `Record`/string it allocates is freed
    // in one shot here, exactly like the parent deinit-ing a task's arena
    // after merging its slot.
    var task_arena: std.heap.ArenaAllocator = .init(gpa);
    defer task_arena.deinit();
    try cb(task_arena.allocator(), &fr, entries);
}

test "partitionEntries: simple fixed range" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"libfoo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            const rec = out.items[0];
            try testing.expectEqualStrings("libfoo", rec.name);
            try testing.expectEqual(@as(usize, 1), rec.rows.len);
            try testing.expectEqual(format.RangeKind.fixed, rec.rows[0].kind);
            try testing.expectEqual(@as(?[]const u8, null), rec.rows[0].lo_key);
            try testing.expect(rec.rows[0].hi_key != null);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: multiple introduced before one closer" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-2","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Alpine:v3.20","name":"libbar"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"introduced":"2.0"},{"fixed":"2.5"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            try testing.expectEqual(@as(usize, 2), out.items[0].rows.len);
            for (out.items[0].rows) |row| try testing.expectEqual(format.RangeKind.fixed, row.kind);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-2.json", .data = adv }}, Cb.run);
}

test "partitionEntries: last_affected inclusive kind" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"GHSA-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"Django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"last_affected":"1.9"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqualStrings("django", out.items[0].name); // PEP 503 casefold
            try testing.expectEqual(format.RangeKind.last_affected, out.items[0].rows[0].kind);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: versions[] enumeration with no ranges" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"PYSEC-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"foo"},"versions":["1.0","1.1","1.2"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items[0].rows.len);
            try testing.expectEqual(format.RangeKind.exact_list, out.items[0].rows[0].kind);
            try testing.expectEqual(@as(usize, 3), out.items[0].rows[0].exact_versions.len);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "PYSEC-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: withdrawn advisory is excluded entirely" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-3","modified":"2024-01-01T00:00:00Z","withdrawn":"2024-02-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"libfoo"},"versions":["1.0"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 0), out.items.len);
            try testing.expectEqual(@as(u32, 1), stats.withdrawn_count);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-3.json", .data = adv }}, Cb.run);
}

test "partitionEntries (spec 006 T017): database_specific.severity wins over a co-present CVSS-derived class" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H scores 9.8 (critical) on
    // its own — `database_specific.severity: "MEDIUM"` must now win (this
    // used to prefer the CVSS-derived `.critical` class; osv.zig's online
    // path already preferred `database_specific.severity`, see its
    // "database_specific.severity wins over a co-present CVSS-derived
    // class" test — this mirrors it for the local-db build path).
    const adv =
        \\{"id":"GHSA-3","modified":"2024-01-01T00:00:00Z","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"database_specific":{"severity":"MEDIUM"},"affected":[{"package":{"ecosystem":"PyPI","name":"libbaz"},"versions":["1.0"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            const rec = out.items[0];
            try testing.expectEqual(format.SeverityClass.medium, rec.severity_class);
            try testing.expectEqual(format.SeveritySource.database_specific, rec.severity_source);
            // The CVSS vector/score are still surfaced even though
            // `database_specific` won the class (mirrors osv.zig keeping
            // `cvss_vector`/`cvss_score` independent of the class winner).
            try testing.expectEqualStrings(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                rec.cvss_vector.?,
            );
            try testing.expectEqual(@as(u16, 98), rec.cvss_x10);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-3.json", .data = adv }}, Cb.run);
}

test "partitionEntries: GIT range is dropped and counted" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"GHSA-2","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/foo/bar"},"ranges":[{"type":"GIT","events":[{"introduced":"abcdef"},{"fixed":"123456"}]},{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(u32, 1), stats.dropped_git_ranges);
            try testing.expectEqual(@as(usize, 1), out.items[0].rows.len);
            // A Go SEMVER range is stored under Go's own scheme (spec 007 T005).
            try testing.expectEqual(Scheme.gomod, out.items[0].rows[0].scheme);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-2.json", .data = adv }}, Cb.run);
}

test "partitionEntries: SEMVER ranges use gomod for Go and strict semver elsewhere (spec 007 T005)" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Shape of GO-2025-3563 (stdlib, CVE-2025-22871) and of an npm advisory.
    const go_adv =
        \\{"id":"GO-2025-3563","modified":"2025-04-08T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.23.8"},{"introduced":"1.24.0-0"},{"fixed":"1.24.2"}]}]}]}
    ;
    const npm_adv =
        \\{"id":"GHSA-npm-1","modified":"2025-04-08T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 2), out.items.len);
            for (out.items) |rec| {
                try testing.expect(rec.rows.len >= 1);
                const want: Scheme = if (std.mem.eql(u8, rec.name, "stdlib")) .gomod else .semver;
                for (rec.rows) |row| try testing.expectEqual(want, row.scheme);
            }
            // Every stdlib bound encoded (the `1.24.0-0` pre-release marker included):
            // nothing fell back to a raw row.
            try testing.expectEqual(@as(u32, 0), stats.raw_fallback_rows);
        }
    };
    try withZip(gpa, io, &.{ .{ .name = "GO-2025-3563.json", .data = go_adv }, .{ .name = "GHSA-npm-1.json", .data = npm_adv } }, Cb.run);
}

fn expectRecordsEqual(a: Record, b: Record) !void {
    try testing.expectEqual(a.name_hash, b.name_hash);
    try testing.expectEqual(a.sub_bucket, b.sub_bucket);
    try testing.expectEqualStrings(a.eco_string, b.eco_string);
    try testing.expectEqualStrings(a.base_eco, b.base_eco);
    try testing.expectEqualStrings(a.name, b.name);
    try testing.expectEqualStrings(a.advisory_id, b.advisory_id);
    try testing.expectEqualStrings(a.modified, b.modified);
    try testing.expectEqual(a.published_unix, b.published_unix);
    try testing.expectEqual(a.summary == null, b.summary == null);
    if (a.summary) |s| try testing.expectEqualStrings(s, b.summary.?);
    try testing.expectEqual(a.cvss_vector == null, b.cvss_vector == null);
    if (a.cvss_vector) |s| try testing.expectEqualStrings(s, b.cvss_vector.?);
    try testing.expectEqual(a.severity_class, b.severity_class);
    try testing.expectEqual(a.severity_source, b.severity_source);
    try testing.expectEqual(a.cvss_x10, b.cvss_x10);
    try testing.expectEqual(a.aliases.len, b.aliases.len);
    for (a.aliases, b.aliases) |x, y| try testing.expectEqualStrings(x, y);
    try testing.expectEqual(a.rows.len, b.rows.len);
    for (a.rows, b.rows) |x, y| {
        try testing.expectEqual(x.kind, y.kind);
        try testing.expectEqual(x.scheme, y.scheme);
        try testing.expectEqual(x.lo_is_raw_fallback, y.lo_is_raw_fallback);
        try testing.expectEqual(x.hi_is_raw_fallback, y.hi_is_raw_fallback);
        inline for (.{ "lo_raw", "hi_raw", "lo_key", "hi_key" }) |f| {
            const xv = @field(x, f);
            const yv = @field(y, f);
            try testing.expectEqual(xv == null, yv == null);
            if (xv) |s| try testing.expectEqualStrings(s, yv.?);
        }
        try testing.expectEqual(x.exact_versions.len, y.exact_versions.len);
        for (x.exact_versions, y.exact_versions) |ex, ey| {
            try testing.expectEqualStrings(ex.raw, ey.raw);
            try testing.expectEqual(ex.key == null, ey.key == null);
            if (ex.key) |k| try testing.expectEqualStrings(k, ey.key.?);
        }
    }
}

test "encodeRecord/decodeRecord round-trip every field, including raw-fallback flags and exact lists" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const exact = [_]ExactVersion{ .{ .raw = "1.0", .key = "\x01\x00" }, .{ .raw = "weird", .key = null } };
    const rows = [_]Row{
        .{ .kind = .fixed, .scheme = .dpkg, .hi_raw = "1.2.3-1", .hi_key = "\x02\x03", .lo_raw = "0.9", .lo_key = null, .lo_is_raw_fallback = true },
        .{ .kind = .open, .scheme = .dpkg, .lo_raw = "2.0", .lo_key = "\x02" },
        .{ .kind = .exact_list, .scheme = .dpkg, .exact_versions = &exact },
    };
    const h = std.hash.XxHash3.hash(format.hash_seed, "libfoo");
    const rec: Record = .{
        .name_hash = h,
        .sub_bucket = subBucketOf(h),
        .eco_string = "Debian:12",
        .base_eco = "Debian",
        .name = "libfoo",
        .advisory_id = "DSA-1",
        .aliases = &.{ "CVE-2024-1", "GHSA-x" },
        .modified = "2024-01-01T00:00:00Z",
        .published_unix = 1234,
        .summary = "a summary",
        .cvss_vector = null,
        .severity_class = .high,
        .severity_source = .database_specific,
        .cvss_x10 = 75,
        .rows = &rows,
    };
    const size = encodedSize(rec);
    const buf = try a.alloc(u8, size + 8);
    encodeRecord(buf[0..size], rec);
    const dec = try decodeRecord(a, buf);
    try testing.expectEqual(size, dec.len);
    try expectRecordsEqual(rec, dec.record);

    // Truncation is caught, never read past.
    try testing.expectError(error.CorruptPack, decodeRecord(a, buf[0 .. size - 1]));
}

test "partitionSliceToPacks: records land in packs grouped by sub-bucket, directory and eco counts agree with an in-memory parse" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Several packages so more than one sub-bucket is populated, plus a
    // multi-ecosystem advisory that the `base_eco_filter` must drop.
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var sources: std.ArrayList(zipcd.ZipEntrySource) = .empty;
    for (0..40) |i| {
        const json = try std.fmt.allocPrint(a,
            \\{{"id":"DSA-{d}","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2024-{d}"],"affected":[{{"package":{{"ecosystem":"Debian:1{d}","name":"pkg-{d}"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"1.{d}"}}]}}]}}]}}
        , .{ i, i, i % 2, i, i });
        try sources.append(a, .{ .name = try std.fmt.allocPrint(a, "DSA-{d}.json", .{i}), .data = json });
    }
    try sources.append(a, .{ .name = "GHSA-multi.json", .data =
        \\{"id":"GHSA-multi","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"shared"},"versions":["1.0"]},{"package":{"ecosystem":"Alpine:v3.20","name":"shared"},"versions":["1.0"]}]}
    });

    const zip_bytes = try zipcd.buildZip(a, sources.items);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });
    const pack_dir = try tmp.dir.createDirPathOpen(io, "packs", .{});
    defer @constCast(&pack_dir).close(io);

    var read_buf: [8192]u8 = undefined;
    const file = try tmp.dir.openFile(io, "all.zip", .{ .mode = .read_only });
    defer file.close(io);
    var fr = file.reader(io, &read_buf);
    const entries = try zipcd.list(a, &fr);

    // A tiny buffer forces several packs out of this one slice.
    var writer = try PackWriter.init(gpa, a, io, pack_dir, 3, 64 * 1024);
    defer writer.deinit();
    var counts: EcoCounts = .init(a);
    var stats: Stats = .{};
    try partitionSliceToPacks(gpa, &fr, entries, "Debian", &writer, &counts, &stats);
    const packs = try writer.toOwnedPacks();
    try testing.expect(packs.len >= 1);
    try testing.expectEqual(@as(u32, 41), stats.advisory_count);
    try testing.expectEqual(@as(u32, 20), counts.get("Debian:10").?);
    try testing.expectEqual(@as(u32, 21), counts.get("Debian:11").? + counts.get("Debian:12").?);
    try testing.expect(counts.get("Alpine:v3.20") == null);

    // Reference: the same slice parsed in memory.
    try fr.seekTo(0);
    var reference: std.ArrayList(Record) = .empty;
    var ref_stats: Stats = .{};
    try partitionEntries(a, a, &fr, entries, &reference, &ref_stats);
    var expected_by_bucket: [sub_bucket_count]u32 = @splat(0);
    var expected_total: usize = 0;
    for (reference.items) |rec| {
        if (!std.mem.eql(u8, rec.base_eco, "Debian")) continue;
        expected_by_bucket[rec.sub_bucket] += 1;
        expected_total += 1;
    }

    // Every pack: name pattern, directory monotone and consistent with the
    // file, every record inside bucket `b`'s range really hashes to `b`.
    var got_by_bucket: [sub_bucket_count]u32 = @splat(0);
    var got_total: usize = 0;
    for (packs, 0..) |p, seq| {
        var name_buf: [32]u8 = undefined;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&name_buf, "p03-{d:0>4}.pack", .{seq}), p.name);
        const bytes = try pack_dir.readFileAlloc(io, p.name, a, .unlimited);
        const header = std.mem.bytesToValue(PackHeader, bytes[0..@sizeOf(PackHeader)]);
        try testing.expectEqualSlices(u8, &pack_magic, &header.magic);
        try testing.expectEqual(@as(u64, header.data_len), bytes.len - pack_data_off);
        try testing.expectEqual(@as(u32, 0), p.dir[0]);
        try testing.expectEqual(header.data_len, p.dir[sub_bucket_count]);
        for (0..pack_dir_entries) |d| {
            const on_disk = std.mem.readInt(u32, bytes[@sizeOf(PackHeader) + d * 4 ..][0..4], .little);
            try testing.expectEqual(p.dir[d], on_disk);
        }
        for (0..sub_bucket_count) |b| {
            try testing.expect(p.dir[b] <= p.dir[b + 1]);
            const r = p.range(@intCast(b), @intCast(b));
            var pos: usize = 0;
            const data = bytes[pack_data_off + r.off ..][0..r.len];
            while (pos < data.len) {
                const dec = try decodeRecord(a, data[pos..]);
                try testing.expectEqual(@as(u16, @intCast(b)), dec.record.sub_bucket);
                try testing.expectEqualStrings("Debian", dec.record.base_eco);
                got_by_bucket[b] += 1;
                got_total += 1;
                pos += dec.len;
            }
        }
    }
    try testing.expectEqual(expected_total, got_total);
    try testing.expectEqualSlices(u32, &expected_by_bucket, &got_by_bucket);
}
