//! `Db.open`/`Db.close` — the read path's entry point (design.md §3.5, §5,
//! §7.4). Reads `CURRENT`, pins one generation by mapping its manifest
//! read-only, and exposes exactly the mechanism `match.zig` needs to route
//! and probe: an ecosystem-string resolver, per-base-ecosystem sub-bucket
//! routing, and on-demand shard mapping. No locks, no reader-side mutable
//! state beyond the open fds/mappings this process itself created
//! (design.md §5.4/§7.4 — a reader never writes, locks, or lists anything).
//!
//! Deviation from a literal reading of design.md §5.1 (flagged per the
//! task's "say so explicitly" instruction): the signature given for this
//! wave is `Db.open(allocator, io, db_dir: []const u8, options) !Db`,
//! without design.md's `needed_base_ecosystems` parameter (design's own
//! diagram opens exactly the shards a caller already knows it needs, using
//! knowledge from an earlier scan stage this module doesn't have). Given
//! that signature, `Db.open` here maps *only* `MANIFEST.swivym` eagerly;
//! shard files are opened **lazily**, on `ensureShardOpen`, which
//! `match.zig` calls — serially, before spawning any match task — for
//! exactly the shard rows its routing phase found packages destined for.
//! This reaches the same "only shards actually needed by a query" property
//! design.md asks for, just discovered one step later and by the caller
//! (`match.zig`) rather than by `Db.open` itself; it costs nothing extra
//! (routing only reads the tiny manifest-derived routing table, never a
//! shard file) and needs no format change.

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const manifest_mod = @import("manifest.zig");
const current_mod = @import("current.zig");

pub const OpenOptions = struct {
    /// When set, `Db.open` returns `error.DatabaseStale` if the pinned
    /// generation's `built_unix_ns` is older than this many nanoseconds
    /// (FR-010's `--db-max-age`, default 7 days — the default lives in the
    /// caller, e.g. `scanner.zig`/`main.zig`, not here: this module has no
    /// opinion on defaults, only on the comparison).
    max_age_ns: ?u64 = null,
};

/// One base ecosystem's exact-ecosystem-string resolution result
/// (design.md §4.3): `eco_id = null` means "the bare base string was
/// queried — match every run of the package, not just one exact
/// ecosystem".
pub const EcoResolution = struct {
    base_eco_id: u16,
    eco_id: ?u16,
};

/// `Db.resolveEcosystemPrefix`'s answer: one base ecosystem and the exact
/// ecosystem ids (ascending) whose names share the queried prefix.
pub const PrefixResolution = struct {
    base_eco_id: u16,
    eco_ids: []const u16,
};

/// One opened, verified shard file: a read-only mapping plus its checked
/// header and section table. Every accessor bounds-checks against the
/// mapping's own length (never trusts the header's counts blindly).
pub const ShardView = struct {
    mmap: Io.File.MemoryMap,
    header: format.ShardHeader,
    section_table: [format.shard_section_count]format.SectionEntry,

    pub fn bytes(self: *const ShardView) []const u8 {
        return self.mmap.memory;
    }

    pub fn section(self: *const ShardView, s: format.Section) format.Error![]const u8 {
        return format.sectionBytes(self.mmap.memory, &self.section_table, @intFromEnum(s));
    }

    pub fn buckets(self: *const ShardView) format.Error![]const format.BucketEntry {
        return format.sliceAt(format.BucketEntry, try self.section(.buckets), 0, self.header.bucket_count);
    }
    pub fn pkgs(self: *const ShardView) format.Error![]const format.PkgRow {
        return format.sliceAt(format.PkgRow, try self.section(.pkg), 0, self.header.package_count);
    }
    pub fn namesBytes(self: *const ShardView) format.Error![]const u8 {
        return self.section(.names);
    }
    pub fn runs(self: *const ShardView) format.Error![]const format.RunRow {
        return format.sliceAt(format.RunRow, try self.section(.runs), 0, self.header.run_count);
    }
    pub fn ranges(self: *const ShardView) format.Error![]const format.RangeRow {
        return format.sliceAt(format.RangeRow, try self.section(.ranges), 0, self.header.range_count);
    }
    pub fn keysBytes(self: *const ShardView) format.Error![]const u8 {
        return self.section(.keys);
    }
    pub fn listsBytes(self: *const ShardView) format.Error![]const u8 {
        return self.section(.lists);
    }
    pub fn advisories(self: *const ShardView) format.Error![]const format.AdvisoryRow {
        return format.sliceAt(format.AdvisoryRow, try self.section(.advisory), 0, self.header.advisory_count);
    }
    pub fn aliasesBytes(self: *const ShardView) format.Error![]const u8 {
        return self.section(.aliases);
    }
    pub fn stringsBytes(self: *const ShardView) format.Error![]const u8 {
        return self.section(.strings);
    }
    pub fn rangeRaw(self: *const ShardView) format.Error![]const format.RangeRawRow {
        return format.sliceAt(format.RangeRawRow, try self.section(.range_raw), 0, self.header.range_count);
    }
    pub fn pageCrc(self: *const ShardView) format.Error![]const u32 {
        return format.sliceAt(u32, try self.section(.page_crc), 0, self.header.page_count);
    }

    /// Byte offset of body page `page_idx` within `mmap.memory` (design.md
    /// §3.5: body page `k` is file range
    /// `[shard_body_off + 4096k, shard_body_off + 4096(k+1))`).
    pub fn pageByteRange(page_idx: u32) struct { start: usize, end: usize } {
        const start = format.shard_body_off + @as(u64, page_idx) * format.shard_page_size;
        return .{ .start = @intCast(start), .end = @intCast(start + format.shard_page_size) };
    }
};

/// The immutable, per-scan handle a read path opens once (design.md §5.1)
/// and every match task then reads through `*const Db` — nothing in `Db`
/// is written again after `open` returns (Constitution II: the parent
/// finishes building it before any task is spawned).
pub const Db = struct {
    gpa: std.mem.Allocator,
    io: Io,
    generation: u64,
    gen_dir: Io.Dir,
    manifest_mmap: Io.File.MemoryMap,
    manifest: manifest_mod.Manifest,

    /// Base ecosystem string (e.g. `"Debian"`) -> `base_eco_id`.
    base_by_name: std.StringHashMapUnmanaged(u16) = .empty,
    /// Exact ecosystem string (e.g. `"Debian:12"`) -> its resolution.
    eco_by_name: std.StringHashMapUnmanaged(EcoResolution) = .empty,
    /// `base_eco_id` -> its name string (for shard directory slugs).
    base_names: std.AutoHashMapUnmanaged(u16, []const u8) = .empty,
    /// `base_eco_id` -> 1024-entry sub-bucket -> row-index-into-
    /// `manifest.shards` routing table (design.md §4.1/§4.5).
    shard_of: std.AutoHashMapUnmanaged(u16, [1024]u32) = .empty,
    /// Opened shards, keyed by row index into `manifest.shards`. Only
    /// mutated by `ensureShardOpen`, which callers must serialise (no
    /// concurrent task calls it — see this file's top doc comment).
    shards: std.AutoHashMapUnmanaged(u32, ShardView) = .empty,

    /// Sentinel: no shard owns this sub-bucket (a corrupt/inconsistent
    /// manifest — every sub-bucket of every base ecosystem must be owned
    /// by exactly one of its shards).
    pub const no_shard: u32 = 0xFFFF_FFFF;

    pub fn resolveEcosystem(self: *const Db, eco_string: []const u8) ?EcoResolution {
        if (self.eco_by_name.get(eco_string)) |r| return r;
        if (self.base_by_name.get(eco_string)) |base_id| return .{ .base_eco_id = base_id, .eco_id = null };
        return null;
    }

    /// Every exact ecosystem whose name is `prefix` followed by `:` — the
    /// third resolution step after `resolveEcosystem`'s exact and bare-base
    /// lookups (spec 007 T005). Red Hat is the case that needs it: OSV
    /// files RHEL advisories per channel (`Red Hat:enterprise_linux:9::
    /// baseos`, `::appstream`, `::crb`, ...) while an image only knows it
    /// is RHEL 9, so `osrelease.zig` asks for `Red Hat:enterprise_linux:9`
    /// and the match considers all of that stream's channels — and none of
    /// `Red Hat:rhel_eus:9.4::*` or another product's. The ids are
    /// `arena`-owned, ascending; `null` when nothing matches. The scan is
    /// linear over the exact-ecosystem table (a few thousand names), once
    /// per package that needs it — well below the cost of one shard probe.
    pub fn resolveEcosystemPrefix(self: *const Db, arena: std.mem.Allocator, prefix: []const u8) !?PrefixResolution {
        var ids: std.ArrayList(u16) = .empty;
        var base: ?u16 = null;
        var it = self.eco_by_name.iterator();
        while (it.next()) |entry| {
            const name = entry.key_ptr.*;
            if (name.len <= prefix.len + 1) continue;
            if (!std.mem.startsWith(u8, name, prefix) or name[prefix.len] != ':') continue;
            const res = entry.value_ptr.*;
            const eco_id = res.eco_id orelse continue;
            if (base) |b| {
                if (b != res.base_eco_id) return error.CorruptDb;
            } else base = res.base_eco_id;
            try ids.append(arena, eco_id);
        }
        if (ids.items.len == 0) return null;
        std.mem.sort(u16, ids.items, {}, std.sort.asc(u16));
        return .{ .base_eco_id = base.?, .eco_ids = ids.items };
    }

    /// Which shard row (index into `manifest.shards`) owns `sub_bucket`
    /// for `base_eco_id`, or `no_shard` if `base_eco_id` is unknown or the
    /// manifest is inconsistent.
    pub fn shardRowFor(self: *const Db, base_eco_id: u16, sub_bucket: u16) u32 {
        const table = self.shard_of.get(base_eco_id) orelse return no_shard;
        return table[sub_bucket];
    }

    /// Opens and verifies shard row `shard_row_idx` if not already open,
    /// and returns a stable pointer to it. **Must be called serially**
    /// (single caller, no concurrent tasks) — it is the one place this
    /// struct's otherwise-immutable-after-open state still mutates
    /// (design.md §5.1 step 4/5, adapted per this file's top doc comment).
    /// Once every shard a scan needs has been opened this way, `shardView`
    /// below gives every match task safe read-only access to the result.
    pub fn ensureShardOpen(self: *Db, shard_row_idx: u32) !*const ShardView {
        if (self.shards.getPtr(shard_row_idx)) |v| return v;

        if (shard_row_idx >= self.manifest.shards.len) return error.CorruptDb;
        const row = self.manifest.shards[shard_row_idx];
        const base_name = self.base_names.get(row.base_eco_id) orelse return error.CorruptDb;

        const slug = try slugAlloc(self.gpa, base_name);
        defer self.gpa.free(slug);

        var name_buf: [64]u8 = undefined;
        const file_name = try std.fmt.bufPrint(&name_buf, "s{d:0>3}.swivys", .{row.shard_index});

        var eco_dir = try self.gen_dir.openDir(self.io, slug, .{});
        defer eco_dir.close(self.io);

        const file = try eco_dir.openFile(self.io, file_name, .{ .mode = .read_only });
        errdefer file.close(self.io);
        const st = try file.stat(self.io);
        const len = std.math.cast(usize, st.size) orelse return error.CorruptDb;
        if (len != row.file_len) return error.CorruptDb;

        var mmap = try Io.File.MemoryMap.create(self.io, file, .{
            .len = len,
            .protection = .{ .read = true, .write = false },
            .populate = false,
        });
        errdefer mmap.destroy(self.io);
        file.close(self.io); // the mapping keeps the inode alive (design.md §5.1 step 4)

        if (mmap.memory.len < @sizeOf(format.ShardHeader)) return error.CorruptDb;
        const header = std.mem.bytesToValue(format.ShardHeader, mmap.memory[0..@sizeOf(format.ShardHeader)]);

        if (!std.mem.eql(u8, header.magic[0..3], "Z2S") or header.magic[3] != format.format_major) return error.CorruptDb;
        if (header.header_len != @sizeOf(format.ShardHeader)) return error.CorruptDb;
        if (header.byte_order != format.byte_order_marker) return error.CorruptDb;
        if (!format.verifyCrc32c(std.mem.asBytes(&header)[0..160], header.header_crc32c)) return error.CorruptDb;
        if (header.base_eco_id != row.base_eco_id or header.shard_index != row.shard_index) return error.CorruptDb;
        if (header.bucket_lo != row.bucket_lo or header.bucket_hi != row.bucket_hi) return error.CorruptDb;
        if (header.hash_algo != self.manifest.header.hash_algo or
            header.name_norm_version != self.manifest.header.name_norm_version or
            header.encoders_version != self.manifest.header.encoders_version) return error.CorruptDb;
        if (header.built_generation != row.built_generation) return error.CorruptDb;
        if (header.file_len != row.file_len or header.file_len != len) return error.CorruptDb;
        if (!std.mem.eql(u8, &header.body_blake3, &row.body_blake3)) return error.CorruptDb; // no rehash (§3.4)
        if (header.page_crc_crc32c != row.page_crc_crc32c) return error.CorruptDb;

        const section_table = std.mem.bytesToValue(
            [format.shard_section_count]format.SectionEntry,
            mmap.memory[format.shard_section_table_off..][0 .. format.shard_section_count * @sizeOf(format.SectionEntry)],
        );

        var view: ShardView = .{ .mmap = mmap, .header = header, .section_table = section_table };
        // Bounds-check every defined section and CRC the PAGE_CRC table
        // itself, per design.md §5.1 step 4.
        inline for (0..12) |i| _ = try view.section(@enumFromInt(i));
        const page_crc_bytes = try view.section(.page_crc);
        if (!format.verifyCrc32c(page_crc_bytes, header.page_crc_crc32c)) return error.CorruptDb;

        try self.shards.put(self.gpa, shard_row_idx, view);
        return self.shards.getPtr(shard_row_idx).?;
    }

    /// Read-only lookup of an already-opened shard. Safe to call
    /// concurrently from match tasks once the serial `ensureShardOpen`
    /// pass has finished (no further mutation of `self.shards` occurs).
    pub fn shardView(self: *const Db, shard_row_idx: u32) ?*const ShardView {
        return self.shards.getPtr(shard_row_idx);
    }

    pub fn close(self: *Db) void {
        var it = self.shards.valueIterator();
        while (it.next()) |v| v.mmap.destroy(self.io);
        self.shards.deinit(self.gpa);
        self.shard_of.deinit(self.gpa);
        self.base_names.deinit(self.gpa);
        self.eco_by_name.deinit(self.gpa);
        self.base_by_name.deinit(self.gpa);
        self.manifest_mmap.destroy(self.io);
        self.gen_dir.close(self.io);
    }
};

fn slugAlloc(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    const out = try gpa.dupe(u8, name);
    for (out) |*c| {
        if (c.* == ' ' or c.* == ':' or c.* == '/') c.* = '_';
    }
    return out;
}

/// A generation the writer flipped `CURRENT` away from mid-open (design.md
/// §5.1 step 6, §7.4): the caller re-reads `CURRENT` to tell a genuine
/// race (retry) from real corruption (`CorruptDb`).
const GenerationRace = error{GenerationRace};

const Opened = struct {
    gen_dir: Io.Dir,
    mmap: Io.File.MemoryMap,
    manifest: manifest_mod.Manifest,
};

fn openOnce(io: Io, db_dir: Io.Dir, current: format.Current) !Opened {
    var gen_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&gen_buf, current.generation);

    var gen_dir = db_dir.openDir(io, gen_name, .{}) catch |err| switch (err) {
        error.FileNotFound => return error.GenerationRace,
        else => |e| return e,
    };
    errdefer gen_dir.close(io);

    const file = gen_dir.openFile(io, "MANIFEST.swivym", .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return error.GenerationRace,
        else => |e| return e,
    };
    errdefer file.close(io);

    const st = try file.stat(io);
    const len = std.math.cast(usize, st.size) orelse return error.CorruptDb;

    var mmap = try Io.File.MemoryMap.create(io, file, .{
        .len = len,
        .protection = .{ .read = true, .write = false },
        .populate = false,
    });
    errdefer mmap.destroy(io);
    file.close(io);

    const parsed = manifest_mod.parse(mmap.memory) catch return error.CorruptDb;
    if (parsed.header.generation != current.generation) return error.CorruptDb;
    if (mmap.memory.len != current.manifest_len or !format.verifyBlake3(mmap.memory, current.manifest_blake3)) {
        return error.GenerationRace;
    }

    return .{ .gen_dir = gen_dir, .mmap = mmap, .manifest = parsed };
}

/// Opens the database at `db_dir` (design.md §5.1). Retries up to 8 rounds
/// on a detected publish race (§7.4); gives up with `error.DbUnavailable`.
pub fn open(gpa: std.mem.Allocator, io: Io, db_dir: []const u8, options: OpenOptions) !Db {
    var dir = Io.Dir.cwd().openDir(io, db_dir, .{}) catch |err| switch (err) {
        error.FileNotFound => return error.NoDatabase,
        else => |e| return e,
    };
    defer dir.close(io);

    var round: usize = 0;
    while (true) : (round += 1) {
        if (round >= 8) return error.DbUnavailable;

        const current = try current_mod.read(io, dir);
        const opened = openOnce(io, dir, current) catch |err| switch (err) {
            error.GenerationRace => {
                const now = current_mod.read(io, dir) catch |err2| switch (err2) {
                    error.NoDatabase => return error.NoDatabase,
                    else => |e2| return e2,
                };
                if (now.generation != current.generation) continue;
                return error.CorruptDb;
            },
            else => |e| return e,
        };

        if (options.max_age_ns) |max_age| {
            const now_ns: i96 = Io.Clock.real.now(io).nanoseconds;
            const built_ns: i96 = @intCast(opened.manifest.header.built_unix_ns);
            const age_ns = now_ns - built_ns;
            if (age_ns > @as(i96, @intCast(max_age))) {
                var opened_mut = opened;
                opened_mut.mmap.destroy(io);
                opened_mut.gen_dir.close(io);
                return error.DatabaseStale;
            }
        }

        var db: Db = .{
            .gpa = gpa,
            .io = io,
            .generation = current.generation,
            .gen_dir = opened.gen_dir,
            .manifest_mmap = opened.mmap,
            .manifest = opened.manifest,
        };
        errdefer db.close();

        for (db.manifest.base_ecos) |base| {
            const name = try db.manifest.name(base.name_off);
            try db.base_by_name.put(gpa, name, base.base_eco_id);
            try db.base_names.put(gpa, base.base_eco_id, name);

            const shard_first = base.shard_first;
            const shard_end = std.math.add(u32, shard_first, base.shard_count) catch return error.CorruptDb;
            if (shard_end > db.manifest.shards.len) return error.CorruptDb;

            var table: [1024]u32 = [_]u32{Db.no_shard} ** 1024;
            for (db.manifest.shards[shard_first..shard_end], shard_first..) |srow, row_idx| {
                var b: u32 = srow.bucket_lo;
                while (true) : (b += 1) {
                    if (b >= 1024) return error.CorruptDb;
                    table[b] = @intCast(row_idx);
                    if (b == srow.bucket_hi) break;
                }
            }
            try db.shard_of.put(gpa, base.base_eco_id, table);
        }

        for (db.manifest.ecos) |eco| {
            const name = try db.manifest.name(eco.name_off);
            try db.eco_by_name.put(gpa, name, .{ .base_eco_id = eco.base_eco_id, .eco_id = eco.eco_id });
        }

        return db;
    }
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const testutil = @import("testutil.zig");

/// `testing.tmpDir` returns only an already-open `Io.Dir` handle, not a
/// path string — but `Db.open` (matching this wave's given signature)
/// takes a `db_dir: []const u8` it resolves itself relative to `cwd()`.
/// `tmpDir` always creates its directory at `.zig-cache/tmp/<sub_path>`
/// relative to `cwd()` (see `std.testing.tmpDir`'s implementation), so
/// that's the path every test below hands to `open`.
fn tmpDirPath(buf: []u8, tmp: *testing.TmpDir) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
}

test "open: no CURRENT file is error.NoDatabase" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = try tmpDirPath(&path_buf, &tmp);

    try testing.expectError(error.NoDatabase, open(testing.allocator, io, path, .{}));
}

test "open: a missing db_dir itself is error.NoDatabase" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const base = try tmpDirPath(&path_buf, &tmp);
    var no_such_buf: [std.fs.max_path_bytes]u8 = undefined;
    const no_such = try std.fmt.bufPrint(&no_such_buf, "{s}/does-not-exist", .{base});

    try testing.expectError(error.NoDatabase, open(testing.allocator, io, no_such, .{}));
}

test "open/close round-trip against a hand-built fixture database" {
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
                .packages = &.{
                    .{
                        .name = "openssl",
                        .runs = &.{.{
                            .eco_id = 0,
                            .scheme = .dpkg,
                            .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }},
                        }},
                    },
                },
                .advisories = &.{.{ .id = "DSA-9999-1" }},
            },
        },
    });

    var tmp_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = try tmpDirPath(&tmp_path_buf, &tmp);

    var db = try open(testing.allocator, io, tmp_path, .{});
    defer db.close();

    try testing.expectEqual(@as(u64, 1), db.generation);
    const res = db.resolveEcosystem("Debian:12").?;
    try testing.expectEqual(@as(u16, 0), res.base_eco_id);
    try testing.expectEqual(@as(?u16, 0), res.eco_id);

    const res_base = db.resolveEcosystem("Debian").?;
    try testing.expectEqual(@as(?u16, null), res_base.eco_id);

    try testing.expectEqual(@as(?EcoResolution, null), db.resolveEcosystem("NoSuchEcosystem"));

    // Prefix resolution (spec 007 T005): `Debian` + `:` matches `Debian:12`;
    // a prefix that is a proper prefix of a name but not up to a `:` does
    // not (`Debian:1`), nor does an unknown one.
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const pre = (try db.resolveEcosystemPrefix(arena_state.allocator(), "Debian")).?;
    try testing.expectEqual(@as(u16, 0), pre.base_eco_id);
    try testing.expectEqualSlices(u16, &.{0}, pre.eco_ids);
    try testing.expect((try db.resolveEcosystemPrefix(arena_state.allocator(), "Debian:1")) == null);
    try testing.expect((try db.resolveEcosystemPrefix(arena_state.allocator(), "Debian:12")) == null);
    try testing.expect((try db.resolveEcosystemPrefix(arena_state.allocator(), "NoSuch")) == null);

    const shard_row = db.shardRowFor(0, 0);
    try testing.expect(shard_row != Db.no_shard);
    const view = try db.ensureShardOpen(shard_row);
    try testing.expectEqual(@as(u32, 1), view.header.package_count);

    // Calling again returns the same, already-open view (no reopen).
    const view2 = try db.ensureShardOpen(shard_row);
    try testing.expectEqual(view.header.package_count, view2.header.package_count);
}

test "open: a corrupted shard page CRC is caught (FR-014)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{
            .{
                .name = "Alpine",
                .default_scheme = .apk,
                .ecos = &.{.{ .name = "Alpine:v3.20", .scheme = .apk }},
                .packages = &.{
                    .{
                        .name = "musl",
                        .runs = &.{.{
                            .eco_id = 0,
                            .scheme = .apk,
                            .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.2.5-r0" }, .scheme = .apk }},
                        }},
                    },
                },
                .advisories = &.{.{ .id = "CVE-9999-0001" }},
            },
        },
    });

    // Flip a byte inside the shard body (a name byte, well within the
    // PAGE_CRC-covered region) directly on disk, bypassing every writer
    // path, to simulate on-disk corruption.
    {
        var gen_dir = try tmp.dir.openDir(io, "gen-0000000000000001", .{});
        defer gen_dir.close(io);
        var eco_dir = try gen_dir.openDir(io, "Alpine", .{});
        defer eco_dir.close(io);
        const file = try eco_dir.openFile(io, "s000.swivys", .{ .mode = .read_write });
        defer file.close(io);
        var byte: [1]u8 = undefined;
        const off = format.shard_body_off + 40; // inside the BUCKETS/PKG hot section
        _ = try file.readPositionalAll(io, &byte, off);
        byte[0] ^= 0xFF;
        try file.writePositionalAll(io, &byte, off);
    }

    var tmp_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = try tmpDirPath(&tmp_path_buf, &tmp);

    var db = try open(testing.allocator, io, tmp_path, .{});
    defer db.close();

    const shard_row = db.shardRowFor(0, 0);
    const view = try db.ensureShardOpen(shard_row);

    // The header-level checks (body_blake3, page_crc_crc32c) pass because
    // this fixture never recomputed them after the on-disk corruption
    // (exactly like a real bit flip after publish would look); the *page*
    // CRC recorded for that page no longer matches its bytes. This is
    // match.zig's job to check lazily per page — reader.zig only proves
    // here that the byte is reachable and the recorded page CRC disagrees.
    const page_crcs = try view.pageCrc();
    const page_idx = 0; // offset 40 is in page 0
    const range = ShardView.pageByteRange(page_idx);
    const actual = format.crc32c(view.mmap.memory[range.start..range.end]);
    try testing.expect(actual != page_crcs[page_idx]);
}
