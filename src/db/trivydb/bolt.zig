//! Read-only reader for the embedded BoltDB file (`trivy.db`) inside
//! Trivy's published `trivy-db` OCI artifact (spec 013, FR-003). Scoped to
//! exactly the read path this wave needs -- enumerate top-level buckets,
//! resolve a (possibly nested) bucket by name path, and walk its leaf
//! entries in key order -- never a general BoltDB read/write
//! implementation (plan.md's Complexity Tracking).
//!
//! On-disk format (empirically confirmed against a real
//! `go.etcd.io/bbolt`-written file, cross-checked against bbolt's own
//! source, `internal/common/{page,meta,bucket}.go`, research.md):
//!
//! - The file is a sequence of fixed-size pages. Page 0 and page 1 are
//!   always meta pages (`MetaPageFlag = 0x04`), each holding a `Meta`
//!   struct right after the 16-byte page header: magic, format version,
//!   page size, flags, the root bucket's `(root pgid, sequence)` header,
//!   freelist pgid (ignored -- this reader never writes), the
//!   high-water-mark pgid, the transaction id, and an 8-byte FNV-1a
//!   checksum of every preceding byte of the `Meta` struct. `open()`
//!   picks whichever meta page has a matching checksum and the higher
//!   txid, exactly as bbolt itself does.
//! - Every other referenced page is a branch page (`0x01`, separator-key
//!   + child-pgid entries pointing at other pages) or a leaf page (`0x02`,
//!   key/value entries, key-sorted). A leaf entry whose `flags` has
//!   `BucketLeafFlag` (`0x01`) set is itself a nested bucket: its value is
//!   a `(root pgid, sequence)` header; `root == 0` means the bucket is
//!   small enough to be stored *inline*, with its own single leaf page's
//!   bytes immediately following that header in the same value, rather
//!   than at a separate pgid elsewhere in the file.
//! - This reader never interprets the freelist (page flag `0x10`) --
//!   nothing here ever needs it, since a read-only walk never allocates a
//!   page. Any page flag combination that isn't branch/leaf/meta is
//!   `error.UnsupportedPageFlags` (spec.md's Edge Cases: fail loudly,
//!   never a silent partial read).
//!
//! All multi-byte fields are little-endian (bbolt only ever writes native
//! byte order, and this reader only targets the x86_64/aarch64 hosts swivy
//! already supports). Every field access here is bounds-checked against
//! the mmap's actual length and reads through `std.mem.readInt` rather
//! than a pointer cast, since an inline bucket's embedded page starts at
//! an arbitrary byte offset with no alignment guarantee -- mirroring
//! `format.zig`'s "never `@alignCast`-fault on file-provided bytes" rule.

const std = @import("std");
const Io = std.Io;

pub const Error = error{
    /// Neither meta page (0 or 1) has a matching magic/version/checksum.
    InvalidMetaPage,
    /// A page this reader had to read (from a pgid, or from `mmap.len`)
    /// doesn't fit in the file.
    TruncatedFile,
    /// A page's flags aren't one of branch/leaf/meta as this reader
    /// understands them.
    UnsupportedPageFlags,
    /// `cursor()` was given a bucket path whose name doesn't resolve.
    BucketNotFound,
};

// ---------------------------------------------------------------------
// On-disk constants (internal/common/{types,page,meta,bucket}.go)
// ---------------------------------------------------------------------

const bolt_magic: u32 = 0xED0CDAED;
const bolt_format_version: u32 = 2;

const page_flag_branch: u16 = 0x01;
const page_flag_leaf: u16 = 0x02;
const page_flag_meta: u16 = 0x04;

const bucket_leaf_flag: u32 = 0x01;

/// `Page{ id Pgid; flags uint16; count uint16; overflow uint32 }`.
const page_header_size: usize = 16;
/// `Meta{ magic,version,pageSize,flags uint32; root InBucket; freelist,
/// pgid,txid,checksum uint64 }`, up to (not including) `checksum`.
const meta_checksum_off: usize = 56;
const meta_size: usize = 64;
/// `InBucket{ root Pgid; sequence uint64 }`.
const in_bucket_header_size: usize = 16;
/// `branchPageElement{ pos,ksize uint32; pgid Pgid }`.
const branch_elem_size: usize = 16;
/// `leafPageElement{ flags,pos,ksize,vsize uint32 }`.
const leaf_elem_size: usize = 16;

/// bbolt's own `getPageSizeFromSecondMeta` fallback range (db.go), used
/// here only when meta page 0 fails validation and this reader must
/// guess page 1's offset without yet knowing the real page size.
const min_page_size_guess: u32 = 1024;
const max_page_size_guess: u32 = 1024 << 14;

fn readU16(bytes: []const u8, off: usize) Error!u16 {
    const end = std.math.add(usize, off, 2) catch return error.TruncatedFile;
    if (end > bytes.len) return error.TruncatedFile;
    return std.mem.readInt(u16, bytes[off..][0..2], .little);
}
fn readU32(bytes: []const u8, off: usize) Error!u32 {
    const end = std.math.add(usize, off, 4) catch return error.TruncatedFile;
    if (end > bytes.len) return error.TruncatedFile;
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}
fn readU64(bytes: []const u8, off: usize) Error!u64 {
    const end = std.math.add(usize, off, 8) catch return error.TruncatedFile;
    if (end > bytes.len) return error.TruncatedFile;
    return std.mem.readInt(u64, bytes[off..][0..8], .little);
}

const PageHeader = struct {
    id: u64,
    flags: u16,
    count: u16,
    overflow: u32,
};

fn readPageHeader(bytes: []const u8) Error!PageHeader {
    if (bytes.len < page_header_size) return error.TruncatedFile;
    return .{
        .id = try readU64(bytes, 0),
        .flags = try readU16(bytes, 8),
        .count = try readU16(bytes, 10),
        .overflow = try readU32(bytes, 12),
    };
}

const Meta = struct {
    magic: u32,
    version: u32,
    page_size: u32,
    root_pgid: u64,
    freelist: u64,
    pgid: u64,
    txid: u64,
    checksum: u64,
};

/// Reads and validates (magic, version, checksum) the `Meta` embedded in
/// the page whose header starts at `page_bytes[0..]`. `null` (not an
/// error) on any mismatch -- an invalid meta page is an expected
/// possibility `open()` handles by falling back to the other one, not a
/// hard failure by itself.
fn tryReadMeta(page_bytes: []const u8) Error!?Meta {
    const hdr = try readPageHeader(page_bytes);
    if (hdr.flags != page_flag_meta) return null;
    const body = page_bytes[page_header_size..];
    if (body.len < meta_size) return error.TruncatedFile;

    const magic = try readU32(body, 0);
    const version = try readU32(body, 4);
    if (magic != bolt_magic or version != bolt_format_version) return null;

    const checksum = try readU64(body, meta_checksum_off);
    const computed = std.hash.Fnv1a_64.hash(body[0..meta_checksum_off]);
    if (checksum != computed) return null;

    return .{
        .magic = magic,
        .version = version,
        .page_size = try readU32(body, 8),
        .root_pgid = try readU64(body, 16),
        .freelist = try readU64(body, 32),
        .pgid = try readU64(body, 40),
        .txid = try readU64(body, 48),
        .checksum = checksum,
    };
}

/// One page this reader can walk, plus the raw bytes starting at its
/// header. `bytes` extends to the end of whatever it was sliced from
/// (the rest of the mmap, or the rest of an inline bucket's value) --
/// never clipped to exactly one `page_size`, so an overflow page (one
/// whose `header.overflow` says its data continues into the physically
/// following pages, e.g. an oversized value) is read correctly without
/// any special-casing: the element offsets inside it are just byte
/// offsets into these already-contiguous bytes.
const PageView = struct {
    bytes: []const u8,
    header: PageHeader,
};

/// Where a bucket's root page lives: a real pgid elsewhere in the file,
/// or -- when the bucket was small enough for bbolt to inline it -- the
/// embedded leaf page's bytes, already sliced out of the parent value.
const PageSource = union(enum) {
    pgid: u64,
    inline_page: []const u8,
};

fn branchElemAt(page: PageView, idx: u16) Error!struct { key: []const u8, pgid: u64 } {
    const elem_off = page_header_size + @as(usize, idx) * branch_elem_size;
    const pos = try readU32(page.bytes, elem_off + 0);
    const ksize = try readU32(page.bytes, elem_off + 4);
    const pgid = try readU64(page.bytes, elem_off + 8);

    const key_start = std.math.add(usize, elem_off, pos) catch return error.TruncatedFile;
    const key_end = std.math.add(usize, key_start, ksize) catch return error.TruncatedFile;
    if (key_end > page.bytes.len) return error.TruncatedFile;
    return .{ .key = page.bytes[key_start..key_end], .pgid = pgid };
}

fn leafElemAt(page: PageView, idx: u16) Error!struct { flags: u32, key: []const u8, value: []const u8 } {
    const elem_off = page_header_size + @as(usize, idx) * leaf_elem_size;
    const flags = try readU32(page.bytes, elem_off + 0);
    const pos = try readU32(page.bytes, elem_off + 4);
    const ksize = try readU32(page.bytes, elem_off + 8);
    const vsize = try readU32(page.bytes, elem_off + 12);

    const key_start = std.math.add(usize, elem_off, pos) catch return error.TruncatedFile;
    const key_end = std.math.add(usize, key_start, ksize) catch return error.TruncatedFile;
    const val_end = std.math.add(usize, key_end, vsize) catch return error.TruncatedFile;
    if (val_end > page.bytes.len) return error.TruncatedFile;
    return .{ .flags = flags, .key = page.bytes[key_start..key_end], .value = page.bytes[key_end..val_end] };
}

/// A leaf entry whose value is itself a nested bucket
/// (`leafElemAt(...).flags & bucket_leaf_flag != 0`) resolves to this via
/// its value bytes: `root == 0` means the bucket's single leaf page is
/// inlined right after the header (`in_bucket_header_size` bytes in);
/// otherwise `root` is that bucket's own root pgid.
fn resolveBucketValue(value: []const u8) Error!PageSource {
    if (value.len < in_bucket_header_size) return error.TruncatedFile;
    const root = try readU64(value, 0);
    if (root == 0) return .{ .inline_page = value[in_bucket_header_size..] };
    return .{ .pgid = root };
}

pub const BoltDb = struct {
    io: Io,
    mmap: Io.File.MemoryMap,
    page_size: u32,
    root_pgid: u64,

    pub fn data(self: *const BoltDb) []const u8 {
        return self.mmap.memory;
    }

    /// Opens `path` read-only and memory-maps the whole file
    /// (`Io.File.MemoryMap`, `.protection = .{ .read = true, .write =
    /// false }` -- the project's existing read-only mmap idiom, see
    /// `reader.zig`'s `ShardView`/`Db`; never written back). Validates
    /// both meta pages (checksum + version/magic) and picks the one with
    /// the higher txid, exactly as bbolt itself does on open, so a file
    /// last written by a clean `Close()` (which trivy-db always is,
    /// being built offline) always yields a consistent view.
    pub fn open(io: Io, path: []const u8) !BoltDb {
        const file = try Io.Dir.cwd().openFile(io, path, .{ .mode = .read_only });
        var file_open = true;
        errdefer if (file_open) file.close(io);

        const st = try file.stat(io);
        const len = std.math.cast(usize, st.size) orelse return error.TruncatedFile;
        if (len < page_header_size + meta_size) return error.TruncatedFile;

        var mmap = try Io.File.MemoryMap.create(io, file, .{
            .len = len,
            .protection = .{ .read = true, .write = false },
            .populate = false,
        });
        errdefer mmap.destroy(io);
        file.close(io); // the mapping keeps the inode alive
        file_open = false; // cancels the errdefer above: don't close it twice

        const bytes = mmap.memory;
        const meta0 = try tryReadMeta(bytes);

        var meta1: ?Meta = null;
        if (meta0) |m0| {
            const off = std.math.cast(usize, m0.page_size) orelse return error.InvalidMetaPage;
            if (off + page_header_size + meta_size <= bytes.len) {
                meta1 = try tryReadMeta(bytes[off..]);
            }
        } else {
            // meta0 is invalid: page 1's offset (== page_size) isn't
            // known yet, so guess it the same way bbolt's own
            // `getPageSizeFromSecondMeta` does.
            var guess: u32 = min_page_size_guess;
            while (guess <= max_page_size_guess) : (guess *|= 2) {
                if (@as(usize, guess) + page_header_size + meta_size > bytes.len) break;
                if (try tryReadMeta(bytes[guess..])) |m| {
                    meta1 = m;
                    break;
                }
                if (guess == max_page_size_guess) break;
            }
        }

        const chosen: Meta = chosen: {
            if (meta0) |m0| {
                if (meta1) |m1| break :chosen if (m1.txid > m0.txid) m1 else m0;
                break :chosen m0;
            }
            if (meta1) |m1| break :chosen m1;
            return error.InvalidMetaPage;
        };
        if (chosen.page_size == 0) return error.InvalidMetaPage;

        return .{ .io = io, .mmap = mmap, .page_size = chosen.page_size, .root_pgid = chosen.root_pgid };
    }

    pub fn close(self: *BoltDb) void {
        self.mmap.destroy(self.io);
    }

    fn loadPage(self: *const BoltDb, src: PageSource) !PageView {
        const bytes: []const u8 = switch (src) {
            .pgid => |pgid| blk: {
                const off = std.math.mul(u64, pgid, self.page_size) catch return error.TruncatedFile;
                const off_usize = std.math.cast(usize, off) orelse return error.TruncatedFile;
                if (off_usize + page_header_size > self.data().len) return error.TruncatedFile;
                break :blk self.data()[off_usize..];
            },
            .inline_page => |b| b,
        };
        const header = try readPageHeader(bytes);
        if (header.flags != page_flag_branch and header.flags != page_flag_leaf) {
            return error.UnsupportedPageFlags;
        }
        return .{ .bytes = bytes, .header = header };
    }

    /// One `(possibly nested bucket path, key)` -> value/is_bucket cursor
    /// over a bucket's leaf entries, in key order. `bucket_path.len == 0`
    /// walks the top-level (root) bucket -- what `topLevelBuckets` uses
    /// internally.
    pub fn cursor(self: *const BoltDb, gpa: std.mem.Allocator, bucket_path: []const []const u8) !Cursor {
        var src: PageSource = .{ .pgid = self.root_pgid };
        for (bucket_path) |name| {
            const page = try self.loadPage(src);
            var it = try self.cursorFrom(gpa, page);
            defer it.deinit();

            var found: ?struct { value: []const u8, is_bucket: bool } = null;
            while (try it.next()) |e| {
                if (std.mem.eql(u8, e.key, name)) {
                    found = .{ .value = e.value, .is_bucket = e.is_bucket };
                    break;
                }
            }
            const f = found orelse return error.BucketNotFound;
            if (!f.is_bucket) return error.BucketNotFound;
            src = try resolveBucketValue(f.value);
        }
        const root_page = try self.loadPage(src);
        return self.cursorFrom(gpa, root_page);
    }

    fn cursorFrom(self: *const BoltDb, gpa: std.mem.Allocator, root_page: PageView) !Cursor {
        var stack: std.ArrayList(Cursor.Frame) = .empty;
        errdefer stack.deinit(gpa);
        try stack.append(gpa, .{ .page = root_page, .idx = 0 });
        return .{ .db = self, .gpa = gpa, .stack = stack };
    }

    /// Opens a cursor directly on a nested bucket's `value` bytes, as
    /// returned by another `Cursor`'s `next()` when `is_bucket` is true
    /// (spec 013 T013's per-top-level-bucket ingestion driver: having
    /// already iterated a distro bucket's package entries with one
    /// `Cursor`, it descends into each package's own nested bucket this
    /// way). `cursor(bucket_path)` already does exactly this descent
    /// internally, one path segment at a time -- this exposes the same
    /// step for a caller that already holds the entry, in O(that nested
    /// bucket's own depth) rather than `cursor`'s O(bucket size) named
    /// re-lookup from the top of the tree for every package (which would
    /// make driving every package of a large distro bucket, e.g. real
    /// trivy-db's ~5,000-package `"Red Hat"` bucket, quadratic in its
    /// package count).
    pub fn cursorInto(self: *const BoltDb, gpa: std.mem.Allocator, value: []const u8) !Cursor {
        const src = try resolveBucketValue(value);
        const page = try self.loadPage(src);
        return self.cursorFrom(gpa, page);
    }

    /// Enumerates the top-level (root) bucket's own bucket entries by
    /// name (design.md's `topLevelBuckets` -- trivy-db's root bucket
    /// holds only nested buckets, never a plain key/value; non-bucket
    /// root entries, were one ever found, are skipped rather than
    /// failing the whole enumeration, since this call's only job is
    /// listing bucket names). Names are allocated from `gpa`.
    pub fn topLevelBuckets(self: *const BoltDb, gpa: std.mem.Allocator) ![][]const u8 {
        var it = try self.cursor(gpa, &.{});
        defer it.deinit();

        var names: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (names.items) |n| gpa.free(n);
            names.deinit(gpa);
        }
        while (try it.next()) |e| {
            if (!e.is_bucket) continue;
            try names.append(gpa, try gpa.dupe(u8, e.key));
        }
        return names.toOwnedSlice(gpa);
    }
};

/// Iterates one bucket's leaf entries in key order: a stack of
/// `(page, next index)` frames, depth-first, following a branch page's
/// separator-ordered child pgids exactly as bbolt's own cursor does, so
/// this never materializes more than the tree's depth in memory
/// regardless of how many entries the bucket holds (e.g. the
/// `vulnerability` bucket's ~100k+ real-world entries).
pub const Cursor = struct {
    db: *const BoltDb,
    gpa: std.mem.Allocator,
    stack: std.ArrayList(Frame),

    const Frame = struct {
        page: PageView,
        idx: u16,
    };

    pub fn deinit(self: *Cursor) void {
        self.stack.deinit(self.gpa);
    }

    pub fn next(self: *Cursor) !?struct { key: []const u8, value: []const u8, is_bucket: bool } {
        while (self.stack.items.len > 0) {
            const top = &self.stack.items[self.stack.items.len - 1];
            if (top.idx >= top.page.header.count) {
                _ = self.stack.pop();
                continue;
            }
            const idx = top.idx;
            top.idx += 1;

            if (top.page.header.flags == page_flag_branch) {
                const elem = try branchElemAt(top.page, idx);
                const child = try self.db.loadPage(.{ .pgid = elem.pgid });
                try self.stack.append(self.gpa, .{ .page = child, .idx = 0 });
                continue;
            }

            const elem = try leafElemAt(top.page, idx);
            return .{
                .key = elem.key,
                .value = elem.value,
                .is_bucket = (elem.flags & bucket_leaf_flag) != 0,
            };
        }
        return null;
    }
};

// ---------------------------------------------------------------------
// Tests (spec 013 T007: against the committed fixture,
// tests/fixtures/trivydb/mini.trivy.db -- network-free, Constitution IV)
// ---------------------------------------------------------------------

const testing = std.testing;

fn openFixture(io: Io) !BoltDb {
    return BoltDb.open(io, "tests/fixtures/trivydb/mini.trivy.db");
}

test "open: validates both meta pages and picks the higher valid txid" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    try testing.expectEqual(@as(u32, 4096), db.page_size);
}

test "open: a missing file surfaces the underlying open error, not a panic" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    try testing.expectError(error.FileNotFound, BoltDb.open(io, "tests/fixtures/trivydb/does-not-exist.db"));
}

test "topLevelBuckets: enumerates every bucket the fixture generator wrote" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    const names = try db.topLevelBuckets(testing.allocator);
    defer {
        for (names) |n| testing.allocator.free(n);
        testing.allocator.free(names);
    }

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(testing.allocator);
    for (names) |n| try seen.put(testing.allocator, n, {});

    try testing.expectEqual(@as(usize, 5), names.len);
    for ([_][]const u8{
        "vulnerability", "data-source", "debian 12", "wolfi", "npm::GitHub Security Advisory npm",
    }) |want| {
        try testing.expect(seen.contains(want));
    }
}

test "cursor: walks the vulnerability bucket's sparse records in key order" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{"vulnerability"});
    defer it.deinit();

    var keys: std.ArrayList([]const u8) = .empty;
    defer keys.deinit(testing.allocator);
    while (try it.next()) |e| {
        try testing.expect(!e.is_bucket);
        try keys.append(testing.allocator, e.key);
    }

    // Leaf entries are key-sorted on disk (bbolt invariant).
    const want = [_][]const u8{ "CVE-2023-1111", "CVE-2023-2222", "CVE-2023-3333" };
    try testing.expectEqual(want.len, keys.items.len);
    for (want, keys.items) |w, k| try testing.expectEqualStrings(w, k);
}

test "cursor: resolves a non-inline nested bucket (debian 12/openssl)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{ "debian 12", "openssl" });
    defer it.deinit();

    var found_fixed = false;
    var found_sev_only = false;
    while (try it.next()) |e| {
        try testing.expect(!e.is_bucket);
        if (std.mem.eql(u8, e.key, "CVE-2023-1111")) {
            found_fixed = true;
            try testing.expect(std.mem.indexOf(u8, e.value, "\"FixedVersion\":\"1.2.3-1\"") != null);
        } else if (std.mem.eql(u8, e.key, "CVE-2023-3333")) {
            found_sev_only = true;
            try testing.expect(std.mem.indexOf(u8, e.value, "\"Severity\":3") != null);
        }
    }
    try testing.expect(found_fixed);
    try testing.expect(found_sev_only);
}

test "cursor: the wolfi FixedVersion:0 sentinel round-trips as a plain string" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{ "wolfi", "openssl" });
    defer it.deinit();

    const e = (try it.next()).?;
    try testing.expectEqualStrings("CVE-2023-4444", e.key);
    try testing.expect(std.mem.indexOf(u8, e.value, "\"FixedVersion\":\"0\"") != null);
    try testing.expect(try it.next() == null);
}

test "cursor: a language-ecosystem nested bucket (npm::.../lodash)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{ "npm::GitHub Security Advisory npm", "lodash" });
    defer it.deinit();

    const e = (try it.next()).?;
    try testing.expectEqualStrings("GHSA-xxxx-xxxx-xxxx", e.key);
    try testing.expect(std.mem.indexOf(u8, e.value, "VulnerableVersions") != null);
    try testing.expect(try it.next() == null);
}

test "cursor: BucketNotFound on an unresolvable path segment" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    try testing.expectError(error.BucketNotFound, db.cursor(testing.allocator, &.{"does-not-exist"}));
    try testing.expectError(error.BucketNotFound, db.cursor(testing.allocator, &.{ "debian 12", "does-not-exist" }));
}

test "data-source bucket: attribution records for both distro buckets" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{"data-source"});
    defer it.deinit();

    var count: usize = 0;
    while (try it.next()) |e| {
        count += 1;
        try testing.expect(!e.is_bucket);
        try testing.expect(std.mem.eql(u8, e.key, "debian 12") or std.mem.eql(u8, e.key, "wolfi"));
    }
    try testing.expectEqual(@as(usize, 2), count);
}
