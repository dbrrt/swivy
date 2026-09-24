//! Central-directory listing over `std.zip` (design.md §2.3, §8.3) plus
//! positional per-entry inflate with CRC-32 verification, and (test/fixture
//! only) a minimal ZIP writer used to build `testdata/osv-corpus/`'s
//! `all.zip` fixtures without a second dependency.
//!
//! `std.zip.Iterator` walks the central directory only — it never inflates
//! an entry — so `list` costs O(entry count) regardless of the archive's
//! compressed size, matching design.md §8.3's "lists the zip's central
//! directory once" (the parent does this; per-task slices then inflate only
//! their own entries).
//!
//! Deviation note: Zig 0.16's `std.zip.Decompress` (the wrapper `Reader`
//! around `flate.Decompress`/store passthrough) is dead code inside the
//! stdlib itself — nothing calls it; `std.zip.Iterator.Entry.extract`
//! bypasses it entirely, decompressing with `std.compress.flate.Decompress`
//! directly for `.deflate` and a plain stream copy for `.store`. Its `init`
//! is declared to return `Reader` but returns an anonymous struct shaped
//! like `Decompress` (`.state`/`.interface` fields), which cannot actually
//! coerce to `Reader` — only Zig's lazy analysis (an unreferenced pub
//! function is never type-checked) keeps this from being a compile error.
//! `inflateEntry` below therefore follows `Entry.extract`'s own pattern
//! instead of `std.zip.Decompress`.

const std = @import("std");
const Io = std.Io;

pub const Error = error{
    ZipBadFileOffset,
    ZipCrcMismatch,
    ZipSizeMismatch,
    UnsupportedCompressionMethod,
};

/// One central-directory entry plus its name, resolved eagerly (the
/// iterator itself only yields offsets/sizes — the name lives at a
/// separate seek target inside the central directory record).
pub const Entry = struct {
    name: []const u8,
    raw: std.zip.Iterator.Entry,
};

/// Lists every central-directory entry of `fr` (a `File.Reader` positioned
/// anywhere — `Iterator.init` seeks on its own) into `gpa`-owned memory.
/// Costs one pass over the central directory only; no entry is inflated.
pub fn list(gpa: std.mem.Allocator, fr: *Io.File.Reader) ![]Entry {
    var iter = try std.zip.Iterator.init(fr);
    var out: std.ArrayList(Entry) = .empty;
    errdefer out.deinit(gpa);

    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    while (try iter.next()) |raw| {
        if (raw.filename_len > name_buf.len) return error.NameTooLong;
        try fr.seekTo(raw.header_zip_offset + @sizeOf(std.zip.CentralDirectoryFileHeader));
        const name_slice = name_buf[0..raw.filename_len];
        try fr.interface.readSliceAll(name_slice);
        try out.append(gpa, .{ .name = try gpa.dupe(u8, name_slice), .raw = raw });
    }
    return out.toOwnedSlice(gpa);
}

/// Inflates `entry` positionally (seeks to its local file header, skips the
/// name/extra fields, decompresses exactly `uncompressed_size` bytes into
/// `out`) and verifies the result against the central directory's own
/// recorded CRC-32 and uncompressed size — never trusting the local header,
/// which OSV.dev's producer sets correctly but a corrupted/truncated cache
/// file might not (design.md §8.3 step 1: "verifying the CRC-32 against the
/// central directory"). `inflate_buf` is the flate window buffer for
/// `.deflate` entries (unused for `.store`); a `std.compress.flate.max_window_len`
/// buffer covers every entry.
pub fn inflateEntry(
    gpa: std.mem.Allocator,
    fr: *Io.File.Reader,
    entry: Entry,
    out: *std.Io.Writer.Allocating,
    inflate_buf: []u8,
) !void {
    _ = gpa;
    const raw = entry.raw;
    try fr.seekTo(raw.file_offset);
    const local_header = try fr.interface.takeStruct(std.zip.LocalFileHeader, .little);
    if (!std.mem.eql(u8, &local_header.signature, &std.zip.local_file_header_sig))
        return error.ZipBadFileOffset;

    const data_offset = raw.file_offset + @sizeOf(std.zip.LocalFileHeader) +
        @as(u64, local_header.filename_len) + @as(u64, local_header.extra_len);
    try fr.seekTo(data_offset);

    switch (raw.compression_method) {
        .store => {
            try fr.interface.streamExact64(&out.writer, raw.uncompressed_size);
        },
        .deflate => {
            var decompress: std.compress.flate.Decompress = .init(&fr.interface, .raw, inflate_buf);
            try decompress.reader.streamExact64(&out.writer, raw.uncompressed_size);
        },
        else => return error.UnsupportedCompressionMethod,
    }

    const written = out.written();
    if (written.len != raw.uncompressed_size) return error.ZipSizeMismatch;
    if (std.hash.Crc32.hash(written) != raw.crc32) return error.ZipCrcMismatch;
}

// ---------------------------------------------------------------------
// Fixture helper: a minimal store-only ZIP writer (design.md §11 item 4:
// "the `all.zip` built from them by a helper script"). Not a general zip
// writer — no compression, no zip64, no directories — but enough to
// mimic OSV.dev's `all.zip` layout (one `<ID>.json` per advisory, flat) for
// every builder test in this wave (`fetch.zig`, `partition.zig`,
// `update.zig`). `pub` so those files' tests can reuse it directly.
// ---------------------------------------------------------------------

pub const ZipEntrySource = struct {
    name: []const u8,
    data: []const u8,
};

/// Builds a flat, store-only (uncompressed) ZIP archive from `entries` and
/// returns the bytes, allocated from `gpa`.
pub fn buildZip(gpa: std.mem.Allocator, entries: []const ZipEntrySource) ![]u8 {
    var buf: std.Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    const w = &buf.writer;

    const LocalRecord = struct { name: []const u8, crc: u32, len: u32, offset: u32 };
    var records: std.ArrayList(LocalRecord) = .empty;
    defer records.deinit(gpa);

    for (entries) |e| {
        const offset: u32 = @intCast(buf.written().len);
        const crc = std.hash.Crc32.hash(e.data);
        try w.writeAll(&std.zip.local_file_header_sig);
        try w.writeInt(u16, 20, .little); // version needed
        try w.writeInt(u16, 0, .little); // flags
        try w.writeInt(u16, 0, .little); // compression: store
        try w.writeInt(u16, 0, .little); // mod time
        try w.writeInt(u16, 0, .little); // mod date
        try w.writeInt(u32, crc, .little);
        try w.writeInt(u32, @intCast(e.data.len), .little); // compressed size
        try w.writeInt(u32, @intCast(e.data.len), .little); // uncompressed size
        try w.writeInt(u16, @intCast(e.name.len), .little);
        try w.writeInt(u16, 0, .little); // extra len
        try w.writeAll(e.name);
        try w.writeAll(e.data);
        try records.append(gpa, .{ .name = e.name, .crc = crc, .len = @intCast(e.data.len), .offset = offset });
    }

    const cd_offset: u32 = @intCast(buf.written().len);
    for (records.items) |r| {
        try w.writeAll(&std.zip.central_file_header_sig);
        try w.writeInt(u16, 20, .little); // version made by
        try w.writeInt(u16, 20, .little); // version needed
        try w.writeInt(u16, 0, .little); // flags
        try w.writeInt(u16, 0, .little); // compression: store
        try w.writeInt(u16, 0, .little); // mod time
        try w.writeInt(u16, 0, .little); // mod date
        try w.writeInt(u32, r.crc, .little);
        try w.writeInt(u32, r.len, .little);
        try w.writeInt(u32, r.len, .little);
        try w.writeInt(u16, @intCast(r.name.len), .little);
        try w.writeInt(u16, 0, .little); // extra len
        try w.writeInt(u16, 0, .little); // comment len
        try w.writeInt(u16, 0, .little); // disk number
        try w.writeInt(u16, 0, .little); // internal attrs
        try w.writeInt(u32, 0, .little); // external attrs
        try w.writeInt(u32, r.offset, .little);
        try w.writeAll(r.name);
    }
    const cd_size: u32 = @intCast(buf.written().len - cd_offset);

    try w.writeAll(&std.zip.end_record_sig);
    try w.writeInt(u16, 0, .little); // disk number
    try w.writeInt(u16, 0, .little); // cd disk number
    try w.writeInt(u16, @intCast(records.items.len), .little);
    try w.writeInt(u16, @intCast(records.items.len), .little);
    try w.writeInt(u32, cd_size, .little);
    try w.writeInt(u32, cd_offset, .little);
    try w.writeInt(u16, 0, .little); // comment len

    return buf.toOwnedSlice();
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn openReader(io: Io, dir: Io.Dir, path: []const u8, buf: []u8) !Io.File.Reader {
    const file = try dir.openFile(io, path, .{ .mode = .read_only });
    return file.reader(io, buf);
}

test "buildZip + list: round-trips names and one entry per record" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const entries = [_]ZipEntrySource{
        .{ .name = "CVE-2024-0001.json", .data = "{\"id\":\"CVE-2024-0001\"}" },
        .{ .name = "CVE-2024-0002.json", .data = "{\"id\":\"CVE-2024-0002\",\"extra\":\"some longer payload to differ in size\"}" },
    };
    const zip_bytes = try buildZip(gpa, &entries);
    defer gpa.free(zip_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });

    var read_buf: [4096]u8 = undefined;
    var fr = try openReader(io, tmp.dir, "all.zip", &read_buf);

    const cd = try list(gpa, &fr);
    defer {
        for (cd) |e| gpa.free(e.name);
        gpa.free(cd);
    }
    try testing.expectEqual(@as(usize, 2), cd.len);
    try testing.expectEqualStrings("CVE-2024-0001.json", cd[0].name);
    try testing.expectEqualStrings("CVE-2024-0002.json", cd[1].name);
    try testing.expectEqual(@as(u64, entries[0].data.len), cd[0].raw.uncompressed_size);
}

test "inflateEntry: verifies CRC and yields the original bytes" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const entries = [_]ZipEntrySource{
        .{ .name = "a.json", .data = "hello world, this is a store-only zip entry" },
    };
    const zip_bytes = try buildZip(gpa, &entries);
    defer gpa.free(zip_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });

    var read_buf: [4096]u8 = undefined;
    var fr = try openReader(io, tmp.dir, "all.zip", &read_buf);
    const cd = try list(gpa, &fr);
    defer {
        for (cd) |e| gpa.free(e.name);
        gpa.free(cd);
    }

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var inflate_buf: [1024]u8 = undefined;
    try inflateEntry(gpa, &fr, cd[0], &out, &inflate_buf);
    try testing.expectEqualStrings(entries[0].data, out.written());
}

test "inflateEntry: a corrupted body is caught by the CRC check, not trusted" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const entries = [_]ZipEntrySource{.{ .name = "a.json", .data = "0123456789" }};
    var zip_bytes = try buildZip(gpa, &entries);
    defer gpa.free(zip_bytes);
    // Flip a byte inside the entry's data region (right after the 30-byte
    // local header + 6-byte name), without touching the recorded CRC.
    zip_bytes[30 + 6] ^= 0xFF;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });

    var read_buf: [4096]u8 = undefined;
    var fr = try openReader(io, tmp.dir, "all.zip", &read_buf);
    const cd = try list(gpa, &fr);
    defer {
        for (cd) |e| gpa.free(e.name);
        gpa.free(cd);
    }

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var inflate_buf: [1024]u8 = undefined;
    try testing.expectError(error.ZipCrcMismatch, inflateEntry(gpa, &fr, cd[0], &out, &inflate_buf));
}
