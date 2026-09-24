//! Obtaining and reading Docker image tarballs (`docker save` format).

const std = @import("std");
const Io = std.Io;

/// One entry of the top-level manifest.json in a `docker save` tarball.
pub const Manifest = struct {
    Config: []const u8 = "",
    RepoTags: ?[]const []const u8 = null,
    Layers: []const []const u8,
};

/// Exports `image_ref` to a tarball at `dest_path` by shelling out to
/// `docker save`. Works with any runtime exposing a docker-compatible CLI.
pub fn save(gpa: std.mem.Allocator, io: Io, image_ref: []const u8, dest_path: []const u8) !void {
    const result = try std.process.run(gpa, io, .{
        .argv = &.{ "docker", "save", "-o", dest_path, image_ref },
    });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code != 0) {
            std.log.err("docker save exited with {d}: {s}", .{ code, result.stderr });
            return error.DockerSaveFailed;
        },
        else => return error.DockerSaveFailed,
    }
}

/// Reads a single file out of a tar archive into memory.
/// Returns null when the entry does not exist.
pub fn readFileFromTar(
    gpa: std.mem.Allocator,
    io: Io,
    tar_path: []const u8,
    wanted: []const u8,
) !?[]u8 {
    const file = try Io.Dir.cwd().openFile(io, tar_path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);

    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var it = std.tar.Iterator.init(&file_reader.interface, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.eql(u8, trimDotSlash(entry.name), trimDotSlash(wanted))) continue;
        var out: Io.Writer.Allocating = .init(gpa);
        errdefer out.deinit();
        try it.streamRemaining(entry, &out.writer);
        return try out.toOwnedSlice();
    }
    return null;
}

/// Parses manifest.json from an image tarball. Result is arena-allocated.
pub fn readManifest(arena: std.mem.Allocator, io: Io, tar_path: []const u8) ![]Manifest {
    const raw = try readFileFromTar(arena, io, tar_path, "manifest.json") orelse
        return error.NoManifest;
    return std.json.parseFromSliceLeaky([]Manifest, arena, raw, .{
        .ignore_unknown_fields = true,
    });
}

/// Returns `data` gunzipped when it carries a gzip magic header, otherwise
/// `data` itself. Layers in OCI-style tarballs are often gzip-compressed.
pub fn maybeGunzip(gpa: std.mem.Allocator, data: []u8) ![]u8 {
    if (data.len < 2 or data[0] != 0x1f or data[1] != 0x8b) return data;

    var in: Io.Reader = .fixed(data);
    const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(window);
    var decompress: std.compress.flate.Decompress = .init(&in, .gzip, window);

    var out: Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    _ = try decompress.reader.streamRemaining(&out.writer);
    gpa.free(data);
    return try out.toOwnedSlice();
}

/// One named entry's location inside a tar file: the byte offset of its
/// *body* (right after the header, GNU-longname/pax records already
/// resolved) and its body length.
pub const TarEntry = struct {
    name: []const u8,
    offset: u64,
    size: u64,
};

/// A single-pass index of every regular-file entry in a tar file, built by
/// `indexTar`. Replaces the old per-layer pattern of re-scanning the whole
/// outer tar from byte 0 for every layer (see the removed TODO in
/// `scanLayer`): index it once, then every layer task seeks straight to its
/// recorded offset via `readerAt`.
pub const TarIndex = struct {
    /// Owned by the allocator `indexTar` was given; entry `name`s are
    /// duped into the same allocation.
    entries: []const TarEntry,

    /// Looks up a regular-file entry by name, trimming a leading "./" from
    /// both `wanted` and each indexed name the same way `trimDotSlash`
    /// does (names are stored trimmed already, so only `wanted` needs it
    /// here). Linear scan: tar entry counts are in the hundreds even for
    /// large images, so this isn't worth a hash map.
    pub fn find(self: TarIndex, wanted: []const u8) ?TarEntry {
        const w = trimDotSlash(wanted);
        for (self.entries) |e| {
            if (std.mem.eql(u8, e.name, w)) return e;
        }
        return null;
    }
};

/// Indexes every regular-file entry of `tar_path` in one sequential pass:
/// records each entry's name and the byte offset/size of its body. Does
/// not read any entry's body itself, so this is proportional to the number
/// of entries and the size of their headers, not the size of the tar.
pub fn indexTar(gpa: std.mem.Allocator, io: Io, tar_path: []const u8) !TarIndex {
    const file = try Io.Dir.cwd().openFile(io, tar_path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);

    var name_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var link_buffer: [std.fs.max_path_bytes]u8 = undefined;
    var it = std.tar.Iterator.init(&file_reader.interface, .{
        .file_name_buffer = &name_buffer,
        .link_name_buffer = &link_buffer,
    });

    var entries: std.ArrayList(TarEntry) = .empty;
    errdefer entries.deinit(gpa);
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        // `it.next()` has consumed the header (and any GNU-longname/pax
        // records) but not the body: the reader's logical position right
        // now is exactly where the body starts, buffered bytes and all.
        const offset = file_reader.logicalPos();
        try entries.append(gpa, .{
            .name = try gpa.dupe(u8, trimDotSlash(entry.name)),
            .offset = offset,
            .size = entry.size,
        });
    }
    return .{ .entries = try entries.toOwnedSlice(gpa) };
}

/// A bounded, positional reader over one `[offset, offset + size)` byte
/// range of a file — what `readerAt` returns. Opens its own file handle,
/// so it never shares a cursor (or even a file descriptor) with any other
/// `PositionalReader` over the same path: safe to construct concurrently,
/// one per layer task, with no locking.
///
/// Must not move after `reader()` has been called (mirrors zocker's
/// `layer.Decompressor`: the returned pointer aliases into this struct).
pub const PositionalReader = struct {
    file: Io.File,
    file_reader: Io.File.Reader,
    size: u64,
    limited_buffer: []u8,
    limited: ?Io.Reader.Limited = null,

    /// The bounded byte stream — hand this to `zocker.layer.decompressor`
    /// or straight to `zocker.tarwalk.walk`. Safe to call repeatedly; the
    /// same `Io.Reader.Limited` is reused.
    pub fn reader(self: *PositionalReader) *Io.Reader {
        if (self.limited == null) {
            self.limited = self.file_reader.interface.limited(.limited64(self.size), self.limited_buffer);
        }
        return &self.limited.?.interface;
    }

    pub fn close(self: *PositionalReader, io: Io) void {
        self.file.close(io);
    }
};

/// Opens `tar_path` fresh and returns a `PositionalReader` bounded to
/// `[offset, offset + size)` — an independent file handle seeked (a plain
/// field update in positional mode, no syscall) straight to `offset`, with
/// no whole-tar scan and no shared state with any other caller. `read_buffer`
/// backs the underlying file reads (64 KiB is a reasonable default) and
/// `limited_buffer` backs the bounding wrapper (a few KiB is enough — it
/// only needs to hold tar header lookahead, not entry bodies); both must
/// outlive the returned `PositionalReader`. Caller must `close` it.
pub fn readerAt(
    io: Io,
    tar_path: []const u8,
    offset: u64,
    size: u64,
    read_buffer: []u8,
    limited_buffer: []u8,
) !PositionalReader {
    const file = try Io.Dir.cwd().openFile(io, tar_path, .{});
    var file_reader = file.reader(io, read_buffer);
    try file_reader.seekTo(offset);
    return .{
        .file = file,
        .file_reader = file_reader,
        .size = size,
        .limited_buffer = limited_buffer,
    };
}

pub fn trimDotSlash(path: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, path, "./")) path[2..] else path;
}

test trimDotSlash {
    try std.testing.expectEqualStrings("a/b", trimDotSlash("./a/b"));
    try std.testing.expectEqualStrings("a/b", trimDotSlash("a/b"));
}

/// The kind of whiteout marker a tar entry path represents, per the
/// OCI/Docker layer whiteout convention.
pub const WhiteoutKind = enum { file, opaque_dir };

pub const Whiteout = struct {
    kind: WhiteoutKind,
    /// For `.file`: the path that is deleted. For `.opaque_dir`: the directory
    /// whose lower-layer contents are all deleted (trailing slash included
    /// so prefix matching against `<dir>/<name>` entries is a plain
    /// `startsWith`).
    path: []const u8,
};

/// Classifies `path` (already trimmed of a leading "./") as a whiteout
/// marker, or returns null for an ordinary path (including one that merely
/// starts with ".wh" without being a marker, e.g. ".wheel-config"). For a
/// `.file` whiteout, `gpa` allocates the joined "<dir>/<name>" deleted path.
pub fn classifyWhiteout(gpa: std.mem.Allocator, path: []const u8) !?Whiteout {
    const p = trimDotSlash(path);
    const slash = std.mem.lastIndexOfScalar(u8, p, '/');
    const dir = if (slash) |s| p[0 .. s + 1] else "";
    const base = if (slash) |s| p[s + 1 ..] else p;

    const opaque_marker = ".wh..wh..opq";
    if (std.mem.eql(u8, base, opaque_marker)) {
        return .{ .kind = .opaque_dir, .path = try gpa.dupe(u8, dir) };
    }

    const prefix = ".wh.";
    if (std.mem.startsWith(u8, base, prefix) and base.len > prefix.len) {
        const deleted_name = base[prefix.len..];
        const deleted_path = try std.fmt.allocPrint(gpa, "{s}{s}", .{ dir, deleted_name });
        return .{ .kind = .file, .path = deleted_path };
    }

    return null;
}

test classifyWhiteout {
    const gpa = std.testing.allocator;

    const file = (try classifyWhiteout(gpa, "var/lib/dpkg/.wh.status")).?;
    defer gpa.free(file.path);
    try std.testing.expectEqual(WhiteoutKind.file, file.kind);
    try std.testing.expectEqualStrings("var/lib/dpkg/status", file.path);

    const opq = (try classifyWhiteout(gpa, "var/lib/.wh..wh..opq")).?;
    defer gpa.free(opq.path);
    try std.testing.expectEqual(WhiteoutKind.opaque_dir, opq.kind);
    try std.testing.expectEqualStrings("var/lib/", opq.path);

    const root_file = (try classifyWhiteout(gpa, ".wh.foo")).?;
    defer gpa.free(root_file.path);
    try std.testing.expectEqual(WhiteoutKind.file, root_file.kind);
    try std.testing.expectEqualStrings("foo", root_file.path);

    try std.testing.expectEqual(@as(?Whiteout, null), try classifyWhiteout(gpa, "etc/.wheel-config"));
    try std.testing.expectEqual(@as(?Whiteout, null), try classifyWhiteout(gpa, "etc/passwd"));
}

// --- TarIndex / readerAt -------------------------------------------------

/// Writes a small tar with three files (small, small, and one `big`-sized
/// filler in between so offsets are meaningfully non-adjacent) to a fresh
/// temp file and returns its path (relative to the process cwd, matching
/// how every other test here references `testdata/...`). Caller doesn't
/// need to clean up: `.zig-cache/tmp` is disposable.
fn writeTestTar(gpa: std.mem.Allocator, io: Io, big: []const u8) ![]const u8 {
    var tar: Io.Writer.Allocating = .init(gpa);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try tw.writeFileBytes("etc/os-release", "ID=alpine\n", .{ .mode = 0o644 });
    try tw.writeFileBytes("usr/bin/filler", big, .{ .mode = 0o755 });
    try tw.writeFileBytes("lib/apk/db/installed", "P:musl\nV:1.2.5\n\n", .{ .mode = 0o644 });
    try tw.finishPedantically();

    var tmp = std.testing.tmpDir(.{});
    // Intentionally not cleaned up (`.zig-cache/tmp` is disposable, and
    // `indexTar`/`readerAt` need the path to outlive this function).
    try tmp.dir.writeFile(io, .{ .sub_path = "image.tar", .data = tar.writer.buffered() });
    return std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/image.tar", .{tmp.sub_path});
}

test "indexTar records each entry's body offset and size" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const filler = "f" ** 3000; // spans multiple 512-byte blocks.
    const tar_path = try writeTestTar(gpa, io, filler);
    defer gpa.free(tar_path);

    const index = try indexTar(gpa, io, tar_path);
    defer {
        for (index.entries) |e| gpa.free(e.name);
        gpa.free(index.entries);
    }

    try std.testing.expectEqual(@as(usize, 3), index.entries.len);

    const os_release = index.find("etc/os-release").?;
    try std.testing.expectEqual(@as(u64, 10), os_release.size);
    const filler_entry = index.find("usr/bin/filler").?;
    try std.testing.expectEqual(@as(u64, filler.len), filler_entry.size);
    const db = index.find("lib/apk/db/installed").?;
    try std.testing.expectEqual(@as(u64, "P:musl\nV:1.2.5\n\n".len), db.size);

    // Bodies don't overlap and appear in write order.
    try std.testing.expect(os_release.offset < filler_entry.offset);
    try std.testing.expect(filler_entry.offset < db.offset);
    try std.testing.expect(filler_entry.offset >= os_release.offset + os_release.size);
    try std.testing.expect(db.offset >= filler_entry.offset + filler_entry.size);

    // `find` trims a leading "./" the same way `trimDotSlash` does.
    try std.testing.expectEqual(os_release.offset, index.find("./etc/os-release").?.offset);
    try std.testing.expectEqual(@as(?TarEntry, null), index.find("does/not/exist"));
}

test "readerAt streams exactly one entry's bytes, independent handles" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const filler = "g" ** 5000;
    const tar_path = try writeTestTar(gpa, io, filler);
    defer gpa.free(tar_path);

    const index = try indexTar(gpa, io, tar_path);
    defer {
        for (index.entries) |e| gpa.free(e.name);
        gpa.free(index.entries);
    }
    const os_release = index.find("etc/os-release").?;
    const db = index.find("lib/apk/db/installed").?;

    // Two positional readers over the *same* tar file, at different
    // offsets, alive at once — proves there's no shared cursor.
    var read_buf_a: [4096]u8 = undefined;
    var limited_buf_a: [512]u8 = undefined;
    var pr_a = try readerAt(io, tar_path, os_release.offset, os_release.size, &read_buf_a, &limited_buf_a);
    defer pr_a.close(io);

    var read_buf_b: [4096]u8 = undefined;
    var limited_buf_b: [512]u8 = undefined;
    var pr_b = try readerAt(io, tar_path, db.offset, db.size, &read_buf_b, &limited_buf_b);
    defer pr_b.close(io);

    var out_a: Io.Writer.Allocating = .init(gpa);
    defer out_a.deinit();
    var out_b: Io.Writer.Allocating = .init(gpa);
    defer out_b.deinit();

    // Interleave reads from both to show neither perturbs the other.
    _ = try pr_b.reader().streamRemaining(&out_b.writer);
    _ = try pr_a.reader().streamRemaining(&out_a.writer);

    try std.testing.expectEqualStrings("ID=alpine\n", out_a.writer.buffered());
    try std.testing.expectEqualStrings("P:musl\nV:1.2.5\n\n", out_b.writer.buffered());
}
