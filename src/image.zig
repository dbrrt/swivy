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

pub fn trimDotSlash(path: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, path, "./")) path[2..] else path;
}

test trimDotSlash {
    try std.testing.expectEqualStrings("a/b", trimDotSlash("./a/b"));
    try std.testing.expectEqualStrings("a/b", trimDotSlash("a/b"));
}
