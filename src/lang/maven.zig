//! Maven jar/war/ear analyzer (spec 005 T008).
//!
//! `parseJar` walks a zip archive's *central directory* — never linearly
//! scanning or decompressing entries it doesn't need (FR-004) — looking for
//! `META-INF/maven/<groupId>/<artifactId>/pom.properties` records. It
//! recurses into nested jars (an entry whose name ends in `.jar`) up to a
//! total depth of 3 (jar-in-jar-in-jar), per this wave's clarification;
//! anything deeper is skipped, not an error. A jar with no `pom.properties`
//! anywhere in its own or nested entries (a fat/shaded jar) is reported as
//! one unresolved-artifact package named after its own file, per spec.md's
//! "fat jar" acceptance scenario — clearly distinguishable from a real
//! Maven coordinate because its version is the literal string `"unknown"`,
//! never a real Maven version.
//!
//! ## Zip access
//!
//! `std.zip`'s own `Iterator`/`extract` (see zip.zig) are built around
//! `std.fs.File.Reader` — a real, seekable OS file — because that's what
//! `zig build`'s package-fetch/extract path needs. `LangDispatch.call`
//! (spec 005 T002, `metadatasink.zig`) hands every analyzer the entry's
//! content as an already-buffered `[]const u8` instead (see that type's
//! doc comment for why, and the follow-up it flags), so there is no file to
//! seek on here. This file reuses `std.zip`'s on-disk structs
//! (`CentralDirectoryFileHeader`, `LocalFileHeader`, the signature byte
//! constants) and re-implements the offset-walking `Iterator` does,
//! directly against the in-memory slice. This still reads only the central
//! directory to enumerate entries, and only decompresses the handful that
//! match `pom.properties`/`.jar` — never the archive's full contents up
//! front.
//!
//! It deliberately does **not** call `std.zip.EndRecord.findBuffer` or
//! `std.zip.Decompress.init` — the two `std.zip` entry points that would
//! otherwise be the obvious fit for an in-memory buffer. Both fail to
//! compile in this project's pinned Zig 0.16.0
//! (`findBuffer`'s own body returns `error.EndOfStream`, which isn't a
//! member of its declared `FindBufferError` return set; `Decompress.init`
//! builds a `Decompress`-shaped literal but is declared to return a bare
//! `Reader`) — genuine bugs in that stdlib build, not a misunderstanding of
//! the API, confirmed by `zig test`ing each in isolation. `findEndRecord`
//! below reimplements `findBuffer`'s own (correct) logic; entry
//! decompression goes straight to `std.compress.flate.Decompress`, which
//! `std.zip.Decompress` would otherwise have thinly wrapped.
//!
//! Zip64 (>4 GiB archives or way more than 65535 entries) is not handled;
//! `EndRecord`'s plain (non-zip64) fields are read as-is. Fine for this
//! wave's fixtures and for real-world jars, which are essentially never
//! that large; a genuinely huge jar falls back to the "malformed zip"
//! tolerant path below (empty result) rather than misreading it.

const std = @import("std");
const zip = std.zip;
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// `parse(gpa, kind, path, data)` — the `metadatasink.LangDispatch`-shaped
/// entry point a future integration phase (this wave's T014) wires up as
/// `LangDispatch.call` for `.jar` (jar/war/ear all classify as `.jar` — see
/// `metadatasink.classifyLang`). Every other `LangKind` yields an empty
/// slice, matching `lang/gem.zig`/`lang/npm.zig`'s same convention.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .jar => parseJar(gpa, path, data),
        else => &.{},
    };
}

/// Total nesting depth allowed (this wave's clarification): the outermost
/// jar is depth 1; a jar nested inside it is depth 2; a jar nested inside
/// that is depth 3. A `.jar` entry found while already at depth 3 is
/// skipped — not recursed into, not an error — since recursing would reach
/// depth 4.
const max_depth: u8 = 3;

/// `parseJarStats`'s result: the discovered packages, plus how many
/// `.jar` entries were seen at depth 3 and therefore not recursed into
/// (this wave's clarification: "deeper nesting is skipped and counted, not
/// an error"). Mirrors `lang/npm.zig`'s `Resolver.Merged` and
/// `lang/pypi.zig`'s `ParsedRequirements`: a side channel a caller that
/// wants the count (e.g. a future `--timings`/JSON surfacing of it) can
/// read directly, since `metadatasink.LangDispatch.call` can only return
/// `[]types.Package` — see `parseJar`'s doc comment for the thin wrapper
/// that drops this field for that entry point.
pub const ParsedJar = struct {
    packages: []types.Package,
    skipped_nested: usize,
};

/// The full result of walking `path`'s zip central directory, including how
/// many nested jars were skipped for sitting past `max_depth`. `parseJar`
/// below is the `metadatasink.LangDispatch`-shaped entry point that calls
/// this and returns only `.packages`; call this directly (as this file's
/// own "stops recursing past depth 3" test does) to observe
/// `skipped_nested` too.
///
/// Never errors on malformed/unrecognised zip content (Constitution IV,
/// this wave's clarification): a jar `std.zip.EndRecord.findBuffer` can't
/// make sense of, or whose central directory is truncated/inconsistent,
/// yields an empty package list from the walk, which then still produces
/// the one fat-jar fallback package below (since "found zero
/// pom.properties" and "couldn't even find a central directory" look the
/// same from here, and both are "nothing to say beyond the jar's own
/// name"). Only a real allocation failure (`OutOfMemory`) propagates.
pub fn parseJarStats(gpa: std.mem.Allocator, path: []const u8, data: []const u8) !ParsedJar {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    // `walkJar` only ever reports `error.OutOfMemory` (every malformed-zip
    // condition below resolves by returning/continuing, not erroring), so
    // there's nothing to swallow here — a real allocation failure should
    // propagate exactly like every other allocation in this file.
    var skipped_nested: usize = 0;
    try walkJar(gpa, path, data, 1, &packages, &skipped_nested);

    if (packages.items.len == 0) {
        try packages.append(gpa, .{
            .name = try gpa.dupe(u8, basename(path)),
            .version = "unknown",
            .ecosystem = .maven,
            .path = try gpa.dupe(u8, path),
        });
    }

    return .{ .packages = try packages.toOwnedSlice(gpa), .skipped_nested = skipped_nested };
}

/// Entry point matching `metadatasink.LangDispatch`'s per-kind analyzer
/// shape (`fn(gpa, path, data) ![]types.Package`, wired up by whatever
/// later phase builds the concrete `LangDispatch` table). `path` is the
/// entry's path within the layer, e.g. `"usr/lib/app/app.jar"`; it becomes
/// every discovered package's `Package.path` (FR-006), with nested jars
/// recorded as `"<outer path>!<inner entry name>"` so a report can show
/// exactly where a coordinate was found even through nesting. See
/// `parseJarStats` for the full result including how many nested jars were
/// skipped past the depth limit.
pub fn parseJar(gpa: std.mem.Allocator, path: []const u8, data: []const u8) ![]types.Package {
    return (try parseJarStats(gpa, path, data)).packages;
}

/// `path` is the last '/'-separated component of `p` (never the host OS's
/// separator — archive entry paths inside a jar/tar are always '/', so this
/// deliberately doesn't use `std.fs.path.basename`, which follows the
/// native target's separator).
fn basename(p: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, p, '/')) |idx| return p[idx + 1 ..];
    return p;
}

/// Reimplements `std.zip.EndRecord.findBuffer` (see this file's top doc
/// comment for why the stdlib version can't be called): finds the last
/// end-of-central-directory record signature in `data` and reads the fixed
/// fields that follow it. `null` (not an error) when the signature isn't
/// present at all, or the record would run past `data.len` — either way,
/// "not a zip file swivy can make sense of", handled the same as any other
/// malformed input this file tolerates.
fn findEndRecord(data: []const u8) ?zip.EndRecord {
    const pos = std.mem.lastIndexOf(u8, data, &zip.end_record_sig) orelse return null;
    const size = @sizeOf(zip.EndRecord);
    if (pos + size > data.len) return null;
    const record_ptr: *align(1) const zip.EndRecord = @ptrCast(data[pos..][0..size]);
    var record = record_ptr.*;
    if (native_endian != .little) std.mem.byteSwapAllFields(zip.EndRecord, &record);
    return record;
}

const CdEntry = struct {
    header: zip.CentralDirectoryFileHeader,
    /// Points into `data` (the archive bytes), valid as long as `data` is.
    filename: []const u8,
    next_offset: usize,
};

fn walkJar(
    gpa: std.mem.Allocator,
    path: []const u8,
    data: []const u8,
    depth: u8,
    out: *std.ArrayList(types.Package),
    skipped_nested: *usize,
) !void {
    const end = findEndRecord(data) orelse return;

    var offset: usize = end.central_directory_offset;
    var i: u64 = 0;
    while (i < end.record_count_total) : (i += 1) {
        const entry = readCdEntry(data, offset) orelse return;
        offset = entry.next_offset;

        if (matchPomProperties(entry.filename)) |coord| {
            const content = (try readZipEntryData(gpa, data, entry.header)) orelse continue;
            const version = parsePomVersion(content) orelse continue;
            try out.append(gpa, .{
                .name = try std.fmt.allocPrint(gpa, "{s}:{s}", .{ coord.group_id, coord.artifact_id }),
                .version = try gpa.dupe(u8, version),
                .ecosystem = .maven,
                .path = try gpa.dupe(u8, path),
            });
            continue;
        }

        if (std.mem.endsWith(u8, entry.filename, ".jar")) {
            if (depth >= max_depth) {
                skipped_nested.* += 1;
                continue;
            }
            const nested_data = (try readZipEntryData(gpa, data, entry.header)) orelse continue;
            const nested_path = try std.fmt.allocPrint(gpa, "{s}!{s}", .{ path, entry.filename });
            try walkJar(gpa, nested_path, nested_data, depth + 1, out, skipped_nested);
        }
    }
}

/// Reads one central-directory record at `offset`, mirroring
/// `std.zip.Iterator.next`'s field extraction but against a plain byte
/// slice instead of a `File.Reader`. Returns `null` for anything that
/// doesn't look like a valid record at that offset (bad signature, offset
/// runs past `data.len`) — the caller treats that as "stop walking this
/// jar's central directory", not a hard error, since a truncated/corrupt
/// jar is a tolerated, not fatal, input (Constitution IV).
fn readCdEntry(data: []const u8, offset: usize) ?CdEntry {
    const hdr_size = @sizeOf(zip.CentralDirectoryFileHeader);
    if (offset + hdr_size > data.len) return null;

    const header_ptr: *align(1) const zip.CentralDirectoryFileHeader = @ptrCast(data[offset..][0..hdr_size]);
    var header = header_ptr.*;
    if (native_endian != .little) std.mem.byteSwapAllFields(zip.CentralDirectoryFileHeader, &header);
    if (!std.mem.eql(u8, &header.signature, &zip.central_file_header_sig)) return null;

    const fname_start = offset + hdr_size;
    const fname_end = fname_start + header.filename_len;
    if (fname_end > data.len) return null;

    const next_offset = fname_end + @as(usize, header.extra_len) + header.comment_len;
    if (next_offset > data.len) return null;

    return .{ .header = header, .filename = data[fname_start..fname_end], .next_offset = next_offset };
}

const native_endian = @import("builtin").target.cpu.arch.endian();

/// Locates and decompresses one entry's data given its central-directory
/// record, via that entry's *local* file header (the central directory
/// only records where the local header is; the local header in turn says
/// exactly where the compressed bytes start — same two-hop lookup
/// `std.zip.Iterator.Entry.extract` performs against a real file, done here
/// against `data` directly). Returns `null` (not an error) for a
/// structurally-invalid local header or an unsupported compression method,
/// which the caller treats as "nothing usable in this entry", not a reason
/// to abandon the rest of the jar.
fn readZipEntryData(gpa: std.mem.Allocator, data: []const u8, header: zip.CentralDirectoryFileHeader) !?[]u8 {
    const lfh_size = @sizeOf(zip.LocalFileHeader);
    const lfh_off = header.local_file_header_offset;
    if (@as(u64, lfh_off) + lfh_size > data.len) return null;

    const lfh_ptr: *align(1) const zip.LocalFileHeader = @ptrCast(data[lfh_off..][0..lfh_size]);
    var lfh = lfh_ptr.*;
    if (native_endian != .little) std.mem.byteSwapAllFields(zip.LocalFileHeader, &lfh);
    if (!std.mem.eql(u8, &lfh.signature, &zip.local_file_header_sig)) return null;

    const data_start = @as(u64, lfh_off) + lfh_size + lfh.filename_len + lfh.extra_len;
    const compressed_len = header.compressed_size;
    if (data_start + compressed_len > data.len) return null;
    const compressed = data[data_start..][0..compressed_len];

    switch (header.compression_method) {
        .store => return try gpa.dupe(u8, compressed),
        .deflate => {
            // `std.zip.Decompress` would normally be the one-line way to
            // wrap this, but it doesn't compile in this project's pinned
            // Zig 0.16.0 (see this file's top doc comment) — go straight
            // to the `std.compress.flate.Decompress` it would have
            // wrapped. Zip entries are raw DEFLATE (no zlib/gzip header).
            var reader: std.Io.Reader = .fixed(compressed);
            const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
            var decompress: std.compress.flate.Decompress = .init(&reader, .raw, window);
            var out: std.Io.Writer.Allocating = .init(gpa);
            errdefer out.deinit();
            _ = decompress.reader.streamRemaining(&out.writer) catch return null;
            return try out.toOwnedSlice();
        },
        else => return null, // e.g. an unsupported/legacy method: skip this entry
    }
}

const PomCoord = struct { group_id: []const u8, artifact_id: []const u8 };

/// `META-INF/maven/<groupId>/<artifactId>/pom.properties` — exactly two
/// path segments between the fixed `META-INF/maven/` prefix and the
/// `pom.properties` filename (Maven writes the raw, dotted `groupId`
/// string as a single directory component, e.g. `com.example`, never
/// split into `com/example`).
fn matchPomProperties(filename: []const u8) ?PomCoord {
    const prefix = "META-INF/maven/";
    const suffix = "/pom.properties";
    if (!std.mem.startsWith(u8, filename, prefix)) return null;
    if (!std.mem.endsWith(u8, filename, suffix)) return null;
    const middle = filename[prefix.len .. filename.len - suffix.len];
    const slash = std.mem.indexOfScalar(u8, middle, '/') orelse return null;
    const group_id = middle[0..slash];
    const artifact_id = middle[slash + 1 ..];
    if (group_id.len == 0 or artifact_id.len == 0) return null;
    if (std.mem.indexOfScalar(u8, artifact_id, '/') != null) return null;
    return .{ .group_id = group_id, .artifact_id = artifact_id };
}

/// Parses a Java `.properties`-format `pom.properties` file just far enough
/// to pull out `version` (`groupId`/`artifactId` are already known from the
/// entry's own path, which Maven's `pom.properties` always agrees with).
/// Tolerant of `#`/`!` comment lines, either `=` or `:` as the separator,
/// and surrounding whitespace; returns `null` (not an error) when no
/// `version` key is present, which the caller treats as "nothing usable in
/// this entry" as with any other malformed record.
fn parsePomVersion(content: []const u8) ?[]const u8 {
    var version: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#' or line[0] == '!') continue;
        const eq = std.mem.indexOfAny(u8, line, "=:") orelse continue;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const value = std.mem.trim(u8, line[eq + 1 ..], " \t");
        if (std.mem.eql(u8, key, "version")) version = value;
    }
    return version;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn readFixture(gpa: std.mem.Allocator, comptime name: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/lang/maven/" ++ name, .{});
    defer file.close(io);
    var read_buffer: [4096]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    return gpa.dupe(u8, out.written());
}

test "parseJar finds a single pom.properties coordinate" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "simple.jar");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseJar(arena, "usr/lib/app/simple.jar", data);
    try testing.expectEqual(@as(usize, 1), pkgs.len);
    try testing.expectEqualStrings("com.example:simple-lib", pkgs[0].name);
    try testing.expectEqualStrings("1.2.3", pkgs[0].version);
    try testing.expectEqual(types.Ecosystem.maven, pkgs[0].ecosystem);
    try testing.expectEqualStrings("usr/lib/app/simple.jar", pkgs[0].path);
}

test "parseJar recurses into a nested jar and reports both coordinates" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "nested.jar");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseJar(arena, "app/nested.jar", data);
    try testing.expectEqual(@as(usize, 2), pkgs.len);

    var found_outer = false;
    var found_inner = false;
    for (pkgs) |p| {
        if (std.mem.eql(u8, p.name, "com.example:outer-app")) {
            found_outer = true;
            try testing.expectEqualStrings("2.0.0", p.version);
            try testing.expectEqualStrings("app/nested.jar", p.path);
        }
        if (std.mem.eql(u8, p.name, "com.example:inner-lib")) {
            found_inner = true;
            try testing.expectEqualStrings("0.9.0", p.version);
            // Nested-jar breadcrumb: outer path + '!' + the nested entry's
            // own name inside the outer archive.
            try testing.expectEqualStrings("app/nested.jar!lib/inner.jar", p.path);
        }
    }
    try testing.expect(found_outer);
    try testing.expect(found_inner);
}

test "parseJar stops recursing past depth 3 without erroring" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "deep.jar");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // deep.jar nests level1 (depth 1) -> level2 (depth 2) -> level3
    // (depth 3) -> level4 (would be depth 4, skipped and not recursed
    // into): exactly 3 coordinates, level4 absent, no error, and the skip
    // is counted (this wave's clarification: "skipped and counted, not an
    // error") — not just silently dropped.
    const result = try parseJarStats(arena, "deep.jar", data);
    try testing.expectEqual(@as(usize, 3), result.packages.len);
    try testing.expectEqual(@as(usize, 1), result.skipped_nested);
    for (result.packages) |p| {
        try testing.expect(!std.mem.eql(u8, p.name, "com.example:level4"));
    }

    // `parseJar` (the `LangDispatch`-shaped entry point) still returns the
    // identical package list; it just doesn't expose the count.
    const pkgs = try parseJar(arena, "deep.jar", data);
    try testing.expectEqual(@as(usize, 3), pkgs.len);
}

test "parseJar reports a fat jar with no pom.properties as one unresolved artifact" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "fat.jar");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseJar(arena, "app/service-fat.jar", data);
    try testing.expectEqual(@as(usize, 1), pkgs.len);
    try testing.expectEqualStrings("service-fat.jar", pkgs[0].name);
    try testing.expectEqualStrings("unknown", pkgs[0].version);
    try testing.expectEqual(types.Ecosystem.maven, pkgs[0].ecosystem);
    try testing.expectEqualStrings("app/service-fat.jar", pkgs[0].path);
}

test "parseJar tolerates non-zip garbage, falling back to the unresolved-artifact case" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseJar(arena, "broken.jar", "not actually a zip file at all");
    try testing.expectEqual(@as(usize, 1), pkgs.len);
    try testing.expectEqualStrings("broken.jar", pkgs[0].name);
    try testing.expectEqualStrings("unknown", pkgs[0].version);
}

test "parse dispatches .jar and ignores other LangKinds" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "simple.jar");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parse(arena, .jar, "app.jar", data);
    try testing.expectEqual(@as(usize, 1), pkgs.len);

    const none = try parse(arena, .npm_lockfile, "app.jar", data);
    try testing.expectEqual(@as(usize, 0), none.len);
}

test matchPomProperties {
    const c = matchPomProperties("META-INF/maven/com.example/simple-lib/pom.properties").?;
    try testing.expectEqualStrings("com.example", c.group_id);
    try testing.expectEqualStrings("simple-lib", c.artifact_id);

    try testing.expectEqual(@as(?PomCoord, null), matchPomProperties("META-INF/maven/com.example/pom.properties"));
    try testing.expectEqual(@as(?PomCoord, null), matchPomProperties("META-INF/MANIFEST.MF"));
}

test parsePomVersion {
    const props =
        \\#Generated by Maven
        \\#Wed Sep 24 00:00:00 UTC 2026
        \\version=1.2.3
        \\groupId=com.example
        \\artifactId=simple-lib
        \\
    ;
    try testing.expectEqualStrings("1.2.3", parsePomVersion(props).?);
    try testing.expectEqual(@as(?[]const u8, null), parsePomVersion("groupId=com.example\n"));
}
