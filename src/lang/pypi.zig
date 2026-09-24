//! PyPI ecosystem analyzer (spec 005 T005): `*.dist-info/METADATA`
//! (installed package name+version) and pinned `requirements.txt` entries.
//! Each parse function here is a pure function of one entry's bytes,
//! tolerant of malformed records, exactly like `pkgdb.zig`'s parsers.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// PEP 503 name normalisation: casefold, collapse any run of `-`, `_` or
/// `.` to a single `-` (the reference implementation is
/// `re.sub(r"[-_.]+", "-", name).lower()` — this mirrors that exactly,
/// including that it does not trim a leading/trailing separator, only
/// collapses runs). `Django` and `django` and `DJANGO` all normalise to
/// `django`; `zope.interface` normalises to `zope-interface`.
pub fn normalizeName(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var in_run = false;
    for (name) |c| {
        if (c == '-' or c == '_' or c == '.') {
            if (!in_run) try out.append(gpa, '-');
            in_run = true;
        } else {
            try out.append(gpa, std.ascii.toLower(c));
            in_run = false;
        }
    }
    return out.toOwnedSlice(gpa);
}

/// Parses a `*.dist-info/METADATA` file's RFC822-ish headers (headers end at
/// the first blank line; anything after, such as a long description, is
/// ignored) for `Name:` and `Version:`. `null` when either is missing —
/// tolerant of a malformed/incomplete record, not an error.
pub fn parseDistInfoMetadata(gpa: std.mem.Allocator, data: []const u8) !?types.Package {
    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        if (line.len == 0) break; // end of the header block
        if (name == null and std.mem.startsWith(u8, line, "Name:")) {
            name = std.mem.trim(u8, line["Name:".len..], " \t");
        } else if (version == null and std.mem.startsWith(u8, line, "Version:")) {
            version = std.mem.trim(u8, line["Version:".len..], " \t");
        }
    }
    if (name == null or version == null or name.?.len == 0 or version.?.len == 0) return null;

    return .{
        .name = try normalizeName(gpa, name.?),
        .version = try gpa.dupe(u8, version.?),
        .ecosystem = .pypi,
    };
}

/// A `name==version` requirement line, with any `[extras]` suffix on the
/// name stripped. `null` when the line isn't a single, exact pin (any other
/// specifier operator present — `>=`, `<=`, `~=`, `!=`, `>`, `<` — or more
/// than one comma-separated specifier, or no `==` at all).
fn pinnedSpec(spec: []const u8) ?struct { name: []const u8, version: []const u8 } {
    if (std.mem.indexOf(u8, spec, ">=") != null) return null;
    if (std.mem.indexOf(u8, spec, "<=") != null) return null;
    if (std.mem.indexOf(u8, spec, "~=") != null) return null;
    if (std.mem.indexOf(u8, spec, "!=") != null) return null;
    if (std.mem.indexOfScalar(u8, spec, '>') != null) return null;
    if (std.mem.indexOfScalar(u8, spec, '<') != null) return null;
    if (std.mem.indexOfScalar(u8, spec, ',') != null) return null;
    const idx = std.mem.indexOf(u8, spec, "==") orelse return null;
    var name = std.mem.trim(u8, spec[0..idx], " \t");
    if (std.mem.indexOfScalar(u8, name, '[')) |bi| name = std.mem.trimEnd(u8, name[0..bi], " \t");
    const version = std.mem.trim(u8, spec[idx + 2 ..], " \t");
    if (name.len == 0 or version.len == 0) return null;
    return .{ .name = name, .version = version };
}

pub const ParsedRequirements = struct {
    packages: []types.Package,
    /// Requirement lines seen that were NOT a simple `name==version` pin —
    /// an open-ended specifier (`>=`, `~=`, ...), more than one specifier, a
    /// bare unversioned name, a VCS/URL requirement, or an option line
    /// (`-r`, `-e`, `--hash`, ...). Per spec.md's clarification: skipped,
    /// never guessed at, but always counted so the omission is visible to a
    /// caller/test — this struct field is that side channel.
    unpinned_skipped: usize,
};

/// Parses a `requirements.txt`: blank lines and full-line comments are
/// ignored outright (not "requirement lines" at all); an option line
/// (`-e`, `-r`, `--hash`, ...) is counted as skipped without attempting to
/// strip an inline `#` from it first, since a VCS URL legitimately contains
/// `#` (`...git#egg=name`); every other non-empty line has its trailing
/// inline comment and PEP 508 environment marker (`; ...`) stripped, then is
/// classified as pinned or skipped by `pinnedSpec`.
pub fn parseRequirementsTxt(gpa: std.mem.Allocator, data: []const u8) !ParsedRequirements {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);
    var unpinned: usize = 0;

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        var line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        if (line[0] == '-') {
            unpinned += 1;
            continue;
        }

        if (std.mem.indexOfScalar(u8, line, '#')) |ci| {
            line = std.mem.trimEnd(u8, line[0..ci], " \t");
        }
        if (std.mem.indexOfScalar(u8, line, ';')) |mi| {
            line = std.mem.trimEnd(u8, line[0..mi], " \t");
        }
        if (line.len == 0) continue;

        const spec = pinnedSpec(line) orelse {
            unpinned += 1;
            continue;
        };
        try packages.append(gpa, .{
            .name = try normalizeName(gpa, spec.name),
            .version = try gpa.dupe(u8, spec.version),
            .ecosystem = .pypi,
        });
    }

    return .{ .packages = try packages.toOwnedSlice(gpa), .unpinned_skipped = unpinned };
}

/// The `metadatasink.LangDispatch`-shaped entry point for a single entry.
/// `[]types.Package` is all `LangDispatch.call` can return, so a
/// `.pypi_requirements` entry's `unpinned_skipped` count does not survive
/// this call — a caller that needs it (e.g. a future `--timings`/JSON
/// report of skipped-unpinned-requirements, mirroring how spec.md's
/// clarification asks the npm lockfile/node_modules disagreement to stay
/// visible) should call `parseRequirementsTxt` directly instead of going
/// through this wrapper, exactly as this file's own tests do.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .pypi_dist_info => blk: {
            var pkg = try parseDistInfoMetadata(gpa, data) orelse break :blk &.{};
            pkg.path = try gpa.dupe(u8, path);
            const out = try gpa.alloc(types.Package, 1);
            out[0] = pkg;
            break :blk out;
        },
        .pypi_requirements => blk: {
            const parsed = try parseRequirementsTxt(gpa, data);
            for (parsed.packages) |*p| p.path = try gpa.dupe(u8, path);
            break :blk parsed.packages;
        },
        else => &.{},
    };
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn readFixture(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    return gpa.dupe(u8, out.written());
}

fn freePkgs(gpa: std.mem.Allocator, pkgs: []types.Package) void {
    for (pkgs) |p| {
        gpa.free(p.name);
        gpa.free(p.version);
        if (p.path.len > 0) gpa.free(p.path);
    }
    gpa.free(pkgs);
}

test normalizeName {
    const gpa = testing.allocator;
    {
        const n = try normalizeName(gpa, "Django");
        defer gpa.free(n);
        try testing.expectEqualStrings("django", n);
    }
    {
        const n = try normalizeName(gpa, "zope.interface");
        defer gpa.free(n);
        try testing.expectEqualStrings("zope-interface", n);
    }
    {
        const n = try normalizeName(gpa, "Foo__Bar--Baz");
        defer gpa.free(n);
        try testing.expectEqualStrings("foo-bar-baz", n);
    }
    {
        const n = try normalizeName(gpa, "friendly-BARD");
        defer gpa.free(n);
        try testing.expectEqualStrings("friendly-bard", n);
    }
}

test "parseDistInfoMetadata reads a real fixture" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/pypi/dist-info/Django-4.2.11.dist-info/METADATA");
    defer gpa.free(data);

    const pkg = (try parseDistInfoMetadata(gpa, data)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    // PEP 503-normalised: "Django" -> "django".
    try testing.expectEqualStrings("django", pkg.name);
    try testing.expectEqualStrings("4.2.11", pkg.version);
    try testing.expectEqual(types.Ecosystem.pypi, pkg.ecosystem);
}

test "parseDistInfoMetadata returns null without a Version header" {
    const gpa = testing.allocator;
    const pkg = try parseDistInfoMetadata(gpa, "Metadata-Version: 2.1\nName: incomplete\n\nbody\n");
    try testing.expectEqual(@as(?types.Package, null), pkg);
}

test "parseRequirementsTxt separates pinned from unpinned and counts the latter" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/pypi/requirements/requirements.txt");
    defer gpa.free(data);

    const parsed = try parseRequirementsTxt(gpa, data);
    defer freePkgs(gpa, parsed.packages);

    try testing.expectEqual(@as(usize, 3), parsed.packages.len);
    try testing.expectEqual(@as(usize, 4), parsed.unpinned_skipped);

    var found_flask = false;
    var found_django = false;
    var found_itsdangerous = false;
    for (parsed.packages) |p| {
        try testing.expectEqual(types.Ecosystem.pypi, p.ecosystem);
        if (std.mem.eql(u8, p.name, "flask")) {
            found_flask = true;
            try testing.expectEqualStrings("2.3.2", p.version);
        }
        if (std.mem.eql(u8, p.name, "django")) {
            found_django = true;
            try testing.expectEqualStrings("4.2.11", p.version);
        }
        if (std.mem.eql(u8, p.name, "itsdangerous")) {
            found_itsdangerous = true;
            try testing.expectEqualStrings("2.1.2", p.version);
        }
    }
    try testing.expect(found_flask and found_django and found_itsdangerous);
}

test "parseRequirementsTxt on an all-pinned file skips nothing" {
    const gpa = testing.allocator;
    const parsed = try parseRequirementsTxt(gpa, "flask==2.3.2\nrequests==2.31.0\n");
    defer freePkgs(gpa, parsed.packages);
    try testing.expectEqual(@as(usize, 2), parsed.packages.len);
    try testing.expectEqual(@as(usize, 0), parsed.unpinned_skipped);
}

test "parse dispatches by LangKind" {
    const gpa = testing.allocator;

    const dist_pkgs = try parse(gpa, .pypi_dist_info, "site-packages/Flask-3.0.0.dist-info/METADATA", "Name: Flask\nVersion: 3.0.0\n\n");
    defer freePkgs(gpa, dist_pkgs);
    try testing.expectEqual(@as(usize, 1), dist_pkgs.len);
    try testing.expectEqualStrings("flask", dist_pkgs[0].name);
    try testing.expectEqualStrings("site-packages/Flask-3.0.0.dist-info/METADATA", dist_pkgs[0].path);

    const req_pkgs = try parse(gpa, .pypi_requirements, "requirements.txt", "click==8.1.7\nrequests>=2.0\n");
    defer freePkgs(gpa, req_pkgs);
    try testing.expectEqual(@as(usize, 1), req_pkgs.len);
    try testing.expectEqualStrings("click", req_pkgs[0].name);
    try testing.expectEqualStrings("requirements.txt", req_pkgs[0].path);

    const other = try parse(gpa, .npm_lockfile, "x", "y");
    try testing.expectEqual(@as(usize, 0), other.len);
}
