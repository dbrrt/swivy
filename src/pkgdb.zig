//! Parsers for OS package databases found inside image layers.

const std = @import("std");
const types = @import("types.zig");

pub const DbKind = enum { apk, dpkg, rpm };

/// Maps a path inside a layer to a known package database.
pub fn classify(path: []const u8) ?DbKind {
    const p = if (std.mem.startsWith(u8, path, "./")) path[2..] else path;
    if (std.mem.eql(u8, p, "lib/apk/db/installed")) return .apk;
    if (std.mem.eql(u8, p, "usr/lib/apk/db/installed")) return .apk;
    if (std.mem.eql(u8, p, "var/lib/dpkg/status")) return .dpkg;
    if (std.mem.eql(u8, p, "var/lib/rpm/Packages")) return .rpm;
    if (std.mem.eql(u8, p, "var/lib/rpm/rpmdb.sqlite")) return .rpm;
    if (std.mem.eql(u8, p, "usr/lib/sysimage/rpm/rpmdb.sqlite")) return .rpm;
    return null;
}

pub fn parse(gpa: std.mem.Allocator, kind: DbKind, data: []const u8) ![]types.Package {
    return switch (kind) {
        .apk => parseApkInstalled(gpa, data),
        .dpkg => parseDpkgStatus(gpa, data),
        // TODO: rpm databases are BerkeleyDB/SQLite; needs a dedicated reader.
        .rpm => &.{},
    };
}

/// Parses Alpine's /lib/apk/db/installed format: records separated by blank
/// lines, with single-letter keys ("P:" = name, "V:" = version).
pub fn parseApkInstalled(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) {
            if (name != null and version != null) {
                try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .alpine });
            }
            name = null;
            version = null;
            continue;
        }
        if (std.mem.startsWith(u8, line, "P:")) name = line[2..];
        if (std.mem.startsWith(u8, line, "V:")) version = line[2..];
    }
    if (name != null and version != null) {
        try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .alpine });
    }
    return packages.toOwnedSlice(gpa);
}

/// Parses Debian's /var/lib/dpkg/status format: RFC-822-style paragraphs.
/// Only packages whose Status contains "installed" are returned.
pub fn parseDpkgStatus(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var installed = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) {
            if (name != null and version != null and installed) {
                try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .debian });
            }
            name = null;
            version = null;
            installed = false;
            continue;
        }
        if (std.mem.startsWith(u8, line, "Package: ")) name = line["Package: ".len..];
        if (std.mem.startsWith(u8, line, "Version: ")) version = line["Version: ".len..];
        if (std.mem.startsWith(u8, line, "Status: ")) {
            installed = std.mem.indexOf(u8, line, " installed") != null;
        }
    }
    if (name != null and version != null and installed) {
        try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .debian });
    }
    return packages.toOwnedSlice(gpa);
}

test parseApkInstalled {
    const data =
        \\C:Q1abcdef=
        \\P:musl
        \\V:1.2.5-r0
        \\A:x86_64
        \\
        \\P:zlib
        \\V:1.3.1-r1
        \\
    ;
    const pkgs = try parseApkInstalled(std.testing.allocator, data);
    defer std.testing.allocator.free(pkgs);
    try std.testing.expectEqual(@as(usize, 2), pkgs.len);
    try std.testing.expectEqualStrings("musl", pkgs[0].name);
    try std.testing.expectEqualStrings("1.2.5-r0", pkgs[0].version);
    try std.testing.expectEqualStrings("zlib", pkgs[1].name);
}

test parseDpkgStatus {
    const data =
        \\Package: libssl3
        \\Status: install ok installed
        \\Version: 3.0.11-1~deb12u2
        \\
        \\Package: removed-pkg
        \\Status: deinstall ok config-files
        \\Version: 1.0
        \\
    ;
    const pkgs = try parseDpkgStatus(std.testing.allocator, data);
    defer std.testing.allocator.free(pkgs);
    try std.testing.expectEqual(@as(usize, 1), pkgs.len);
    try std.testing.expectEqualStrings("libssl3", pkgs[0].name);
    try std.testing.expectEqual(types.Ecosystem.debian, pkgs[0].ecosystem);
}

test classify {
    try std.testing.expectEqual(DbKind.apk, classify("./lib/apk/db/installed").?);
    try std.testing.expectEqual(DbKind.dpkg, classify("var/lib/dpkg/status").?);
    try std.testing.expectEqual(@as(?DbKind, null), classify("etc/passwd"));
}
