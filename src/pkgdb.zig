//! Parsers for OS package databases found inside image layers.

const std = @import("std");
const types = @import("types.zig");

pub const DbKind = enum { apk, dpkg, dpkg_status_d, rpm_sqlite, rpm_bdb, rpm_ndb };

/// Maps a path inside a layer to a known package database.
pub fn classify(path: []const u8) ?DbKind {
    const p = if (std.mem.startsWith(u8, path, "./")) path[2..] else path;
    if (std.mem.eql(u8, p, "lib/apk/db/installed")) return .apk;
    if (std.mem.eql(u8, p, "usr/lib/apk/db/installed")) return .apk;
    if (std.mem.eql(u8, p, "var/lib/dpkg/status")) return .dpkg;
    if (std.mem.startsWith(u8, p, "var/lib/dpkg/status.d/") and p.len > "var/lib/dpkg/status.d/".len) {
        return .dpkg_status_d;
    }
    if (std.mem.eql(u8, p, "var/lib/rpm/Packages")) return .rpm_bdb;
    if (std.mem.eql(u8, p, "var/lib/rpm/rpmdb.sqlite")) return .rpm_sqlite;
    if (std.mem.eql(u8, p, "usr/lib/sysimage/rpm/rpmdb.sqlite")) return .rpm_sqlite;
    if (std.mem.eql(u8, p, "usr/lib/sysimage/rpm/Packages.db")) return .rpm_ndb;
    return null;
}

pub fn parse(gpa: std.mem.Allocator, kind: DbKind, data: []const u8) ![]types.Package {
    return switch (kind) {
        .apk => parseApkInstalled(gpa, data),
        .dpkg => parseDpkgStatus(gpa, data),
        .dpkg_status_d => blk: {
            const pkg = try parseDpkgStatusD(gpa, data) orelse break :blk &.{};
            const out = try gpa.alloc(types.Package, 1);
            out[0] = pkg;
            break :blk out;
        },
        .rpm_sqlite => parseRpmSqlite(gpa, data),
        .rpm_bdb => parseRpmBdb(gpa, data),
        .rpm_ndb => parseRpmNdb(gpa, data),
    };
}

/// Parses Alpine's /lib/apk/db/installed format: records separated by blank
/// lines, with single-letter keys ("P:" = name, "V:" = version, "o:" =
/// origin). The origin field (spec 004 FR-012) is apk's own notion of
/// "source package": several binary sub-packages built from one apkbuild
/// (e.g. musl's `-dev`/`-dbg` variants) share one origin, and OSV.dev
/// indexes Alpine advisories under that origin name, not always under
/// every binary name — `db/match.zig` queries `source_name orelse name`.
pub fn parseApkInstalled(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var origin: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) {
            if (name != null and version != null) {
                try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .alpine, .source_name = origin });
            }
            name = null;
            version = null;
            origin = null;
            continue;
        }
        if (std.mem.startsWith(u8, line, "P:")) name = line[2..];
        if (std.mem.startsWith(u8, line, "V:")) version = line[2..];
        if (std.mem.startsWith(u8, line, "o:")) origin = line[2..];
    }
    if (name != null and version != null) {
        try packages.append(gpa, .{ .name = name.?, .version = version.?, .ecosystem = .alpine, .source_name = origin });
    }
    return packages.toOwnedSlice(gpa);
}

/// Parses Debian's /var/lib/dpkg/status format: RFC-822-style paragraphs.
/// Only packages whose Status contains "installed" are returned. The
/// `Source:` field (spec 004 FR-012), when present, is dpkg's own record of
/// which source package this binary package was built from — often a
/// different name (e.g. binary `libssl3` from source `openssl`), and
/// optionally that source package's own version in parentheses
/// (`Source: name (version)`) when it differs from `Version:`. OSV.dev
/// indexes Debian/Ubuntu advisories under the source name, so
/// `db/match.zig` queries `source_name orelse name` /
/// `source_version orelse version`.
pub fn parseDpkgStatus(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var installed = false;
    var source_name: ?[]const u8 = null;
    var source_version: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) {
            if (name != null and version != null and installed) {
                try packages.append(gpa, .{
                    .name = name.?,
                    .version = version.?,
                    .ecosystem = .debian,
                    .source_name = source_name,
                    .source_version = source_version,
                });
            }
            name = null;
            version = null;
            installed = false;
            source_name = null;
            source_version = null;
            continue;
        }
        if (std.mem.startsWith(u8, line, "Package: ")) name = line["Package: ".len..];
        if (std.mem.startsWith(u8, line, "Version: ")) version = line["Version: ".len..];
        if (std.mem.startsWith(u8, line, "Status: ")) {
            installed = std.mem.indexOf(u8, line, " installed") != null;
        }
        if (std.mem.startsWith(u8, line, "Source: ")) {
            const parsed = parseDpkgSource(line["Source: ".len..]);
            source_name = parsed.name;
            source_version = parsed.version;
        }
    }
    if (name != null and version != null and installed) {
        try packages.append(gpa, .{
            .name = name.?,
            .version = version.?,
            .ecosystem = .debian,
            .source_name = source_name,
            .source_version = source_version,
        });
    }
    return packages.toOwnedSlice(gpa);
}

const DpkgSource = struct { name: []const u8, version: ?[]const u8 };

/// Parses a dpkg `Source:` field value: `"name"` or `"name (version)"`.
/// Slices borrow from `value` (itself borrowed from the caller's `data`
/// buffer), exactly like every other field this parser extracts.
fn parseDpkgSource(value: []const u8) DpkgSource {
    const open = std.mem.indexOfScalar(u8, value, '(') orelse return .{ .name = value, .version = null };
    const name = std.mem.trimEnd(u8, value[0..open], " ");
    const close = std.mem.lastIndexOfScalar(u8, value, ')') orelse return .{ .name = name, .version = null };
    if (close <= open) return .{ .name = name, .version = null };
    return .{ .name = name, .version = value[open + 1 .. close] };
}

/// Parses a distroless-style `var/lib/dpkg/status.d/<pkg>` single-package
/// stanza: same RFC-822 format as `status`, but for exactly one package and
/// typically without a `Status:` line — presence of the file implies
/// installed.
pub fn parseDpkgStatusD(gpa: std.mem.Allocator, data: []const u8) !?types.Package {
    _ = gpa;
    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var installed = true;
    var source_name: ?[]const u8 = null;
    var source_version: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "Package: ")) name = line["Package: ".len..];
        if (std.mem.startsWith(u8, line, "Version: ")) version = line["Version: ".len..];
        if (std.mem.startsWith(u8, line, "Status: ")) {
            installed = std.mem.indexOf(u8, line, " installed") != null;
        }
        // Same `Source:` semantics as `parseDpkgStatus` (FR-012): distroless
        // stanzas carry it too (`libc6` is built from `glibc`, `libssl3` from
        // `openssl`), and OSV.dev's Debian advisories are keyed by source
        // name — without it a distroless image matched nothing (spec 007
        // T005 found gcr.io/distroless/base-debian12 reporting 0 findings
        // against Trivy's 30).
        if (std.mem.startsWith(u8, line, "Source: ")) {
            const parsed = parseDpkgSource(line["Source: ".len..]);
            source_name = parsed.name;
            source_version = parsed.version;
        }
    }
    if (name == null or version == null or !installed) return null;
    return .{
        .name = name.?,
        .version = version.?,
        .ecosystem = .debian,
        .source_name = source_name,
        .source_version = source_version,
    };
}

test parseDpkgStatusD {
    const data =
        \\Package: libc6
        \\Version: 2.36-9
        \\
    ;
    const pkg = (try parseDpkgStatusD(std.testing.allocator, data)).?;
    try std.testing.expectEqualStrings("libc6", pkg.name);
    try std.testing.expectEqualStrings("2.36-9", pkg.version);
    try std.testing.expectEqual(@as(?[]const u8, null), pkg.source_name);
}

test "parseDpkgStatusD: a distroless stanza's Source: line is extracted (spec 007 T005)" {
    // Verbatim head of `var/lib/dpkg/status.d/libc6` from
    // gcr.io/distroless/base-debian12 (no Status: line; the file's
    // presence means installed).
    const data =
        \\Package: libc6
        \\Source: glibc
        \\Version: 2.36-9+deb12u14
        \\Architecture: amd64
        \\Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>
        \\
    ;
    const pkg = (try parseDpkgStatusD(std.testing.allocator, data)).?;
    try std.testing.expectEqualStrings("libc6", pkg.name);
    try std.testing.expectEqualStrings("2.36-9+deb12u14", pkg.version);
    try std.testing.expectEqualStrings("glibc", pkg.source_name.?);
    try std.testing.expectEqual(@as(?[]const u8, null), pkg.source_version);

    const with_version =
        \\Package: libssl3
        \\Source: openssl (3.0.20-1~deb12u2)
        \\Version: 3.0.20-1~deb12u2+b1
        \\
    ;
    const ssl = (try parseDpkgStatusD(std.testing.allocator, with_version)).?;
    try std.testing.expectEqualStrings("openssl", ssl.source_name.?);
    try std.testing.expectEqualStrings("3.0.20-1~deb12u2", ssl.source_version.?);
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
    try std.testing.expectEqual(@as(?[]const u8, null), pkgs[0].source_name);
    try std.testing.expectEqualStrings("zlib", pkgs[1].name);
}

test "parseApkInstalled: an o: origin line is extracted as source_name (FR-012)" {
    const data =
        \\P:musl-dbg
        \\V:1.2.5-r0
        \\o:musl
        \\
    ;
    const pkgs = try parseApkInstalled(std.testing.allocator, data);
    defer std.testing.allocator.free(pkgs);
    try std.testing.expectEqual(@as(usize, 1), pkgs.len);
    try std.testing.expectEqualStrings("musl-dbg", pkgs[0].name);
    try std.testing.expectEqualStrings("musl", pkgs[0].source_name.?);
    try std.testing.expectEqual(@as(?[]const u8, null), pkgs[0].source_version);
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
    try std.testing.expectEqual(@as(?[]const u8, null), pkgs[0].source_name);
}

test "parseDpkgStatus: a Source: line differing from Package:, with a version, is extracted (FR-012)" {
    const data =
        \\Package: libssl3
        \\Status: install ok installed
        \\Source: openssl (3.0.11-1~deb12u2)
        \\Version: 3.0.11-1~deb12u2+b1
        \\
    ;
    const pkgs = try parseDpkgStatus(std.testing.allocator, data);
    defer std.testing.allocator.free(pkgs);
    try std.testing.expectEqual(@as(usize, 1), pkgs.len);
    try std.testing.expectEqualStrings("libssl3", pkgs[0].name);
    try std.testing.expectEqualStrings("3.0.11-1~deb12u2+b1", pkgs[0].version);
    try std.testing.expectEqualStrings("openssl", pkgs[0].source_name.?);
    try std.testing.expectEqualStrings("3.0.11-1~deb12u2", pkgs[0].source_version.?);
}

test "parseDpkgStatus: a Source: line with no version in parentheses leaves source_version null" {
    const data =
        \\Package: libssl3
        \\Status: install ok installed
        \\Source: openssl
        \\Version: 3.0.11-1~deb12u2
        \\
    ;
    const pkgs = try parseDpkgStatus(std.testing.allocator, data);
    defer std.testing.allocator.free(pkgs);
    try std.testing.expectEqual(@as(usize, 1), pkgs.len);
    try std.testing.expectEqualStrings("openssl", pkgs[0].source_name.?);
    try std.testing.expectEqual(@as(?[]const u8, null), pkgs[0].source_version);
}

test classify {
    try std.testing.expectEqual(DbKind.apk, classify("./lib/apk/db/installed").?);
    try std.testing.expectEqual(DbKind.dpkg, classify("var/lib/dpkg/status").?);
    try std.testing.expectEqual(DbKind.dpkg_status_d, classify("var/lib/dpkg/status.d/libc6").?);
    try std.testing.expectEqual(DbKind.rpm_sqlite, classify("var/lib/rpm/rpmdb.sqlite").?);
    try std.testing.expectEqual(DbKind.rpm_bdb, classify("var/lib/rpm/Packages").?);
    try std.testing.expectEqual(DbKind.rpm_ndb, classify("usr/lib/sysimage/rpm/Packages.db").?);
    try std.testing.expectEqual(@as(?DbKind, null), classify("etc/passwd"));
}

// ---------------------------------------------------------------------------
// rpm package databases.
//
// All three on-disk backends (sqlite, BerkeleyDB hash, ndb) store the same
// payload per package: an rpm "header" blob — a binary tag/value structure.
// Each container-specific reader below extracts raw header blobs and hands
// them to `parseHeaderBlob`, so the three formats share all tag-parsing
// logic and differ only in how they locate each blob's bytes.
// ---------------------------------------------------------------------------

const rpm_header_magic = [_]u8{ 0x8e, 0xad, 0xe8, 0x01 };

const RpmTag = struct {
    const name: i32 = 1000;
    const version: i32 = 1001;
    const release: i32 = 1002;
    const epoch: i32 = 1003;
    const arch: i32 = 1022;
};

const RpmType = struct {
    const int32: u32 = 4;
    const string: u32 = 6;
};

/// Parses a single rpm header blob (the payload rpm stores per package in
/// every db backend) and extracts name/version/release/epoch/arch. Returns
/// `null` (not an error) for a structurally-invalid individual blob — that's
/// a skippable bad record, distinct from a corrupt *container* format.
///
/// Two framings are accepted. What rpm actually stores in its databases is
/// `headerExport()`'s output: the index-entry count `il` and data length
/// `dl` (both big-endian u32) at offset 0, then `il` 16-byte index entries,
/// then `dl` bytes of data — no magic. The 8-byte header magic + reserved
/// prefix (`8e ad e8 01 00 00 00 00`) only exists in the on-disk package
/// format and in this file's hand-built fixtures; it is skipped when
/// present. Spec 007 T005: with the magic required, every real RHEL/Fedora
/// database (ubi9-minimal: 109 packages) parsed to zero packages.
fn parseHeaderBlob(gpa: std.mem.Allocator, blob: []const u8) !?types.Package {
    if (blob.len < 8) return null;
    const framed = std.mem.eql(u8, blob[0..4], &rpm_header_magic);
    const counts_start: usize = if (framed) 8 else 0;
    if (blob.len < counts_start + 8) return null;

    const il = std.mem.readInt(u32, blob[counts_start..][0..4], .big);
    const dl = std.mem.readInt(u32, blob[counts_start + 4 ..][0..4], .big);
    const index_start = counts_start + 8;
    const index_bytes = @as(u64, il) * 16;
    if (index_start + index_bytes > blob.len) return null;
    const data_start = index_start + index_bytes;
    const data_end = data_start + dl;
    if (data_end > blob.len) return null;
    const data = blob[data_start..data_end];

    var name: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var release: ?[]const u8 = null;
    var arch: []const u8 = "";
    var epoch: ?u32 = null;

    var i: usize = 0;
    while (i < il) : (i += 1) {
        const entry_off = index_start + i * 16;
        const tag = std.mem.readInt(i32, blob[entry_off..][0..4], .big);
        const typ = std.mem.readInt(u32, blob[entry_off + 4 ..][0..4], .big);
        const offset = std.mem.readInt(u32, blob[entry_off + 8 ..][0..4], .big);

        if (offset > data.len) continue;

        switch (tag) {
            RpmTag.name, RpmTag.version, RpmTag.release, RpmTag.arch => {
                if (typ != RpmType.string) continue;
                const rest = data[offset..];
                const nul = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
                const s = try gpa.dupe(u8, rest[0..nul]);
                switch (tag) {
                    RpmTag.name => name = s,
                    RpmTag.version => version = s,
                    RpmTag.release => release = s,
                    RpmTag.arch => arch = s,
                    else => unreachable,
                }
            },
            RpmTag.epoch => {
                if (typ != RpmType.int32 or offset + 4 > data.len) continue;
                epoch = std.mem.readInt(u32, data[offset..][0..4], .big);
            },
            else => {},
        }
    }

    if (name == null or version == null) return null;
    // When release and/or epoch fold into a combined version string, the
    // raw `version`/`release` dupes are superseded by it and must be freed
    // so only the returned Package.version stays owned by the caller.
    const version_str = if (release) |r| blk: {
        const s = if (epoch) |e|
            try std.fmt.allocPrint(gpa, "{d}:{s}-{s}", .{ e, version.?, r })
        else
            try std.fmt.allocPrint(gpa, "{s}-{s}", .{ version.?, r });
        gpa.free(version.?);
        gpa.free(r);
        break :blk s;
    } else if (epoch) |e| blk: {
        const s = try std.fmt.allocPrint(gpa, "{d}:{s}", .{ e, version.? });
        gpa.free(version.?);
        break :blk s;
    } else version.?;

    return .{
        .name = name.?,
        .version = version_str,
        .ecosystem = .rpm,
        .epoch = epoch,
        .arch = arch,
    };
}

test parseHeaderBlob {
    const gpa = std.testing.allocator;

    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    // Data section: "bash\0" "5.2.15\0" "1.fc38\0" "x86_64\0"
    const name_off: u32 = 0;
    try data.appendSlice(gpa, "bash\x00");
    const version_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "5.2.15\x00");
    const release_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "1.fc38\x00");
    const arch_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "x86_64\x00");
    const epoch_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, &[_]u8{ 0, 0, 0, 2 }); // epoch = 2, BE

    const Entry = struct { tag: i32, typ: u32, offset: u32, count: u32 };
    const entries = [_]Entry{
        .{ .tag = RpmTag.name, .typ = RpmType.string, .offset = name_off, .count = 1 },
        .{ .tag = RpmTag.version, .typ = RpmType.string, .offset = version_off, .count = 1 },
        .{ .tag = RpmTag.release, .typ = RpmType.string, .offset = release_off, .count = 1 },
        .{ .tag = RpmTag.arch, .typ = RpmType.string, .offset = arch_off, .count = 1 },
        .{ .tag = RpmTag.epoch, .typ = RpmType.int32, .offset = epoch_off, .count = 1 },
    };

    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(gpa);
    try blob.appendSlice(gpa, &rpm_header_magic);
    try blob.appendSlice(gpa, &[_]u8{ 0, 0, 0, 0 }); // reserved
    var il_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &il_buf, entries.len, .big);
    try blob.appendSlice(gpa, &il_buf);
    var dl_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &dl_buf, @intCast(data.items.len), .big);
    try blob.appendSlice(gpa, &dl_buf);
    for (entries) |e| {
        var buf: [16]u8 = undefined;
        std.mem.writeInt(i32, buf[0..4], e.tag, .big);
        std.mem.writeInt(u32, buf[4..8], e.typ, .big);
        std.mem.writeInt(u32, buf[8..12], e.offset, .big);
        std.mem.writeInt(u32, buf[12..16], e.count, .big);
        try blob.appendSlice(gpa, &buf);
    }
    try blob.appendSlice(gpa, data.items);

    const pkg = (try parseHeaderBlob(gpa, blob.items)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    defer gpa.free(pkg.arch);
    try std.testing.expectEqualStrings("bash", pkg.name);
    try std.testing.expectEqualStrings("2:5.2.15-1.fc38", pkg.version);
    try std.testing.expectEqualStrings("x86_64", pkg.arch);
    try std.testing.expectEqual(@as(?u32, 2), pkg.epoch);
}

test "parseHeaderBlob without epoch" {
    const gpa = std.testing.allocator;
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    const name_off: u32 = 0;
    try data.appendSlice(gpa, "zlib\x00");
    const version_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "1.3.1\x00");
    const release_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "1\x00");

    const Entry = struct { tag: i32, typ: u32, offset: u32, count: u32 };
    const entries = [_]Entry{
        .{ .tag = RpmTag.name, .typ = RpmType.string, .offset = name_off, .count = 1 },
        .{ .tag = RpmTag.version, .typ = RpmType.string, .offset = version_off, .count = 1 },
        .{ .tag = RpmTag.release, .typ = RpmType.string, .offset = release_off, .count = 1 },
    };

    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(gpa);
    try blob.appendSlice(gpa, &rpm_header_magic);
    try blob.appendSlice(gpa, &[_]u8{ 0, 0, 0, 0 });
    var il_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &il_buf, entries.len, .big);
    try blob.appendSlice(gpa, &il_buf);
    var dl_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &dl_buf, @intCast(data.items.len), .big);
    try blob.appendSlice(gpa, &dl_buf);
    for (entries) |e| {
        var buf: [16]u8 = undefined;
        std.mem.writeInt(i32, buf[0..4], e.tag, .big);
        std.mem.writeInt(u32, buf[4..8], e.typ, .big);
        std.mem.writeInt(u32, buf[8..12], e.offset, .big);
        std.mem.writeInt(u32, buf[12..16], e.count, .big);
        try blob.appendSlice(gpa, &buf);
    }
    try blob.appendSlice(gpa, data.items);

    const pkg = (try parseHeaderBlob(gpa, blob.items)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    try std.testing.expectEqualStrings("zlib", pkg.name);
    try std.testing.expectEqualStrings("1.3.1-1", pkg.version);
    try std.testing.expectEqual(@as(?u32, null), pkg.epoch);
}

/// Page geometry of one SQLite file: the page size and the usable size
/// (page size minus the per-page reserved bytes at header offset 20),
/// which the overflow-chain arithmetic in `sqliteCellPayload` needs.
const SqliteGeometry = struct {
    page_size: u32,
    usable: u32,
};

/// Reads the on-disk SQLite file format directly (no libsqlite3): parses the
/// file header for the page size, walks the schema table on page 1 to find
/// `Packages`'s root page, then walks that table b-tree yielding each row's
/// `blob` column. Read-only, single-table, no index pages. A payload that
/// does not fit in its leaf cell continues on a chain of overflow pages,
/// which `sqliteCellPayload` follows and reassembles: every real rpm header
/// is far larger than a 4 KiB page (bash on ubi9 is ~100 KiB), so before
/// spec 007 T005 taught this reader overflow chains a real RHEL image
/// yielded zero packages (only the tiny fixture's headers fit in one page).
/// A truncated or looping chain skips that row rather than failing the
/// whole database.
pub fn parseRpmSqlite(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    if (data.len < 100 or !std.mem.eql(u8, data[0..16], "SQLite format 3\x00")) {
        return error.CorruptDatabase;
    }
    const page_size_raw = std.mem.readInt(u16, data[16..18], .big);
    const page_size: u32 = if (page_size_raw == 1) 65536 else page_size_raw;
    if (page_size < 512 or data.len < page_size) return error.CorruptDatabase;
    const reserved: u32 = data[20];
    if (reserved >= page_size) return error.CorruptDatabase;
    const geo: SqliteGeometry = .{ .page_size = page_size, .usable = page_size - reserved };

    const root_page = try findSqliteTableRoot(data, geo, "Packages");

    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var cells: std.ArrayList([]const u8) = .empty;
    defer cells.deinit(gpa);
    try collectSqliteTableLeafCells(gpa, data, page_size, root_page, &cells);

    for (cells.items) |cell| {
        const payload = try sqliteCellPayload(gpa, data, geo, cell) orelse continue;
        defer payload.deinit(gpa);
        const columns = try sqliteParseRecord(gpa, payload.bytes);
        defer gpa.free(columns);
        // Packages(hnum INTEGER PRIMARY KEY, blob BLOB): column 0 is the
        // rowid alias (typically NULL in the record itself); column 1 is
        // the rpm header blob.
        if (columns.len < 2) continue;
        const blob = columns[columns.len - 1];
        if (try parseHeaderBlob(gpa, blob)) |pkg| try packages.append(gpa, pkg);
    }

    return packages.toOwnedSlice(gpa);
}

fn findSqliteTableRoot(data: []const u8, geo: SqliteGeometry, table_name: []const u8) !u32 {
    var cells: std.ArrayList([]const u8) = .empty;
    const gpa = std.heap.page_allocator;
    defer cells.deinit(gpa);
    try collectSqliteTableLeafCells(gpa, data, geo.page_size, 1, &cells);

    for (cells.items) |cell| {
        const payload = try sqliteCellPayload(gpa, data, geo, cell) orelse continue;
        defer payload.deinit(gpa);
        const columns = try sqliteParseRecord(gpa, payload.bytes);
        defer gpa.free(columns);
        // sqlite_schema(type, name, tbl_name, rootpage, sql)
        if (columns.len < 5) continue;
        if (!std.mem.eql(u8, columns[0], "table")) continue;
        if (!std.mem.eql(u8, columns[2], table_name)) continue;
        if (columns[3].len == 0) continue;
        return sqliteDecodeIntColumn(columns[3]);
    }
    return error.CorruptDatabase;
}

/// Walks a table b-tree (leaf or interior) starting at 1-based `page_num`,
/// appending every leaf cell's raw bytes (payload-length + rowid + payload
/// header, as consumed by `sqliteCellPayload`) to `out`.
fn collectSqliteTableLeafCells(
    gpa: std.mem.Allocator,
    data: []const u8,
    page_size: u32,
    page_num: u32,
    out: *std.ArrayList([]const u8),
) !void {
    if (page_num == 0) return error.CorruptDatabase;
    const page_start = (page_num - 1) * page_size;
    if (page_start + page_size > data.len) return error.CorruptDatabase;
    // Page 1 has the 100-byte file header before its b-tree page header.
    const hdr_start = page_start + if (page_num == 1) @as(u32, 100) else 0;
    if (hdr_start >= data.len) return error.CorruptDatabase;
    const page_type = data[hdr_start];

    const ncells = std.mem.readInt(u16, data[hdr_start + 3 ..][0..2], .big);
    const is_interior = page_type == 0x05;
    const cell_ptr_start = hdr_start + if (is_interior) @as(u32, 12) else 8;

    var i: u16 = 0;
    while (i < ncells) : (i += 1) {
        const ptr_off = cell_ptr_start + @as(u32, i) * 2;
        if (ptr_off + 2 > data.len) return error.CorruptDatabase;
        const cell_off = page_start + std.mem.readInt(u16, data[ptr_off..][0..2], .big);
        if (cell_off >= data.len) return error.CorruptDatabase;

        if (is_interior) {
            if (cell_off + 4 > data.len) return error.CorruptDatabase;
            const child = std.mem.readInt(u32, data[cell_off..][0..4], .big);
            try collectSqliteTableLeafCells(gpa, data, page_size, child, out);
        } else {
            try out.append(gpa, data[cell_off..]);
        }
    }

    if (is_interior) {
        const right_off = hdr_start + 8;
        if (right_off + 4 > data.len) return error.CorruptDatabase;
        const right_child = std.mem.readInt(u32, data[right_off..][0..4], .big);
        try collectSqliteTableLeafCells(gpa, data, page_size, right_child, out);
    }
}

/// Reads a varint (SQLite's variable-length integer encoding: up to 9 bytes,
/// 7 bits per byte, high bit = continuation, last byte contributes 8 bits).
fn readVarint(data: []const u8) struct { value: u64, len: u8 } {
    var value: u64 = 0;
    var i: u8 = 0;
    while (i < 8 and i < data.len) : (i += 1) {
        const b = data[i];
        if (i == 8) {
            value = (value << 8) | b;
            i += 1;
            break;
        }
        value = (value << 7) | (b & 0x7f);
        if (b & 0x80 == 0) {
            i += 1;
            break;
        }
    }
    return .{ .value = value, .len = i };
}

/// A leaf cell's record payload: borrowed straight from the page when it
/// fits in the cell, reassembled into a `gpa`-owned buffer when it spans
/// overflow pages.
const SqlitePayload = struct {
    bytes: []const u8,
    owned: bool,

    fn deinit(self: SqlitePayload, gpa: std.mem.Allocator) void {
        if (self.owned) gpa.free(@constCast(self.bytes));
    }
};

/// Given raw bytes starting at a leaf table-btree cell (payload-length
/// varint, rowid varint, payload...), returns the record payload. The split
/// between the bytes stored in the cell and the rest on overflow pages is
/// the file format's table-leaf rule: with U the usable page size, X = U-35
/// and M = ((U-12)*32/255)-23, a payload of P bytes is entirely local when
/// P <= X; otherwise K = M + ((P-M) mod (U-4)) bytes stay local if K <= X,
/// else M do, followed by a 4-byte page number of the first overflow page.
/// Each overflow page holds a 4-byte next-page number (0 on the last one)
/// and up to U-4 payload bytes. Returns null — skip the row — for a chain
/// that is truncated, points outside the file, or loops.
fn sqliteCellPayload(gpa: std.mem.Allocator, data: []const u8, geo: SqliteGeometry, cell: []const u8) !?SqlitePayload {
    const plen = readVarint(cell);
    const rowid = readVarint(cell[plen.len..]);
    const payload_start = plen.len + rowid.len;
    const total = std.math.cast(usize, plen.value) orelse return null;
    if (payload_start > cell.len) return null;

    const u: usize = geo.usable;
    const x: usize = u - 35;
    if (total <= x) {
        if (payload_start + total > cell.len) return null;
        return .{ .bytes = cell[payload_start..][0..total], .owned = false };
    }

    const m: usize = ((u - 12) * 32 / 255) - 23;
    const k: usize = m + ((total - m) % (u - 4));
    const local: usize = if (k <= x) k else m;
    if (payload_start + local + 4 > cell.len) return null;

    var out = try gpa.alloc(u8, total);
    errdefer gpa.free(out);
    @memcpy(out[0..local], cell[payload_start..][0..local]);
    var filled: usize = local;
    var next = std.mem.readInt(u32, cell[payload_start + local ..][0..4], .big);
    // Any valid chain is at most ceil((total-local)/(u-4)) pages long; a
    // longer one is a loop.
    var hops: usize = 0;
    const max_hops = (total - local + (u - 4) - 1) / (u - 4) + 1;
    while (filled < total) {
        if (next == 0) return null; // chain ends before the payload does
        hops += 1;
        if (hops > max_hops) return null;
        const page_start = @as(usize, next - 1) * geo.page_size;
        if (next == 0 or page_start + u > data.len) return null;
        const page = data[page_start..][0..u];
        next = std.mem.readInt(u32, page[0..4], .big);
        const chunk = @min(total - filled, u - 4);
        @memcpy(out[filled..][0..chunk], page[4..][0..chunk]);
        filled += chunk;
    }
    return .{ .bytes = out, .owned = true };
}

/// Parses a SQLite record (header of serial-type varints, then column data)
/// into per-column byte slices (text/blob columns point into `record`;
/// integer columns are left as their raw big-endian bytes for the caller to
/// decode via `sqliteDecodeIntColumn`).
fn sqliteParseRecord(gpa: std.mem.Allocator, record: []const u8) ![][]const u8 {
    const header_len_v = readVarint(record);
    const header_end = header_len_v.value;
    if (header_end > record.len) return error.CorruptDatabase;

    var serial_types: std.ArrayList(u64) = .empty;
    defer serial_types.deinit(gpa);
    var pos: usize = header_len_v.len;
    while (pos < header_end) {
        const v = readVarint(record[pos..]);
        try serial_types.append(gpa, v.value);
        pos += v.len;
    }

    var columns = try gpa.alloc([]const u8, serial_types.items.len);
    var data_pos: usize = header_end;
    for (serial_types.items, 0..) |st, idx| {
        const len: usize = switch (st) {
            0, 8, 9 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => 4,
            5 => 6,
            6, 7 => 8,
            else => if (st >= 12) (if (st % 2 == 0) (st - 12) / 2 else (st - 13) / 2) else 0,
        };
        if (data_pos + len > record.len) {
            gpa.free(columns);
            return error.CorruptDatabase;
        }
        columns[idx] = record[data_pos..][0..len];
        data_pos += len;
    }
    return columns;
}

/// Decodes an integer column's raw bytes (as produced by `sqliteParseRecord`,
/// which leaves the length implied by the original serial type) into a u32.
/// Callers only use this for small values (rootpage numbers).
fn sqliteDecodeIntColumn(bytes: []const u8) u32 {
    var v: u32 = 0;
    for (bytes) |b| v = (v << 8) | b;
    return v;
}

const bdb_hash_magic: u32 = 0x00061561;

/// Reads rpm's legacy BerkeleyDB hash-format database (`var/lib/rpm/Packages`
/// on rpm 4.x before ndb/sqlite became the default, i.e. RHEL/CentOS 7 and
/// older). This is a minimal, rpm-specific reader per the wave's
/// clarification, not a general BDB library: it verifies the generic
/// metadata page, then walks every page, treating any page whose type byte
/// is P_HASH (13) as a hash bucket page and extracting each inline
/// (H_KEYDATA) item's key/data pairs; data items are fed to
/// `parseHeaderBlob`. H_OFFPAGE items (values spanning multiple pages) are
/// followed via their single overflow-page chain. Only regular
/// single-overflow-page values are supported; anything requiring a longer
/// overflow chain is skipped rather than failing the whole database, since
/// that's a format limitation, not evidence of corruption.
pub fn parseRpmBdb(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    if (data.len < 26 + 20) return error.CorruptDatabase;
    const magic_le = std.mem.readInt(u32, data[12..16], .little);
    const magic_be = std.mem.readInt(u32, data[12..16], .big);
    const little_endian = magic_le == bdb_hash_magic;
    if (!little_endian and magic_be != bdb_hash_magic) return error.CorruptDatabase;
    const endian: std.builtin.Endian = if (little_endian) .little else .big;

    const page_size = std.mem.readInt(u32, data[20..24], endian);
    if (page_size < 512 or data.len < page_size) return error.CorruptDatabase;
    const last_pgno = std.mem.readInt(u32, data[32..36], endian);

    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var pgno: u32 = 1;
    while (pgno <= last_pgno) : (pgno += 1) {
        const page_start = @as(u64, pgno) * page_size;
        if (page_start + page_size > data.len) break;
        const page = data[page_start..][0..page_size];
        const page_type = page[25];
        const p_hash = 13;
        if (page_type != p_hash) continue;

        const nentries = std.mem.readInt(u16, page[20..22], endian);
        const index_start = 26;
        var idx: u16 = 0;
        // Items alternate key, data, key, data, ... — we only need the
        // odd-indexed (data) items.
        while (idx + 1 < nentries) : (idx += 2) {
            const data_item_off_ptr = index_start + @as(u32, idx + 1) * 2;
            if (data_item_off_ptr + 2 > page.len) break;
            const item_off = std.mem.readInt(u16, page[data_item_off_ptr..][0..2], endian);
            if (item_off >= page.len) continue;
            const item_type = page[item_off];

            const h_keydata = 1;
            const h_offpage = 3;
            if (item_type == h_keydata) {
                // Inline item: [type:1][data bytes to next item boundary].
                // Compute this item's length from the next lower item
                // offset in the page (items are packed from the end of the
                // page backward), falling back to page end for the last one.
                var end: usize = page.len;
                var j: u16 = 0;
                while (j < nentries) : (j += 1) {
                    const ptr = index_start + @as(u32, j) * 2;
                    if (ptr + 2 > page.len) continue;
                    const o = std.mem.readInt(u16, page[ptr..][0..2], endian);
                    if (o > item_off and o < end) end = o;
                }
                const blob = page[item_off + 1 .. end];
                if (try parseHeaderBlob(gpa, blob)) |pkg| try packages.append(gpa, pkg);
            } else if (item_type == h_offpage) {
                if (item_off + 12 > page.len) continue;
                const overflow_pgno = std.mem.readInt(u32, page[item_off + 4 ..][0..4], endian);
                const tlen = std.mem.readInt(u32, page[item_off + 8 ..][0..4], endian);
                const overflow_start = @as(u64, overflow_pgno) * page_size;
                if (overflow_start + 26 + tlen > data.len) continue; // unsupported multi-page chain
                const overflow_page = data[overflow_start..];
                const blob = overflow_page[26..][0..tlen];
                if (try parseHeaderBlob(gpa, blob)) |pkg| try packages.append(gpa, pkg);
            }
        }
    }

    return packages.toOwnedSlice(gpa);
}

/// Reads rpm's ndb container format (rpm 4.16+, default on openSUSE/SLES):
/// an 8-byte magic+version header, a fixed slot table of
/// `(pkgIndex, blobOffset, blobLen, checksum)` u32-BE quadruples, and
/// per-slot blob storage — each blob is an rpm header blob, fed to
/// `parseHeaderBlob`.
pub fn parseRpmNdb(gpa: std.mem.Allocator, data: []const u8) ![]types.Package {
    if (data.len < 12 or !std.mem.eql(u8, data[0..4], "RpmP")) return error.CorruptDatabase;
    const slot_count = std.mem.readInt(u32, data[8..12], .big);
    const slot_table_start: u64 = 12;
    const slot_table_size = @as(u64, slot_count) * 16;
    if (slot_table_start + slot_table_size > data.len) return error.CorruptDatabase;

    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var i: u32 = 0;
    while (i < slot_count) : (i += 1) {
        const slot_off = slot_table_start + @as(u64, i) * 16;
        const blob_off = std.mem.readInt(u32, data[slot_off + 4 ..][0..4], .big);
        const blob_len = std.mem.readInt(u32, data[slot_off + 8 ..][0..4], .big);
        if (@as(u64, blob_off) + blob_len > data.len) return error.CorruptDatabase;
        const blob = data[blob_off..][0..blob_len];
        if (try parseHeaderBlob(gpa, blob)) |pkg| try packages.append(gpa, pkg);
    }

    return packages.toOwnedSlice(gpa);
}

test "parseHeaderBlob accepts rpm's database framing: il/dl at offset 0, no magic (spec 007 T005)" {
    const gpa = std.testing.allocator;
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    try data.appendSlice(gpa, "basesystem\x00");
    const version_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "11\x00");
    const release_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "13.el9\x00");
    const arch_off: u32 = @intCast(data.items.len);
    try data.appendSlice(gpa, "noarch\x00");

    const Entry = struct { tag: i32, typ: u32, offset: u32, count: u32 };
    const entries = [_]Entry{
        .{ .tag = RpmTag.name, .typ = RpmType.string, .offset = 0, .count = 1 },
        .{ .tag = RpmTag.version, .typ = RpmType.string, .offset = version_off, .count = 1 },
        .{ .tag = RpmTag.release, .typ = RpmType.string, .offset = release_off, .count = 1 },
        .{ .tag = RpmTag.arch, .typ = RpmType.string, .offset = arch_off, .count = 1 },
    };
    var blob: std.ArrayList(u8) = .empty;
    defer blob.deinit(gpa);
    // `headerExport()` layout: il, dl, index, data — exactly what
    // `var/lib/rpm/rpmdb.sqlite` and `Packages.db` store per row.
    var il_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &il_buf, entries.len, .big);
    try blob.appendSlice(gpa, &il_buf);
    var dl_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &dl_buf, @intCast(data.items.len), .big);
    try blob.appendSlice(gpa, &dl_buf);
    for (entries) |e| {
        var buf: [16]u8 = undefined;
        std.mem.writeInt(i32, buf[0..4], e.tag, .big);
        std.mem.writeInt(u32, buf[4..8], e.typ, .big);
        std.mem.writeInt(u32, buf[8..12], e.offset, .big);
        std.mem.writeInt(u32, buf[12..16], e.count, .big);
        try blob.appendSlice(gpa, &buf);
    }
    try blob.appendSlice(gpa, data.items);

    const pkg = (try parseHeaderBlob(gpa, blob.items)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    defer gpa.free(pkg.arch);
    try std.testing.expectEqualStrings("basesystem", pkg.name);
    try std.testing.expectEqualStrings("11-13.el9", pkg.version);
    try std.testing.expectEqualStrings("noarch", pkg.arch);
    try std.testing.expectEqual(@as(?u32, null), pkg.epoch);

    // Too short for even the two counts: skipped, not an error.
    try std.testing.expectEqual(@as(?types.Package, null), try parseHeaderBlob(gpa, "\x00\x00\x00"));
}

test "parseRpmSqlite follows overflow-page chains (real ubi9 header blobs, 1 KiB pages)" {
    // `testdata/rpm/sqlite-overflow.db`: the three smallest `Packages` rows
    // of registry.access.redhat.com/ubi9-minimal's `var/lib/rpm/rpmdb.sqlite`
    // (4112-4200-byte `headerExport` blobs, no magic) re-inserted into a
    // database with `PRAGMA page_size=1024`, so every payload spans four
    // overflow pages. Before spec 007 T005 this reader skipped any row that
    // did not fit its leaf cell, i.e. every real rpm database.
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/rpm/sqlite-overflow.db", .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    const data = out.written();

    const pkgs = try parseRpmSqlite(gpa, data);
    defer {
        for (pkgs) |p| {
            gpa.free(p.name);
            gpa.free(p.version);
            if (p.arch.len > 0) gpa.free(p.arch);
        }
        gpa.free(pkgs);
    }
    try std.testing.expectEqual(@as(usize, 3), pkgs.len);
    var found_basesystem = false;
    var gpg_pubkeys: usize = 0;
    for (pkgs) |p| {
        try std.testing.expectEqual(types.Ecosystem.rpm, p.ecosystem);
        if (std.mem.eql(u8, p.name, "basesystem")) {
            found_basesystem = true;
            try std.testing.expectEqualStrings("11-13.el9", p.version);
            try std.testing.expectEqualStrings("noarch", p.arch);
        }
        if (std.mem.eql(u8, p.name, "gpg-pubkey")) gpg_pubkeys += 1;
    }
    try std.testing.expect(found_basesystem);
    // rpm records imported signing keys as arch-less `gpg-pubkey` headers
    // (Trivy lists them too); both are read back.
    try std.testing.expectEqual(@as(usize, 2), gpg_pubkeys);
}

test "parseRpmSqlite reads real fixture" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/rpm/sqlite.db", .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    const data = out.written();

    const pkgs = try parseRpmSqlite(gpa, data);
    defer {
        for (pkgs) |p| {
            gpa.free(p.name);
            gpa.free(p.version);
            if (p.arch.len > 0) gpa.free(p.arch);
        }
        gpa.free(pkgs);
    }
    try std.testing.expectEqual(@as(usize, 3), pkgs.len);

    var found_bash = false;
    var found_openssl = false;
    for (pkgs) |p| {
        if (std.mem.eql(u8, p.name, "bash")) {
            found_bash = true;
            try std.testing.expectEqualStrings("0:5.2.15-1.fc38", p.version);
            try std.testing.expectEqualStrings("x86_64", p.arch);
        }
        if (std.mem.eql(u8, p.name, "openssl-libs")) {
            found_openssl = true;
            try std.testing.expectEqualStrings("1:3.0.9-2.fc38", p.version);
        }
    }
    try std.testing.expect(found_bash);
    try std.testing.expect(found_openssl);
}

test "parseRpmNdb reads fixture" {
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/rpm/ndb.db", .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    const data = out.written();

    const pkgs = try parseRpmNdb(gpa, data);
    defer {
        for (pkgs) |p| {
            gpa.free(p.name);
            gpa.free(p.version);
            if (p.arch.len > 0) gpa.free(p.arch);
        }
        gpa.free(pkgs);
    }
    try std.testing.expectEqual(@as(usize, 2), pkgs.len);
    try std.testing.expectEqualStrings("coreutils", pkgs[0].name);
    try std.testing.expectEqualStrings("9.3-3.fc38", pkgs[0].version);
    try std.testing.expectEqualStrings("zlib", pkgs[1].name);
    try std.testing.expectEqualStrings("0:1.3.1-1", pkgs[1].version);
}

test "parseRpmNdb rejects corrupt magic" {
    const gpa = std.testing.allocator;
    const bad = "not an ndb file at all, too short even";
    try std.testing.expectError(error.CorruptDatabase, parseRpmNdb(gpa, bad));
}

test "parseRpmBdb reads self-consistent fixture" {
    // NOTE: this fixture is generated by our own test-support script to
    // match the byte layout documented in research.md §5, not extracted
    // from a real rpm/Berkeley DB installation (no such tool was available
    // in the sandbox this wave was implemented in). It validates the parser
    // is internally consistent with the documented format; it does not by
    // itself prove compatibility with a real RHEL/CentOS 7-era image. See
    // this wave's completion notes for a recommended follow-up validation
    // step once a real fixture can be extracted.
    const gpa = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/rpm/bdb.db", .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    const data = out.written();

    const pkgs = try parseRpmBdb(gpa, data);
    defer {
        for (pkgs) |p| {
            gpa.free(p.name);
            gpa.free(p.version);
            if (p.arch.len > 0) gpa.free(p.arch);
        }
        gpa.free(pkgs);
    }
    try std.testing.expectEqual(@as(usize, 2), pkgs.len);
    try std.testing.expectEqualStrings("vim-minimal", pkgs[0].name);
    try std.testing.expectEqualStrings("8.0.1763-19.el7_9", pkgs[0].version);
    try std.testing.expectEqualStrings("curl", pkgs[1].name);
    try std.testing.expectEqualStrings("0:7.29.0-59.el7_9.1", pkgs[1].version);
}

test "parseRpmBdb rejects corrupt magic" {
    const gpa = std.testing.allocator;
    const bad = "not a bdb file at all, way too short and wrong" ** 2;
    try std.testing.expectError(error.CorruptDatabase, parseRpmBdb(gpa, bad));
}
