//! Parses `/etc/os-release` and maps the result to an OSV.dev ecosystem
//! string precise to the distro release, so vulnerability queries match the
//! same granularity OSV itself uses (major.minor for Alpine, major for
//! RHEL-family distros, exact for Debian/Ubuntu/Fedora/openSUSE/SLES).

const std = @import("std");

pub const OsRelease = struct {
    /// Raw `ID` value, lowercase (e.g. "alpine", "rhel").
    family: []const u8,
    /// Raw `VERSION_ID` value (e.g. "3.20.3"), empty if absent.
    version_id: []const u8,
    /// Raw `PRETTY_NAME` value, for report display only.
    pretty_name: []const u8,
    /// Raw `ID_LIKE` value (space-separated families), empty if absent.
    id_like: []const u8,

    /// The OSV.dev ecosystem string for this OS release, precise to the
    /// granularity OSV itself uses per family. Falls back through `id_like`
    /// to a generic "<Family>" string when the family isn't recognised.
    pub fn osvEcosystem(self: OsRelease, gpa: std.mem.Allocator) ![]u8 {
        if (try mapFamily(gpa, self.family, self.version_id)) |s| return s;

        var it = std.mem.tokenizeScalar(u8, self.id_like, ' ');
        while (it.next()) |like| {
            if (try mapFamily(gpa, like, self.version_id)) |s| return s;
        }

        return capitalize(gpa, self.family);
    }
};

fn majorMinor(version_id: []const u8) []const u8 {
    var parts = std.mem.splitScalar(u8, version_id, '.');
    const maj = parts.next() orelse return version_id;
    const min = parts.next() orelse return maj;
    const end = @intFromPtr(min.ptr) + min.len - @intFromPtr(maj.ptr);
    return maj.ptr[0..end];
}

fn major(version_id: []const u8) []const u8 {
    const idx = std.mem.indexOfScalar(u8, version_id, '.') orelse return version_id;
    return version_id[0..idx];
}

fn capitalize(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    const out = try gpa.dupe(u8, s);
    if (out.len > 0) out[0] = std.ascii.toUpper(out[0]);
    return out;
}

/// Returns the OSV ecosystem string for a known family, or null when `id`
/// isn't recognised (letting the caller fall back to `id_like` / generic).
fn mapFamily(gpa: std.mem.Allocator, id: []const u8, version_id: []const u8) !?[]u8 {
    if (std.mem.eql(u8, id, "alpine")) {
        return try std.fmt.allocPrint(gpa, "Alpine:v{s}", .{majorMinor(version_id)});
    }
    if (std.mem.eql(u8, id, "debian")) {
        return try std.fmt.allocPrint(gpa, "Debian:{s}", .{version_id});
    }
    if (std.mem.eql(u8, id, "ubuntu")) {
        // OSV names Ubuntu LTS releases `Ubuntu:22.04:LTS` and interim
        // ones `Ubuntu:23.10` (spec 007 T005: without the suffix every
        // package on an LTS image resolved to no ecosystem at all, and an
        // ubuntu:22.04 scan reported zero findings). Ubuntu's LTS rule is
        // fixed: the April release of an even year.
        if (isUbuntuLts(version_id)) return try std.fmt.allocPrint(gpa, "Ubuntu:{s}:LTS", .{version_id});
        return try std.fmt.allocPrint(gpa, "Ubuntu:{s}", .{version_id});
    }
    if (std.mem.eql(u8, id, "rhel") or std.mem.eql(u8, id, "centos")) {
        // OSV names Red Hat's advisories by product stream and channel,
        // `Red Hat:enterprise_linux:9::baseos` / `::appstream` / `::crb`
        // ... (plus `Red Hat:rhel_eus:9.4::*` for the extended-support
        // minors), never a bare `Red Hat:9`. The channel a package came
        // from is not recorded in the rpm database, so the query is the
        // stream prefix and `db/reader.zig`'s `resolveEcosystemPrefix`
        // expands it to every channel of that stream (spec 007 T005:
        // `Red Hat:9` resolved to nothing and ubi9-minimal reported zero
        // findings against Trivy's 194).
        return try std.fmt.allocPrint(gpa, "Red Hat:enterprise_linux:{s}", .{major(version_id)});
    }
    if (std.mem.eql(u8, id, "rocky")) {
        return try std.fmt.allocPrint(gpa, "Rocky Linux:{s}", .{major(version_id)});
    }
    if (std.mem.eql(u8, id, "almalinux")) {
        return try std.fmt.allocPrint(gpa, "AlmaLinux:{s}", .{major(version_id)});
    }
    if (std.mem.eql(u8, id, "amzn")) {
        return try std.fmt.allocPrint(gpa, "Amazon Linux:{s}", .{version_id});
    }
    if (std.mem.eql(u8, id, "fedora")) {
        return try std.fmt.allocPrint(gpa, "Fedora:{s}", .{version_id});
    }
    if (std.mem.eql(u8, id, "opensuse-leap")) {
        return try std.fmt.allocPrint(gpa, "openSUSE:{s}", .{version_id});
    }
    if (std.mem.eql(u8, id, "sles")) {
        return try std.fmt.allocPrint(gpa, "SUSE Linux Enterprise Server:{s}", .{version_id});
    }
    return null;
}

/// `YY.04` with an even `YY` (14.04, 16.04, ..., 24.04, 26.04) is an LTS
/// release; anything else (`23.10`, `25.04`, a malformed value) is not.
fn isUbuntuLts(version_id: []const u8) bool {
    var parts = std.mem.splitScalar(u8, version_id, '.');
    const year = parts.next() orelse return false;
    const month = parts.next() orelse return false;
    if (parts.next() != null) return false;
    if (!std.mem.eql(u8, month, "04")) return false;
    const yy = std.fmt.parseInt(u32, year, 10) catch return false;
    return yy % 2 == 0;
}

test isUbuntuLts {
    try std.testing.expect(isUbuntuLts("22.04"));
    try std.testing.expect(isUbuntuLts("24.04"));
    try std.testing.expect(isUbuntuLts("14.04"));
    try std.testing.expect(!isUbuntuLts("23.10"));
    try std.testing.expect(!isUbuntuLts("25.04"));
    try std.testing.expect(!isUbuntuLts("22.04.1"));
    try std.testing.expect(!isUbuntuLts("22"));
    try std.testing.expect(!isUbuntuLts(""));
}

/// Parses `data` (the content of `etc/os-release` or `usr/lib/os-release`) as
/// `KEY=VALUE` lines, with optional double-quoting and backslash escapes per
/// the systemd os-release spec. Returns `error.InvalidOsRelease` when no `ID`
/// field is present. All returned strings are allocated from `gpa`.
pub fn parse(gpa: std.mem.Allocator, data: []const u8) !OsRelease {
    var family: ?[]const u8 = null;
    var version_id: []const u8 = "";
    var pretty_name: []const u8 = "";
    var id_like: []const u8 = "";

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = line[0..eq];
        const wanted = std.mem.eql(u8, key, "ID") or
            std.mem.eql(u8, key, "VERSION_ID") or
            std.mem.eql(u8, key, "PRETTY_NAME") or
            std.mem.eql(u8, key, "ID_LIKE");
        if (!wanted) continue;
        const value = try unquote(gpa, line[eq + 1 ..]);
        defer gpa.free(value);

        if (std.mem.eql(u8, key, "ID")) {
            family = try std.ascii.allocLowerString(gpa, value);
        } else if (std.mem.eql(u8, key, "VERSION_ID")) {
            version_id = try gpa.dupe(u8, value);
        } else if (std.mem.eql(u8, key, "PRETTY_NAME")) {
            pretty_name = try gpa.dupe(u8, value);
        } else if (std.mem.eql(u8, key, "ID_LIKE")) {
            id_like = try std.ascii.allocLowerString(gpa, value);
        }
    }

    return .{
        .family = family orelse return error.InvalidOsRelease,
        .version_id = version_id,
        .pretty_name = pretty_name,
        .id_like = id_like,
    };
}

/// Strips a matching pair of double quotes and resolves backslash escapes,
/// per the systemd os-release / shell-like quoting rules.
fn unquote(gpa: std.mem.Allocator, raw: []const u8) ![]u8 {
    var value = raw;
    if (value.len >= 2 and value[0] == '"' and value[value.len - 1] == '"') {
        value = value[1 .. value.len - 1];
    }
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < value.len) : (i += 1) {
        if (value[i] == '\\' and i + 1 < value.len) {
            i += 1;
            try out.append(gpa, value[i]);
        } else {
            try out.append(gpa, value[i]);
        }
    }
    return out.toOwnedSlice(gpa);
}

test parse {
    const gpa = std.testing.allocator;

    {
        const data =
            \\NAME="Alpine Linux"
            \\ID=alpine
            \\VERSION_ID=3.20.3
            \\PRETTY_NAME="Alpine Linux v3.20"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        try std.testing.expectEqualStrings("alpine", rel.family);
        try std.testing.expectEqualStrings("3.20.3", rel.version_id);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Alpine:v3.20", eco);
    }

    {
        const data =
            \\ID=debian
            \\VERSION_ID="12"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Debian:12", eco);
    }

    {
        const data =
            \\ID=ubuntu
            \\VERSION_ID="22.04"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Ubuntu:22.04:LTS", eco);
    }

    {
        // Interim (non-LTS) release: no suffix, matching OSV's `Ubuntu:23.10`.
        const data =
            \\ID=ubuntu
            \\VERSION_ID="23.10"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Ubuntu:23.10", eco);
    }

    {
        const data =
            \\ID=rhel
            \\VERSION_ID="9.4"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Red Hat:enterprise_linux:9", eco);
    }

    {
        const data =
            \\ID=rocky
            \\VERSION_ID="9.3"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Rocky Linux:9", eco);
    }

    {
        const data =
            \\ID=amzn
            \\VERSION_ID="2023"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Amazon Linux:2023", eco);
    }

    {
        const data =
            \\ID=opensuse-leap
            \\VERSION_ID="15.6"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("openSUSE:15.6", eco);
    }

    {
        // Unknown ID, but ID_LIKE names a known family.
        const data =
            \\ID=unknownlinux
            \\ID_LIKE=debian
            \\VERSION_ID="1"
            \\
        ;
        const rel = try parse(gpa, data);
        defer gpa.free(rel.family);
        defer gpa.free(rel.version_id);
        defer if (rel.pretty_name.len > 0) gpa.free(rel.pretty_name);
        defer gpa.free(rel.id_like);
        const eco = try rel.osvEcosystem(gpa);
        defer gpa.free(eco);
        try std.testing.expectEqualStrings("Debian:1", eco);
    }

    {
        // No ID at all.
        try std.testing.expectError(error.InvalidOsRelease, parse(gpa, "NAME=\"Something\"\n"));
    }
}
