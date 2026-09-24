//! Output formatting for scan results.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const scanner = @import("scanner.zig");

pub const Format = enum { table, json };

pub fn write(w: *Io.Writer, result: scanner.ScanResult, format: Format) !void {
    switch (format) {
        .table => try writeTable(w, result),
        .json => try writeJson(w, result),
    }
}

fn writeTable(w: *Io.Writer, result: scanner.ScanResult) !void {
    try w.print("scanned {d} layer(s), {d} package(s)\n\n", .{
        result.layers_scanned,
        result.packages.len,
    });
    if (result.findings.len == 0) {
        try w.writeAll("no known vulnerabilities found\n");
        return;
    }
    try w.print("{d} vulnerable package(s):\n\n", .{result.findings.len});
    try w.print("{s:<30} {s:<20} {s}\n", .{ "PACKAGE", "VERSION", "VULNERABILITIES" });
    for (result.findings) |finding| {
        try w.print("{s:<30} {s:<20} ", .{ finding.package.name, finding.package.version });
        for (finding.vulns, 0..) |vuln, i| {
            if (i != 0) try w.writeAll(", ");
            try w.writeAll(vuln.id);
        }
        try w.writeByte('\n');
    }
}

fn writeJson(w: *Io.Writer, result: scanner.ScanResult) !void {
    const OsInfo = struct { family: []const u8, version: []const u8 };
    const Doc = struct {
        layers_scanned: usize,
        package_count: usize,
        findings: []const types.Finding,
        os: ?OsInfo,
    };
    const os_info: ?OsInfo = if (result.os_release) |rel|
        .{ .family = rel.family, .version = rel.version_id }
    else
        null;
    try std.json.Stringify.value(Doc{
        .layers_scanned = result.layers_scanned,
        .package_count = result.packages.len,
        .findings = result.findings,
        .os = os_info,
    }, .{ .whitespace = .indent_2 }, w);
    try w.writeByte('\n');
}
