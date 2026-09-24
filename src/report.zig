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

/// JSON report. The optional `timings` object (`scanner.Timings`) is emitted
/// only when the scan ran with `Options.timings`; the key is absent
/// otherwise, so the wave 1 report shape is unchanged for ordinary scans.
fn writeJson(w: *Io.Writer, result: scanner.ScanResult) !void {
    const OsInfo = struct { family: []const u8, version: []const u8 };
    const os_info: ?OsInfo = if (result.os_release) |rel|
        .{ .family = rel.family, .version = rel.version_id }
    else
        null;
    var s: std.json.Stringify = .{ .writer = w, .options = .{ .whitespace = .indent_2 } };
    try s.beginObject();
    try s.objectField("layers_scanned");
    try s.write(result.layers_scanned);
    try s.objectField("package_count");
    try s.write(result.packages.len);
    try s.objectField("findings");
    try s.write(result.findings);
    try s.objectField("os");
    try s.write(os_info);
    if (result.timings) |timings| {
        try s.objectField("timings");
        try s.write(timings);
    }
    try s.endObject();
    try w.writeByte('\n');
}

test "writeJson emits timings object when present and omits the key otherwise" {
    const gpa = std.testing.allocator;

    var without: Io.Writer.Allocating = .init(gpa);
    defer without.deinit();
    try writeJson(&without.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    });
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "timings") == null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"os\": null") != null);

    var with: Io.Writer.Allocating = .init(gpa);
    defer with.deinit();
    try writeJson(&with.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
        .timings = .{
            .manifest_ns = 10,
            .layers_ns = 20,
            .inventory_ns = 30,
            .match_ns = 40,
            .layer_tasks = 1,
            .osv_tasks = 2,
            .bytes_extracted = 300,
            .alloc_bytes = 400,
        },
    });
    const out = with.written();
    try std.testing.expect(std.mem.indexOf(u8, out, "\"timings\": null") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"manifest_ns\": 10") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"layers_ns\": 20") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"inventory_ns\": 30") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"match_ns\": 40") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"layer_tasks\": 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"osv_tasks\": 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"bytes_extracted\": 300") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"alloc_bytes\": 400") != null);

    // Round-trip through the parser to make sure the shape is stable.
    const Parsed = struct {
        findings: []const types.Finding,
        timings: ?scanner.Timings,
    };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, out, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 0), parsed.value.findings.len);
    try std.testing.expectEqual(@as(u64, 300), parsed.value.timings.?.bytes_extracted);
}
