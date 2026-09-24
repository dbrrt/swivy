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
    try w.print("{s:<30} {s:<20} {s:<40} {s}\n", .{ "PACKAGE", "VERSION", "PATH", "VULNERABILITIES" });
    for (result.findings) |finding| {
        // `Package.path` (spec 005 FR-006) is empty for OS packages
        // (apk/dpkg/rpm never recorded a per-package source location) and
        // set for every language-ecosystem package — shown as "-" rather
        // than a blank column so the table stays aligned and it's obvious
        // "no path" was a deliberate value, not a formatting bug.
        const path: []const u8 = if (finding.package.path.len > 0) finding.package.path else "-";
        try w.print("{s:<30} {s:<20} {s:<40} ", .{ finding.package.name, finding.package.version, path });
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

test "writeTable shows each finding's source path, and '-' for a pathless OS package (FR-006)" {
    const gpa = std.testing.allocator;
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    const findings = [_]types.Finding{
        .{
            .package = .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine },
            .vulns = &.{.{ .id = "CVE-2024-0001" }},
        },
        .{
            .package = .{ .name = "leftpad", .version = "1.0.0", .ecosystem = .npm, .path = "app/package-lock.json" },
            .vulns = &.{.{ .id = "GHSA-aaaa-bbbb-cccc" }},
        },
    };
    try write(&out.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .table);

    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "PATH") != null);
    // The OS package (no path) renders as "-", not a blank/misaligned column.
    try std.testing.expect(std.mem.indexOf(u8, text, "musl") != null);
    var lines = std.mem.splitScalar(u8, text, '\n');
    var found_musl_dash = false;
    var found_leftpad_path = false;
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "musl")) {
            try std.testing.expect(std.mem.indexOf(u8, line, " - ") != null);
            found_musl_dash = true;
        }
        if (std.mem.startsWith(u8, line, "leftpad")) {
            try std.testing.expect(std.mem.indexOf(u8, line, "app/package-lock.json") != null);
            found_leftpad_path = true;
        }
    }
    try std.testing.expect(found_musl_dash);
    try std.testing.expect(found_leftpad_path);
}

test "writeJson includes each finding's package.path (FR-006)" {
    const gpa = std.testing.allocator;
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    const findings = [_]types.Finding{
        .{
            .package = .{ .name = "leftpad", .version = "1.0.0", .ecosystem = .npm, .path = "app/package-lock.json" },
            .vulns = &.{.{ .id = "GHSA-aaaa-bbbb-cccc" }},
        },
    };
    try write(&out.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .json);

    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"path\": \"app/package-lock.json\"") != null);

    const Parsed = struct { findings: []const types.Finding };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, text, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqualStrings("app/package-lock.json", parsed.value.findings[0].package.path);
}
