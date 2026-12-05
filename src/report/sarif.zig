//! SARIF 2.1.0 output (spec 006 T009): a `runs[0].tool.driver.rules[]` +
//! `results[]` JSON document built from `[]const types.Finding`.
//!
//! Scope note: this file and its tests are this task's entire surface —
//! wiring `Format` (`.sarif`), `--output`, and the CLI flag that reaches
//! it are spec 006 T011 (`src/report.zig`/`src/main.zig`), out of scope
//! here. `report.zig` calls `write` below once that wiring lands.
//!
//! A real SARIF 2.1.0 schema validator run (e.g. GitHub's own upload
//! check, or a standalone `ajv`/`sarif-multitool` pass against the public
//! schema) is a manual follow-up step outside `zig build test` — no JSON
//! Schema validator exists in the Zig standard library, so this file's
//! own tests only assert the required top-level shape and field types by
//! hand (same approach the plan's Constitution Check IV flags for the
//! whole of T009/T010).

const std = @import("std");
const Io = std.Io;
const types = @import("../types.zig");

/// The public SARIF 2.1.0 schema, as `$schema`.
pub const schema_uri = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";
pub const sarif_version = "2.1.0";
pub const tool_name = "swivy";
pub const information_uri = "https://github.com/dbrrt/swivy";

/// SARIF `result.level`, derived from `Vulnerability.severity_class`
/// (spec 006 T009 instructions): critical/high map to "error" (fails a
/// GitHub code-scanning check by default), medium to "warning", and
/// low/unknown to "note" — unknown is folded in with low rather than
/// given its own level, matching the Edge Cases note in spec.md ("treat
/// [UNKNOWN] as LOW for filters").
fn levelFor(c: @FieldType(types.Vulnerability, "severity_class")) []const u8 {
    return switch (c) {
        .critical, .high => "error",
        .medium => "warning",
        .low, .unknown => "note",
    };
}

fn lessThanId(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Writes a SARIF 2.1.0 JSON document for `findings` to `w`.
///
/// `arena` backs scratch allocations only (the distinct-rule-id set, its
/// sort, and any generated one-liner `message.text`) — nothing returned
/// escapes it, every byte actually written comes straight out of
/// `findings` or a small allocation freed with the arena. Safe to call
/// with `findings.len == 0` (empty `rules`/`results` arrays, still a
/// structurally valid document).
///
/// `tool_version` is the swivy build/release version string (there is no
/// version constant in this module to avoid a second source of truth —
/// the caller, e.g. `report.zig`/`main.zig`, already has one via
/// `build.zig.zon`'s `.version` or the CLI's own `--version` plumbing).
///
/// One `rules[]` entry per *distinct* advisory id referenced across all
/// `findings` (spec 006's SARIF clarification: the id is the primary id
/// chosen by the enrichment phase — `Vulnerability.id`, already
/// CVE-preferred by `db/match.zig`'s/`osv.zig`'s `pickPrimaryId`; this
/// file just reads `id` as given, it does not re-derive it). Rule ids are
/// deduplicated and sorted lexicographically before being written, so
/// `rules[]`'s order (and therefore every result's `ruleIndex`) depends
/// only on the *set* of ids referenced, never on `findings`' incoming
/// order — the "SARIF requires stable rule ids across runs" edge case:
/// two calls with the same input findings, even if a caller shuffled
/// `findings` between them, produce byte-identical `rules[]`.
pub fn write(
    arena: std.mem.Allocator,
    w: *Io.Writer,
    findings: []const types.Finding,
    tool_version: []const u8,
) !void {
    // First-seen-non-empty summary per distinct id, for the rule's
    // shortDescription. Keyed by the same []const u8 bytes `findings`
    // already owns (never copied) since both outlive this call.
    var rule_summary: std.StringHashMapUnmanaged([]const u8) = .empty;
    for (findings) |f| {
        for (f.vulns) |v| {
            const gop = try rule_summary.getOrPut(arena, v.id);
            if (!gop.found_existing) {
                gop.value_ptr.* = v.summary;
            } else if (gop.value_ptr.*.len == 0 and v.summary.len != 0) {
                gop.value_ptr.* = v.summary;
            }
        }
    }

    const ids = try arena.alloc([]const u8, rule_summary.count());
    {
        var i: usize = 0;
        var it = rule_summary.keyIterator();
        while (it.next()) |k| : (i += 1) ids[i] = k.*;
    }
    std.mem.sort([]const u8, ids, {}, lessThanId);

    var rule_index: std.StringHashMapUnmanaged(usize) = .empty;
    try rule_index.ensureTotalCapacity(arena, @intCast(ids.len));
    for (ids, 0..) |id, i| rule_index.putAssumeCapacity(id, i);

    var s: std.json.Stringify = .{ .writer = w, .options = .{ .whitespace = .indent_2 } };
    try s.beginObject();

    try s.objectField("$schema");
    try s.write(schema_uri);
    try s.objectField("version");
    try s.write(sarif_version);

    try s.objectField("runs");
    try s.beginArray();
    try s.beginObject(); // run

    try s.objectField("tool");
    try s.beginObject();
    try s.objectField("driver");
    try s.beginObject();
    try s.objectField("name");
    try s.write(tool_name);
    try s.objectField("informationUri");
    try s.write(information_uri);
    try s.objectField("version");
    try s.write(tool_version);
    try s.objectField("rules");
    try s.beginArray();
    for (ids) |id| {
        const desc = rule_summary.get(id).?;
        try s.beginObject();
        try s.objectField("id");
        try s.write(id);
        try s.objectField("shortDescription");
        try s.beginObject();
        try s.objectField("text");
        try s.write(if (desc.len != 0) desc else id);
        try s.endObject(); // shortDescription
        try s.endObject(); // rule
    }
    try s.endArray(); // rules
    try s.endObject(); // driver
    try s.endObject(); // tool

    try s.objectField("results");
    try s.beginArray();
    for (findings) |f| {
        for (f.vulns) |v| {
            try s.beginObject();
            try s.objectField("ruleId");
            try s.write(v.id);
            try s.objectField("ruleIndex");
            try s.write(rule_index.get(v.id).?);
            try s.objectField("level");
            try s.write(levelFor(v.severity_class));
            try s.objectField("message");
            try s.beginObject();
            try s.objectField("text");
            if (v.summary.len != 0) {
                try s.write(v.summary);
            } else {
                const msg = try std.fmt.allocPrint(arena, "{s} affects {s} {s}", .{ v.id, f.package.name, f.package.version });
                try s.write(msg);
            }
            try s.endObject(); // message
            if (f.package.path.len != 0) {
                try s.objectField("locations");
                try s.beginArray();
                try s.beginObject();
                try s.objectField("physicalLocation");
                try s.beginObject();
                try s.objectField("artifactLocation");
                try s.beginObject();
                try s.objectField("uri");
                try s.write(f.package.path);
                try s.endObject(); // artifactLocation
                try s.endObject(); // physicalLocation
                try s.endObject(); // location
                try s.endArray(); // locations
            }
            try s.endObject(); // result
        }
    }
    try s.endArray(); // results

    try s.endObject(); // run
    try s.endArray(); // runs
    try s.endObject(); // top-level
    try w.writeByte('\n');
}

fn findingFixture() [2]types.Finding {
    return .{
        .{
            .package = .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine },
            .vulns = &.{
                .{ .id = "CVE-2024-0001", .severity_class = .critical, .summary = "musl heap overflow" },
                .{ .id = "CVE-2024-0002", .severity_class = .medium },
            },
        },
        .{
            .package = .{ .name = "leftpad", .version = "1.0.0", .ecosystem = .npm, .path = "app/package-lock.json" },
            .vulns = &.{
                .{ .id = "CVE-2024-0001", .severity_class = .critical, .summary = "musl heap overflow" },
            },
        },
    };
}

test "write: required top-level SARIF fields are present with the right types" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = findingFixture();
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, &findings, "0.0.0");

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;

    try std.testing.expect(root.get("$schema").? == .string);
    try std.testing.expectEqualStrings(schema_uri, root.get("$schema").?.string);
    try std.testing.expect(root.get("version").? == .string);
    try std.testing.expectEqualStrings("2.1.0", root.get("version").?.string);

    const runs = root.get("runs").?.array;
    try std.testing.expectEqual(@as(usize, 1), runs.items.len);
    const run0 = runs.items[0].object;
    const driver = run0.get("tool").?.object.get("driver").?.object;
    try std.testing.expect(driver.get("name").? == .string);
    try std.testing.expectEqualStrings("swivy", driver.get("name").?.string);
    try std.testing.expect(driver.get("rules").? == .array);
    try std.testing.expect(run0.get("results").? == .array);
}

test "write: one results[] entry per finding-vuln pair" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = findingFixture(); // 2 + 1 = 3 finding-vuln pairs
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, &findings, "0.0.0");

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const run0 = parsed.value.object.get("runs").?.array.items[0].object;
    const results = run0.get("results").?.array;
    try std.testing.expectEqual(@as(usize, 3), results.items.len);

    // 2 distinct ids referenced (CVE-2024-0001, CVE-2024-0002) -> 2 rules,
    // not 3 (dedup across the two findings that share CVE-2024-0001).
    const rules = run0.get("tool").?.object.get("driver").?.object.get("rules").?.array;
    try std.testing.expectEqual(@as(usize, 2), rules.items.len);

    // level derived from severity_class: critical -> error, medium -> warning.
    var saw_error = false;
    var saw_warning = false;
    var saw_path_location = false;
    var saw_generated_message = false;
    for (results.items) |r| {
        const obj = r.object;
        const level = obj.get("level").?.string;
        if (std.mem.eql(u8, level, "error")) saw_error = true;
        if (std.mem.eql(u8, level, "warning")) saw_warning = true;
        if (obj.get("locations")) |locs| {
            const uri = locs.array.items[0].object.get("physicalLocation").?.object
                .get("artifactLocation").?.object.get("uri").?.string;
            try std.testing.expectEqualStrings("app/package-lock.json", uri);
            saw_path_location = true;
        }
        const msg = obj.get("message").?.object.get("text").?.string;
        if (std.mem.eql(u8, msg, "CVE-2024-0002 affects musl 1.2.5-r0")) saw_generated_message = true;
    }
    try std.testing.expect(saw_error);
    try std.testing.expect(saw_warning);
    try std.testing.expect(saw_path_location);
    try std.testing.expect(saw_generated_message);
}

test "write: rule ids are stable and deduplicated across two separate calls with the same input" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = findingFixture();

    var out1: Io.Writer.Allocating = .init(gpa);
    defer out1.deinit();
    try write(arena, &out1.writer, &findings, "0.0.0");

    var out2: Io.Writer.Allocating = .init(gpa);
    defer out2.deinit();
    try write(arena, &out2.writer, &findings, "0.0.0");

    try std.testing.expectEqualStrings(out1.written(), out2.written());

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out1.written(), .{});
    defer parsed.deinit();
    const rules = parsed.value.object.get("runs").?.array.items[0].object
        .get("tool").?.object.get("driver").?.object.get("rules").?.array;
    try std.testing.expectEqual(@as(usize, 2), rules.items.len);
    try std.testing.expectEqualStrings("CVE-2024-0001", rules.items[0].object.get("id").?.string);
    try std.testing.expectEqualStrings("CVE-2024-0002", rules.items[1].object.get("id").?.string);
}

test "write: empty findings still produce a structurally valid, empty document" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, &.{}, "0.0.0");

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const run0 = parsed.value.object.get("runs").?.array.items[0].object;
    try std.testing.expectEqual(@as(usize, 0), run0.get("results").?.array.items.len);
    try std.testing.expectEqual(@as(usize, 0), run0.get("tool").?.object.get("driver").?.object.get("rules").?.array.items.len);
}
