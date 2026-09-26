//! Unit tests for `ingest.zig`'s parsing and mapping (spec 013 T008),
//! against the committed fixture (`tests/fixtures/trivydb/mini.trivy.db`,
//! read through `bolt.zig`'s real `Cursor` — not hand-built JSON decoupled
//! from the fixture) plus a couple of hand-written JSON snippets for edge
//! cases the fixture doesn't cover. Network-free, per Constitution IV.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;

const bolt = @import("bolt.zig");
const ingest = @import("ingest.zig");
const partition = @import("../partition.zig");
const format = @import("../format.zig");

fn openFixture(io: Io) !bolt.BoltDb {
    return bolt.BoltDb.open(io, "tests/fixtures/trivydb/mini.trivy.db");
}

/// Reads one `(bucket_path, key)` entry's raw JSON value out of the
/// fixture.
fn readValue(db: *const bolt.BoltDb, gpa: std.mem.Allocator, bucket_path: []const []const u8, key: []const u8) ![]const u8 {
    var it = try db.cursor(gpa, bucket_path);
    defer it.deinit();
    while (try it.next()) |e| {
        if (std.mem.eql(u8, e.key, key)) return e.value;
    }
    return error.KeyNotFound;
}

fn sharedByIdOrNull(gpa: std.mem.Allocator, db: *const bolt.BoltDb, id: []const u8) !?ingest.SharedAdvisory {
    const value = readValue(db, gpa, &.{"vulnerability"}, id) catch |err| switch (err) {
        error.KeyNotFound => return null,
        else => return err,
    };
    return try ingest.parseSharedAdvisory(gpa, id, value);
}

// ---------------------------------------------------------------------
// Fixture-driven: debian 12/openssl (FixedVersion), CVE-2023-3333
// (severity-only, no FixedVersion), wolfi's "0" sentinel, npm's
// VulnerableVersions.
// ---------------------------------------------------------------------

test "OsAdvisoryRecord: debian 12/openssl FixedVersion maps to a correctly dpkg-encoded key" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var db = try openFixture(io);
    defer db.close();

    const value = try readValue(&db, gpa, &.{ "debian 12", "openssl" }, "CVE-2023-1111");
    const rec = try ingest.parseOsAdvisoryRecord(gpa, "openssl", "CVE-2023-1111", value);
    try testing.expect(rec.fixed_version != null);
    try testing.expectEqualStrings("1.2.3-1", rec.fixed_version.?);

    const shared = try sharedByIdOrNull(gpa, &db, "CVE-2023-1111");
    try testing.expect(shared != null);

    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapOsAdvisoryToRecord(gpa, "debian 12", rec, shared, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;

    try testing.expectEqualStrings("Debian:12", row.eco_string);
    try testing.expectEqualStrings("Debian", row.base_eco);
    try testing.expectEqual(@as(usize, 1), row.rows.len);
    try testing.expectEqual(format.RangeKind.fixed, row.rows[0].kind);
    try testing.expect(row.rows[0].hi_key != null); // dpkg encoder accepts "1.2.3-1"
    try testing.expect(!row.rows[0].hi_is_raw_fallback);
    try testing.expectEqualStrings("1.2.3-1", row.rows[0].hi_raw.?);

    // shared vulnerability bucket precedence: Severity "HIGH" wins.
    try testing.expectEqual(format.SeverityClass.high, row.severity_class);
    try testing.expectEqual(format.SeveritySource.database_specific, row.severity_source);
    // CVSS vector is still carried, independent of which source won the class.
    try testing.expect(row.cvss_vector != null);
}

test "OsAdvisoryRecord: CVE-2023-3333 (Severity only, no FixedVersion) produces an open row with severity set" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var db = try openFixture(io);
    defer db.close();

    const value = try readValue(&db, gpa, &.{ "debian 12", "openssl" }, "CVE-2023-3333");
    const rec = try ingest.parseOsAdvisoryRecord(gpa, "openssl", "CVE-2023-3333", value);
    try testing.expect(rec.fixed_version == null);
    try testing.expect(rec.severity_num != null);
    try testing.expectEqual(@as(u8, 3), rec.severity_num.?);

    const shared = try sharedByIdOrNull(gpa, &db, "CVE-2023-3333");
    try testing.expect(shared != null); // fixture reuses this ID in `vulnerability` too (Severity: "LOW")

    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapOsAdvisoryToRecord(gpa, "debian 12", rec, shared, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;

    try testing.expectEqual(@as(usize, 1), row.rows.len);
    try testing.expectEqual(format.RangeKind.open, row.rows[0].kind);
    try testing.expect(row.rows[0].hi_raw == null);
    try testing.expect(row.rows[0].lo_raw == null);
    // Shared vulnerability bucket entry ("LOW") wins over the distro
    // record's own numeric Severity (3 == high on trivy-db's own scale),
    // matching pickCvssInfo's documented precedence: shared wins whenever
    // a vulnerability-bucket entry exists at all.
    try testing.expectEqual(format.SeverityClass.low, row.severity_class);
    try testing.expectEqual(format.SeveritySource.database_specific, row.severity_source);
}

test "OsAdvisoryRecord: an advisory absent from the vulnerability bucket falls back to its own numeric Severity" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    const rec: ingest.OsAdvisoryRecord = .{
        .package = "openssl",
        .advisory_id = "CVE-2099-0001",
        .fixed_version = null,
        .severity_num = 4, // critical, per trivy-db's own int scale
    };
    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapOsAdvisoryToRecord(gpa, "debian 12", rec, null, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;
    try testing.expectEqual(format.SeverityClass.critical, row.severity_class);
    try testing.expectEqual(format.SeveritySource.database_specific, row.severity_source);
    try testing.expectEqual(format.RangeKind.open, row.rows[0].kind);
}

test "OsAdvisoryRecord: the wolfi FixedVersion:0 sentinel normalizes to no fixed version" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var db = try openFixture(io);
    defer db.close();

    const value = try readValue(&db, gpa, &.{ "wolfi", "openssl" }, "CVE-2023-4444");
    // bolt.zig itself passes "0" through uninterpreted...
    try testing.expect(std.mem.indexOf(u8, value, "\"FixedVersion\":\"0\"") != null);

    // ...and parseOsAdvisoryRecord is where the normalisation happens.
    const rec = try ingest.parseOsAdvisoryRecord(gpa, "openssl", "CVE-2023-4444", value);
    try testing.expect(rec.fixed_version == null);

    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapOsAdvisoryToRecord(gpa, "wolfi", rec, null, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;
    try testing.expectEqualStrings("Wolfi", row.eco_string); // no version suffix on "wolfi"
    try testing.expectEqual(format.RangeKind.open, row.rows[0].kind);
    try testing.expect(row.rows[0].hi_raw == null);
}

test "EcosystemAdvisoryRecord: npm VulnerableVersions round-trips through the range sweep" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var db = try openFixture(io);
    defer db.close();

    const leaf = try readValue(&db, gpa, &.{ "npm::GitHub Security Advisory npm", "lodash" }, "GHSA-xxxx-xxxx-xxxx");
    const rec = try ingest.parseEcosystemAdvisoryRecord(gpa, "lodash", "GHSA-xxxx-xxxx-xxxx", leaf);
    try testing.expectEqual(@as(usize, 1), rec.vulnerable_versions.len);
    try testing.expectEqualStrings(">=1.0.0, <2.0.0", rec.vulnerable_versions[0]);

    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapEcosystemAdvisoryToRecord(gpa, "npm::GitHub Security Advisory npm", rec, null, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;

    try testing.expectEqualStrings("npm", row.eco_string);
    try testing.expectEqualStrings("npm", row.base_eco);
    try testing.expectEqual(@as(usize, 1), row.rows.len);
    try testing.expectEqual(format.RangeKind.fixed, row.rows[0].kind);
    try testing.expectEqualStrings("1.0.0", row.rows[0].lo_raw.?);
    try testing.expectEqualStrings("2.0.0", row.rows[0].hi_raw.?);
    try testing.expect(row.rows[0].lo_key != null);
    try testing.expect(row.rows[0].hi_key != null);
    try testing.expectEqual(@as(usize, 0), stats.raw_fallback_rows);
}

// ---------------------------------------------------------------------
// Hand-written JSON snippets: CVSS precedence with two vendors, and a
// range string this wave's parser can't confidently encode.
// ---------------------------------------------------------------------

test "SharedAdvisory: CVSS map with two vendors prefers nvd's V3 vector" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    const json_bytes =
        \\{
        \\  "Severity": "CRITICAL",
        \\  "CVSS": {
        \\    "redhat": {"V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 8.1},
        \\    "nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}
        \\  }
        \\}
    ;
    const shared = try ingest.parseSharedAdvisory(gpa, "CVE-2024-0001", json_bytes);
    try testing.expectEqual(@as(usize, 2), shared.cvss.len);

    var stats: partition.Stats = .{};
    const rec: ingest.OsAdvisoryRecord = .{ .package = "pkg", .advisory_id = "CVE-2024-0001", .fixed_version = "1.0" };
    const row = (try ingest.mapOsAdvisoryToRecord(gpa, "Red Hat", rec, shared, &stats)).?;
    try testing.expectEqualStrings("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", row.cvss_vector.?);
    try testing.expectEqual(format.SeverityClass.critical, row.severity_class);
}

test "SharedAdvisory: CVSS map with only a non-nvd vendor falls back to the first V3 vector present" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    const json_bytes =
        \\{"CVSS": {"redhat": {"V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 8.1}}}
    ;
    const shared = try ingest.parseSharedAdvisory(gpa, "CVE-2024-0002", json_bytes);
    var stats: partition.Stats = .{};
    const rec: ingest.OsAdvisoryRecord = .{ .package = "pkg", .advisory_id = "CVE-2024-0002", .fixed_version = "1.0" };
    const row = (try ingest.mapOsAdvisoryToRecord(gpa, "Red Hat", rec, shared, &stats)).?;
    try testing.expectEqualStrings("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", row.cvss_vector.?);
}

test "EcosystemAdvisoryRecord: a VulnerableVersions string this parser can't encode raw-falls-back (counted, not dropped)" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    const rec: ingest.EcosystemAdvisoryRecord = .{
        .package = "example",
        .advisory_id = "GHSA-aaaa-bbbb-cccc",
        .vendor_ids = &.{"GHSA-aaaa-bbbb-cccc"},
        .vulnerable_versions = &.{"1.2.x || 1.3.x"}, // wildcard/OR syntax: not a clean introduced/fixed pair
    };
    var stats: partition.Stats = .{};
    const maybe_row = try ingest.mapEcosystemAdvisoryToRecord(gpa, "npm::GitHub Security Advisory npm", rec, null, &stats);
    try testing.expect(maybe_row != null);
    const row = maybe_row.?;

    try testing.expectEqual(@as(usize, 1), row.rows.len);
    try testing.expectEqual(format.RangeKind.exact_list, row.rows[0].kind);
    try testing.expectEqual(@as(usize, 1), row.rows[0].exact_versions.len);
    try testing.expectEqualStrings("1.2.x || 1.3.x", row.rows[0].exact_versions[0].raw);
    try testing.expect(row.rows[0].exact_versions[0].key == null);
    try testing.expectEqual(@as(u32, 1), stats.raw_fallback_rows);
}

test "DataSourceEntry: parses the data-source bucket's attribution shape" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const gpa = arena_state.allocator();

    var db = try openFixture(io);
    defer db.close();

    const value = try readValue(&db, gpa, &.{"data-source"}, "debian 12");
    const entry = try ingest.parseDataSourceEntry(gpa, "debian 12", value);
    try testing.expectEqualStrings("debian", entry.source_id);
    try testing.expectEqualStrings("Debian Security Tracker", entry.source_name);
    try testing.expect(entry.url != null);
}
