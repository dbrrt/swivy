//! Unit tests for `bolt.zig`'s BoltDB reader against the committed fixture
//! `tests/fixtures/trivydb/mini.trivy.db` (spec 013 T007). Network-free,
//! per Constitution IV -- these run as part of `zig build test`.
//!
//! The fixture's exact contents (bucket names, keys, and JSON value bytes)
//! come straight from `tools/gen_trivydb_fixture/main.go`, the Go program
//! that wrote it with a real `go.etcd.io/bbolt`; the expected strings below
//! were captured by dumping the committed fixture with that same library
//! (not guessed), so a full-string-equality assertion here is checking the
//! reader against ground truth, not against this file's own assumptions.
//! Note `json.Marshal`'s default HTML-escaping of `<`/`>` inside string
//! values (`\u003c`/`\u003e`) shows up literally in the `lodash` ecosystem
//! record below -- that's Go's encoder, not this reader, and is preserved
//! byte-for-byte since `bolt.zig` never touches value bytes.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const bolt = @import("bolt.zig");

const fixture_path = "tests/fixtures/trivydb/mini.trivy.db";

fn openFixture(io: Io) !bolt.BoltDb {
    return bolt.BoltDb.open(io, fixture_path);
}

test "open: succeeds on the real committed fixture" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    try testing.expectEqual(@as(u32, 4096), db.page_size);
}

test "open: a file too short to hold a meta page fails with error.TruncatedFile" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const full = try Io.Dir.cwd().readFileAlloc(io, fixture_path, testing.allocator, .unlimited);
    defer testing.allocator.free(full);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // Shorter than page_header_size (16) + meta_size (64) == 80 bytes:
    // `BoltDb.open`'s own explicit length check must reject this before
    // it ever tries to interpret a meta page, per contracts/cli.md.
    try testing.expect(full.len > 80);
    try tmp.dir.writeFile(io, .{ .sub_path = "short.db", .data = full[0..40] });
    const path = try tmp.dir.realPathFileAlloc(io, "short.db", testing.allocator);
    defer testing.allocator.free(path);

    try testing.expectError(error.TruncatedFile, bolt.BoltDb.open(io, path));
}

test "open: both meta pages corrupted fails with error.InvalidMetaPage" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const full = try Io.Dir.cwd().readFileAlloc(io, fixture_path, testing.allocator, .unlimited);
    defer testing.allocator.free(full);
    try testing.expect(full.len >= 2 * 4096);

    // Flip a byte inside each meta page's `Meta` body (right after the
    // 16-byte page header, well before the checksum field) so both meta
    // page 0 (offset 0) and meta page 1 (offset == page_size, 4096) fail
    // their magic/version/checksum validation -- `open()` then has no
    // valid meta page to fall back to at all.
    const corrupted = try testing.allocator.dupe(u8, full);
    defer testing.allocator.free(corrupted);
    corrupted[16] ^= 0xff; // inside meta page 0's Meta.magic
    corrupted[4096 + 16] ^= 0xff; // inside meta page 1's Meta.magic

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "corrupt.db", .data = corrupted });
    const path = try tmp.dir.realPathFileAlloc(io, "corrupt.db", testing.allocator);
    defer testing.allocator.free(path);

    try testing.expectError(error.InvalidMetaPage, bolt.BoltDb.open(io, path));
}

test "topLevelBuckets: exactly the buckets the fixture generator wrote" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    const names = try db.topLevelBuckets(testing.allocator);
    defer {
        for (names) |n| testing.allocator.free(n);
        testing.allocator.free(names);
    }

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(testing.allocator);
    for (names) |n| try seen.put(testing.allocator, n, {});

    const want = [_][]const u8{
        "vulnerability",
        "data-source",
        "debian 12",
        "wolfi",
        "npm::GitHub Security Advisory npm",
    };
    try testing.expectEqual(want.len, names.len);
    for (want) |w| try testing.expect(seen.contains(w));
}

test "cursor: vulnerability bucket yields the exact records, full JSON equality" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{"vulnerability"});
    defer it.deinit();

    const Want = struct { key: []const u8, value: []const u8 };
    const want = [_]Want{
        .{
            .key = "CVE-2023-1111",
            .value = "{\"Title\":\"OpenSSL: heap buffer overflow in X.509 certificate verification\"," ++
                "\"Description\":\"A crafted X.509 certificate can trigger a heap buffer overflow during chain verification, leading to a crash or potential code execution.\"," ++
                "\"Severity\":\"HIGH\",\"VendorSeverity\":{\"nvd\":3,\"redhat\":2}," ++
                "\"CVSS\":{\"nvd\":{\"V3Vector\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N\",\"V3Score\":7.5}}," ++
                "\"References\":[\"https://www.openssl.org/news/secadv/20230101.txt\",\"https://nvd.nist.gov/vuln/detail/CVE-2023-1111\"]}",
        },
        .{
            .key = "CVE-2023-2222",
            .value = "{\"Title\":\"Example library: denial of service via crafted input\"," ++
                "\"Severity\":\"MEDIUM\",\"VendorSeverity\":{\"nvd\":2}}",
        },
        .{ .key = "CVE-2023-3333", .value = "{\"Severity\":\"LOW\"}" },
    };

    var i: usize = 0;
    while (try it.next()) |e| : (i += 1) {
        try testing.expect(!e.is_bucket);
        try testing.expect(i < want.len);
        try testing.expectEqualStrings(want[i].key, e.key);
        try testing.expectEqualStrings(want[i].value, e.value);
    }
    try testing.expectEqual(want.len, i);
}

test "cursor: debian 12/openssl nested bucket yields the exact FixedVersion and Severity-only records" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{ "debian 12", "openssl" });
    defer it.deinit();

    const e1 = (try it.next()).?;
    try testing.expect(!e1.is_bucket);
    try testing.expectEqualStrings("CVE-2023-1111", e1.key);
    try testing.expectEqualStrings("{\"FixedVersion\":\"1.2.3-1\"}", e1.value);

    const e2 = (try it.next()).?;
    try testing.expect(!e2.is_bucket);
    try testing.expectEqualStrings("CVE-2023-3333", e2.key);
    try testing.expectEqualStrings("{\"Severity\":3}", e2.value);

    try testing.expect(try it.next() == null);
}

test "cursor: wolfi's FixedVersion:\"0\" sentinel is returned literally, uninterpreted" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    // The reader itself must NOT normalize "0" to "no fixed version" --
    // per data-model.md, that normalization belongs to the later
    // ingestion-mapping layer (`OsAdvisoryRecord` parsing in
    // `ingest.zig`), not to this read-only bucket walker.
    var it = try db.cursor(testing.allocator, &.{ "wolfi", "openssl" });
    defer it.deinit();

    const e = (try it.next()).?;
    try testing.expect(!e.is_bucket);
    try testing.expectEqualStrings("CVE-2023-4444", e.key);
    try testing.expectEqualStrings("{\"FixedVersion\":\"0\"}", e.value);
    try testing.expect(try it.next() == null);
}

test "cursor: npm ecosystem nested bucket yields the exact VulnerableVersions record" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var it = try db.cursor(testing.allocator, &.{ "npm::GitHub Security Advisory npm", "lodash" });
    defer it.deinit();

    const e = (try it.next()).?;
    try testing.expect(!e.is_bucket);
    try testing.expectEqualStrings("GHSA-xxxx-xxxx-xxxx", e.key);
    // Go's json.Marshal HTML-escapes '>' / '<' by default -- preserved
    // literally since the reader passes value bytes through unchanged.
    try testing.expectEqualStrings(
        "{\"VendorIDs\":[\"GHSA-xxxx-xxxx-xxxx\"],\"VulnerableVersions\":[\"\\u003e=1.0.0, \\u003c2.0.0\"]}",
        e.value,
    );
    try testing.expect(try it.next() == null);
}

test "cursorInto: descending from an already-open bucket cursor's entry matches the named path" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    var top = try db.cursor(testing.allocator, &.{"debian 12"});
    defer top.deinit();
    const pkg_entry = (try top.next()).?;
    try testing.expect(pkg_entry.is_bucket);
    try testing.expectEqualStrings("openssl", pkg_entry.key);

    var via_value = try db.cursorInto(testing.allocator, pkg_entry.value);
    defer via_value.deinit();
    var via_path = try db.cursor(testing.allocator, &.{ "debian 12", "openssl" });
    defer via_path.deinit();

    while (true) {
        const a = try via_value.next();
        const b = try via_path.next();
        try testing.expectEqual(a == null, b == null);
        if (a == null) break;
        try testing.expectEqualStrings(a.?.key, b.?.key);
        try testing.expectEqualStrings(a.?.value, b.?.value);
        try testing.expectEqual(a.?.is_bucket, b.?.is_bucket);
    }
}

test "cursor: a nonexistent bucket path returns error.BucketNotFound" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var db = try openFixture(io);
    defer db.close();

    try testing.expectError(error.BucketNotFound, db.cursor(testing.allocator, &.{"nope"}));
    try testing.expectError(error.BucketNotFound, db.cursor(testing.allocator, &.{ "debian 12", "nope" }));
    try testing.expectError(error.BucketNotFound, db.cursor(testing.allocator, &.{ "debian 12", "openssl", "too-deep" }));
}
