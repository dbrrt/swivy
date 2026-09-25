//! Conditional GET download of one base ecosystem's upstream `all.zip`
//! (design.md §8.2), streamed with resume, into `cache/` — S1 of the
//! update pipeline (`update.zig` spawns one task per base ecosystem
//! against this file).
//!
//! Retry/backoff mirrors `osv.zig`'s `fetchWithRetry`/`backoffDelay`
//! (design.md T019: "reuses `osv.zig`'s retry/backoff constants/pattern")
//! byte-for-byte on the constants and the jittered-doubling formula; it is
//! duplicated rather than imported because `osv.zig`'s helpers are private
//! to that file (POST-only, no conditional/Range headers), not because the
//! policy differs.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

/// Default OSV.dev ecosystem-dump bucket (design.md §2.2, spec Assumptions
/// "the URL is configurable for mirrors" — `--osv-url`, `update.zig`).
pub const default_base_url = "https://osv-vulnerabilities.storage.googleapis.com";

/// Same shape as `osv.zig`'s: total attempts including the first, and the
/// doubling base before jitter.
const max_attempts = 3;
const base_backoff_ms: i64 = 200;
/// Bytes per read from the response body / existing `.part` file
/// (design.md §8.2: "a fixed 256 KiB buffer").
const stream_buffer_len = 256 * 1024;

/// What the previous manifest (or a fresh build's "none") knew about this
/// ecosystem's upstream object, used to build the conditional-GET headers.
pub const Cond = struct {
    etag: ?[]const u8 = null,
    /// Raw `Last-Modified` header value, passed back verbatim as
    /// `If-Modified-Since` (no parsing needed to round-trip it).
    last_modified: ?[]const u8 = null,
};

pub const Outcome = union(enum) {
    /// `304`: nothing downloaded; the caller (S4) hard-links the previous
    /// generation's shards for this ecosystem.
    not_modified: void,
    downloaded: Downloaded,
};

pub const Downloaded = struct {
    /// `gpa`-owned; caller frees or arena-owns.
    etag: ?[]const u8,
    last_modified: ?[]const u8,
    /// Best-effort `Last-Modified` parse (RFC 1123 only); `null` if the
    /// header was absent or in a format `parseHttpDate` does not cover.
    /// Informational only (`BASE_ECO.upstream_last_modified_unix`) — never
    /// gates correctness, since `blake3`/`len` are the real change keys.
    last_modified_unix: ?i64,
    blake3: [32]u8,
    len: u64,
    /// The path (relative to `cache_dir`) the completed zip was renamed to.
    zip_path: []const u8,
};

pub const FetchError = error{
    FetchFailed,
    UnexpectedStatus,
} || std.mem.Allocator.Error || Io.File.OpenError || Io.File.ReadPositionalError ||
    Io.File.WritePositionalError || std.http.Client.RequestError || std.fmt.BufPrintError;

/// RFC 3986 `unreserved` only (`ALPHA / DIGIT / "-" / "." / "_" / "~"`):
/// deliberately stricter than `std.Uri`'s own (private) `isPathChar`,
/// which also allows `/`, `:`, `@` and sub-delims because it escapes a
/// whole multi-segment path. `ecosystem_slug` is always exactly one
/// segment (a base ecosystem name never contains a path separator), so
/// there is no reason to treat any of those as safe-to-leave-raw here —
/// encoding a raw `/` instead of treating it as a literal separator is
/// the conservative, correct choice for a single segment.
fn isSafeSlugChar(c: u8) bool {
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => true,
        else => false,
    };
}

/// Downloads `<base_url>/<ecosystem_slug>/all.zip` into `cache_dir`,
/// resuming a previous `.part` when one exists, and returns either
/// `.not_modified` (a `304`, or a fresh body whose BLAKE3 equals nothing —
/// callers compare against the previous manifest's `upstream_zip_blake3`
/// themselves for the "weak/missing ETag" case per design.md §8.2) or
/// `.downloaded` with the finished file's path, length and BLAKE3.
///
/// The `.part` file is named by `ecosystem_slug` alone (not by the
/// not-yet-known new ETag) so a resume can find it before any response
/// headers exist; once a download completes, the file is renamed to
/// `<ecosystem_slug>.<etag-or-url hash>.zip`, matching design.md §3.1's
/// cache naming for the finished artifact. A sidecar `.part.etag` file
/// records which upstream ETag an in-progress `.part`'s bytes belong to,
/// so a resume sends the exact `If-Range` design.md §8.2 specifies; a `200`
/// instead of the expected `206` (the upstream object changed mid-download)
/// discards the partial bytes and restarts from zero, per §8.2.
///
/// The URL's `ecosystem_slug` path segment is percent-encoded
/// (`isSafeSlugChar`/`std.Uri.Component.percentEncode`) before being
/// embedded; several `nativeSchemeForBase` base ecosystem names contain a
/// literal space ("Red Hat", "Rocky Linux", "Amazon Linux", "Photon OS"),
/// which `std.Uri.parse` accepts unescaped (it does no grammar
/// validation) but a real HTTP server does not — found in practice
/// fetching "Red Hat"'s advisory zip against the real OSV.dev bucket
/// (`UnexpectedStatus`; see docs/report-schema.md). `part_name`/
/// `etag_sidecar_name` below deliberately keep the raw, unescaped slug:
/// they name local cache files, not a URL, and a literal space there is
/// unremarkable and already what every existing cache file on disk uses.
pub fn fetchEcosystemZip(
    gpa: std.mem.Allocator,
    io: Io,
    cache_dir: Io.Dir,
    base_url: []const u8,
    ecosystem_slug: []const u8,
    prev: Cond,
) FetchError!Outcome {
    var url_buf: [1024]u8 = undefined;
    var slug_buf: [256]u8 = undefined;
    var slug_writer: Io.Writer = .fixed(&slug_buf);
    std.Uri.Component.percentEncode(&slug_writer, ecosystem_slug, isSafeSlugChar) catch return error.UnexpectedStatus;
    const url = try std.fmt.bufPrint(&url_buf, "{s}/{s}/all.zip", .{ base_url, slug_writer.buffered() });
    const uri = std.Uri.parse(url) catch return error.UnexpectedStatus;

    var part_name_buf: [std.fs.max_name_bytes]u8 = undefined;
    const part_name = try std.fmt.bufPrint(&part_name_buf, "{s}.part", .{ecosystem_slug});
    var etag_sidecar_buf: [std.fs.max_name_bytes]u8 = undefined;
    const etag_sidecar_name = try std.fmt.bufPrint(&etag_sidecar_buf, "{s}.part.etag", .{ecosystem_slug});

    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        const result = attemptOnce(gpa, io, cache_dir, uri, ecosystem_slug, part_name, etag_sidecar_name, prev) catch |err| {
            if (attempt + 1 >= max_attempts or !isRetryable(err)) {
                std.log.warn("db fetch {s}: giving up after {d} attempts ({t})", .{ ecosystem_slug, attempt + 1, err });
                return error.FetchFailed;
            }
            std.log.warn("db fetch {s}: attempt {d}/{d} failed ({t}), retrying", .{ ecosystem_slug, attempt + 1, max_attempts, err });
            try backoffDelay(io, attempt).sleep(io);
            continue;
        };
        return result;
    }
}

fn isRetryable(err: anyerror) bool {
    return switch (err) {
        error.UnexpectedStatus, error.ConnectionRefused, error.NetworkUnreachable, error.ConnectionResetByPeer, error.ConnectionTimedOut, error.TemporaryNameServerFailure, error.UnknownHostName => true,
        else => true, // any transient I/O condition during a fetch attempt is worth one retry; a permanent one (bad URL, disk full) keeps failing until max_attempts and is then surfaced.
    };
}

fn attemptOnce(
    gpa: std.mem.Allocator,
    io: Io,
    cache_dir: Io.Dir,
    uri: std.Uri,
    ecosystem_slug: []const u8,
    part_name: []const u8,
    etag_sidecar_name: []const u8,
    prev: Cond,
) !Outcome {
    // Resume state: a `.part` plus its sidecar means we're continuing a
    // specific upstream version; otherwise this is a fresh conditional GET
    // against the previously *published* generation's cond.
    const part_stat = cache_dir.statFile(io, part_name, .{}) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |e| return e,
    };
    const resume_etag: ?[]const u8 = if (part_stat != null)
        cache_dir.readFileAlloc(io, etag_sidecar_name, gpa, .limited(4096)) catch |err| switch (err) {
            error.FileNotFound => null,
            else => |e| return e,
        }
    else
        null;
    defer if (resume_etag) |e| gpa.free(e);

    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    var range_header_buf: [64]u8 = undefined;
    var extra_headers: std.ArrayList(std.http.Header) = .empty;
    defer extra_headers.deinit(gpa);

    const have: u64 = if (part_stat) |s| s.size else 0;
    const resuming = have > 0 and resume_etag != null;

    if (resuming) {
        try extra_headers.append(gpa, .{ .name = "Range", .value = try std.fmt.bufPrint(&range_header_buf, "bytes={d}-", .{have}) });
        try extra_headers.append(gpa, .{ .name = "If-Range", .value = resume_etag.? });
    } else {
        if (prev.etag) |e| try extra_headers.append(gpa, .{ .name = "If-None-Match", .value = e });
        if (prev.last_modified) |lm| try extra_headers.append(gpa, .{ .name = "If-Modified-Since", .value = lm });
    }

    var req = client.request(.GET, uri, .{ .extra_headers = extra_headers.items }) catch return error.UnexpectedStatus;
    defer req.deinit();
    try req.sendBodiless();

    var redirect_buf: [4096]u8 = undefined;
    var resp = req.receiveHead(&redirect_buf) catch return error.UnexpectedStatus;

    switch (resp.head.status) {
        .not_modified => return .not_modified,
        .ok, .partial_content => {},
        else => return error.UnexpectedStatus,
    }

    var etag: ?[]const u8 = null;
    var last_modified: ?[]const u8 = null;
    var accepted_range = resp.head.status == .partial_content;
    {
        var it = resp.head.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "etag")) etag = try gpa.dupe(u8, h.value);
            if (std.ascii.eqlIgnoreCase(h.name, "last-modified")) last_modified = try gpa.dupe(u8, h.value);
        }
    }
    errdefer {
        if (etag) |e| gpa.free(e);
        if (last_modified) |lm| gpa.free(lm);
    }

    // Asked to resume (sent Range+If-Range) but got a fresh 200: the
    // upstream object changed underneath us. Discard the stale part and
    // start over, per design.md §8.2.
    const start_offset: u64 = if (resuming and !accepted_range) blk: {
        cache_dir.deleteFile(io, part_name) catch {};
        cache_dir.deleteFile(io, etag_sidecar_name) catch {};
        break :blk 0;
    } else if (resuming) have else 0;
    accepted_range = accepted_range and resuming;

    // Record which upstream version this `.part` now belongs to, before
    // writing any bytes, so a crash between here and completion resumes
    // against the right `If-Range` next time.
    if (etag) |e| {
        var sidecar = try cache_dir.createFileAtomic(io, etag_sidecar_name, .{ .replace = true });
        defer sidecar.deinit(io);
        try sidecar.file.writePositionalAll(io, e, 0);
        try sidecar.replace(io);
    }

    const part_file = if (start_offset > 0)
        try cache_dir.openFile(io, part_name, .{ .mode = .read_write })
    else
        try cache_dir.createFile(io, part_name, .{ .truncate = true, .read = true });
    defer part_file.close(io);

    var hasher: std.crypto.hash.Blake3 = .init(.{});
    if (start_offset > 0) try hashExistingPrefix(io, part_file, start_offset, &hasher);

    const body_reader = resp.reader(&.{});
    var buf: [stream_buffer_len]u8 = undefined;
    var offset = start_offset;
    while (true) {
        const n = body_reader.readSliceShort(&buf) catch return error.UnexpectedStatus;
        if (n == 0) break;
        try part_file.writePositionalAll(io, buf[0..n], offset);
        hasher.update(buf[0..n]);
        offset += n;
        if (n < buf.len) break; // short read: end of stream
    }
    try part_file.sync(io);

    var digest: [32]u8 = undefined;
    hasher.final(&digest);

    var stem_hex: [32]u8 = undefined;
    cacheStemHex(&stem_hex, etag orelse uri.path.percent_encoded);
    var zip_name_buf: [std.fs.max_name_bytes]u8 = undefined;
    const zip_name = try std.fmt.bufPrint(&zip_name_buf, "{s}.{s}.zip", .{ ecosystem_slug, stem_hex });

    cache_dir.deleteFile(io, zip_name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => |e| return e,
    };
    try cache_dir.rename(part_name, cache_dir, zip_name, io);
    cache_dir.deleteFile(io, etag_sidecar_name) catch {};

    return .{ .downloaded = .{
        .etag = etag,
        .last_modified = last_modified,
        .last_modified_unix = if (last_modified) |lm| parseHttpDate(lm) else null,
        .blake3 = digest,
        .len = offset,
        .zip_path = try gpa.dupe(u8, zip_name),
    } };
}

fn hashExistingPrefix(io: Io, file: Io.File, len: u64, hasher: *std.crypto.hash.Blake3) !void {
    var buf: [stream_buffer_len]u8 = undefined;
    var pos: u64 = 0;
    while (pos < len) {
        const want: usize = @intCast(@min(@as(u64, buf.len), len - pos));
        const n = try file.readPositionalAll(io, buf[0..want], pos);
        if (n == 0) break;
        hasher.update(buf[0..n]);
        pos += n;
    }
}

/// 16 lowercase-hex characters (64 bits) of `std.hash.XxHash3.hash` over
/// `key` (the ETag, or the URL path when there is none) — collision-proof
/// enough for a cache filename and far simpler than design.md's literal
/// "BLAKE3-128 of the ETag" for the same purpose (a cache key, not a
/// security- or integrity-relevant hash: the real integrity check is the
/// downloaded body's own BLAKE3-256, stored in the manifest).
fn cacheStemHex(out: *[32]u8, key: []const u8) void {
    const h = std.hash.XxHash3.hash(0x5A32_0002, key);
    _ = std.fmt.bufPrint(out, "{x:0>16}{x:0>16}", .{ h, h ^ 0x9E3779B97F4A7C15 }) catch unreachable;
}

fn backoffDelay(io: Io, attempt: usize) Io.Clock.Duration {
    const shift: u6 = @intCast(attempt);
    const base_ns: i64 = (@as(i64, base_backoff_ms) * std.time.ns_per_ms) << shift;
    const ts = Io.Clock.awake.now(io);
    const seed: u64 = @as(u64, @truncate(@as(u128, @bitCast(@as(i128, ts.nanoseconds))))) ^
        (@as(u64, attempt) *% 0x9E3779B97F4A7C15) ^
        @as(u64, std.Thread.getCurrentId());
    var prng = std.Random.DefaultPrng.init(seed);
    const jitter_max = @divTrunc(base_ns, 4);
    const jitter = prng.random().intRangeAtMost(i64, -jitter_max, jitter_max);
    return .{ .raw = .fromNanoseconds(@as(i96, base_ns + jitter)), .clock = .awake };
}

const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

/// Parses an RFC 1123 `Last-Modified`/`Date` value (`"Wed, 21 Oct 2015
/// 07:28:00 GMT"`) into Unix seconds. Returns `null` for anything else
/// (RFC 850 / asctime dates are rare on GCS and this field is
/// informational only, design.md §3.4 `upstream_last_modified_unix`).
pub fn parseHttpDate(s: []const u8) ?i64 {
    // "Www, dd Mon yyyy HH:MM:SS GMT" — exactly 29 bytes.
    if (s.len != 29 or s[3] != ',' or s[4] != ' ' or s[7] != ' ' or s[11] != ' ' or
        s[16] != ' ' or s[19] != ':' or s[22] != ':' or s[25] != ' ')
        return null;
    if (!std.mem.eql(u8, s[26..29], "GMT")) return null;

    const day = std.fmt.parseInt(u8, s[5..7], 10) catch return null;
    const month_idx: usize = for (month_names, 0..) |m, i| {
        if (std.mem.eql(u8, m, s[8..11])) break i;
    } else return null;
    const year = std.fmt.parseInt(u16, s[12..16], 10) catch return null;
    const hour = std.fmt.parseInt(u8, s[17..19], 10) catch return null;
    const minute = std.fmt.parseInt(u8, s[20..22], 10) catch return null;
    const second = std.fmt.parseInt(u8, s[23..25], 10) catch return null;

    const month: std.time.epoch.Month = @enumFromInt(month_idx + 1);
    if (day == 0 or day > std.time.epoch.getDaysInMonth(year, month)) return null;

    const days: i64 = daysFromCivil(year, month_idx + 1, day);
    return days * std.time.epoch.secs_per_day + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + second;
}

/// Days since the Unix epoch for a proleptic-Gregorian y/m/d (Howard
/// Hinnant's `days_from_civil`, public domain), used only by
/// `parseHttpDate` above.
fn daysFromCivil(year: u16, month: usize, day: u8) i64 {
    const y: i64 = @as(i64, year) - @intFromBool(month <= 2);
    const era: i64 = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe: i64 = y - era * 400; // [0, 399]
    const mp: i64 = @mod(@as(i64, @intCast(month)) + 9, 12); // Mar=0 .. Feb=11
    const doy: i64 = @divFloor(153 * mp + 2, 5) + @as(i64, day) - 1; // [0, 365]
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy; // [0, 146096]
    return era * 146097 + doe - 719468;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const net = Io.net;

test "parseHttpDate: RFC 1123 round-trip against known instants" {
    try testing.expectEqual(@as(i64, 0), parseHttpDate("Thu, 01 Jan 1970 00:00:00 GMT").?);
    try testing.expectEqual(@as(i64, 1_445_412_480), parseHttpDate("Wed, 21 Oct 2015 07:28:00 GMT").?);
    try testing.expectEqual(@as(?i64, null), parseHttpDate("not a date"));
    try testing.expectEqual(@as(?i64, null), parseHttpDate("Wed, 21 Oct 2015 07:28:00 UTC"));
}

/// One scripted response for the loopback test server below.
const ScriptedResponse = struct {
    status: std.http.Status,
    body: []const u8 = "",
    etag: ?[]const u8 = null,
    last_modified: ?[]const u8 = null,
    content_range: ?[]const u8 = null,
    /// Asserted against the request actually received, when non-null.
    expect_range: ?[]const u8 = null,
};

const ServerSlot = struct {
    err: ?anyerror = null,
    /// The most recent request's raw target path (e.g. `/Red%20Hat/all.zip`),
    /// captured so a test can assert exactly what was sent over the wire —
    /// `ScriptedResponse` alone only scripts the *response*, it can't check
    /// the *request*. Fixed-size, no allocator needed: every URL this file
    /// builds is well under this length.
    last_target_buf: [256]u8 = undefined,
    last_target_len: usize = 0,

    fn lastTarget(self: *const ServerSlot) []const u8 {
        return self.last_target_buf[0..self.last_target_len];
    }
};

fn serveScripted(io: Io, server: *net.Server, responses: []const ScriptedResponse, slot: *ServerSlot) void {
    for (responses) |resp| {
        serveOne(io, server, resp, slot) catch |err| {
            slot.err = err;
            return;
        };
    }
}

fn serveOne(io: Io, server: *net.Server, resp: ScriptedResponse, slot: *ServerSlot) !void {
    var stream = try server.accept(io);
    defer stream.close(io);

    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);

    var request = try http_server.receiveHead();
    {
        const n = @min(slot.last_target_buf.len, request.head.target.len);
        @memcpy(slot.last_target_buf[0..n], request.head.target[0..n]);
        slot.last_target_len = n;
    }

    if (resp.expect_range) |want| {
        var it = request.iterateHeaders();
        var found = false;
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "range")) {
                found = std.mem.eql(u8, h.value, want);
            }
        }
        if (!found) return error.RangeHeaderMismatch;
    }

    var extra: std.ArrayList(std.http.Header) = .empty;
    defer extra.deinit(testing.allocator);
    if (resp.etag) |e| try extra.append(testing.allocator, .{ .name = "ETag", .value = e });
    if (resp.last_modified) |lm| try extra.append(testing.allocator, .{ .name = "Last-Modified", .value = lm });
    if (resp.content_range) |cr| try extra.append(testing.allocator, .{ .name = "Content-Range", .value = cr });

    try request.respond(resp.body, .{ .status = resp.status, .extra_headers = extra.items });
}

const TestServer = struct {
    server: net.Server,
    group: Io.Group,
    slot: ServerSlot,
    base_url: []const u8,

    fn start(arena: std.mem.Allocator, io: Io) !TestServer {
        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        const base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});
        return .{ .server = server, .group = .init, .slot = .{}, .base_url = base_url };
    }

    fn serve(self: *TestServer, io: Io, responses: []const ScriptedResponse) void {
        self.group.concurrent(io, serveScripted, .{ io, &self.server, responses, &self.slot }) catch
            self.group.async(io, serveScripted, .{ io, &self.server, responses, &self.slot });
    }

    fn finish(self: *TestServer, io: Io) !void {
        try self.group.await(io);
        self.server.deinit(io);
        if (self.slot.err) |err| return err;
    }
};

test "fetchEcosystemZip: 304 not modified" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &.{.{ .status = .not_modified }});

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const outcome = try fetchEcosystemZip(gpa, io, tmp.dir, srv.base_url, "Debian", .{ .etag = "\"abc\"" });
    try srv.finish(io);

    try testing.expect(outcome == .not_modified);
}

test "fetchEcosystemZip: fresh 200 download hashes correctly" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const body = "PK fake zip contents for a fresh download test, long enough to matter";
    var srv = try TestServer.start(arena, io);
    srv.serve(io, &.{.{ .status = .ok, .body = body, .etag = "\"etag1\"", .last_modified = "Wed, 21 Oct 2015 07:28:00 GMT" }});

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const outcome = try fetchEcosystemZip(gpa, io, tmp.dir, srv.base_url, "Alpine", .{});
    try srv.finish(io);

    const dl = outcome.downloaded;
    defer gpa.free(dl.etag.?);
    defer gpa.free(dl.last_modified.?);
    defer gpa.free(dl.zip_path);

    try testing.expectEqualStrings("\"etag1\"", dl.etag.?);
    try testing.expectEqual(@as(u64, body.len), dl.len);
    var expected: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(body, &expected, .{});
    try testing.expectEqualSlices(u8, &expected, &dl.blake3);

    const on_disk = try tmp.dir.readFileAlloc(io, dl.zip_path, gpa, .unlimited);
    defer gpa.free(on_disk);
    try testing.expectEqualStrings(body, on_disk);
}

test "fetchEcosystemZip: a base ecosystem name containing a space is percent-encoded in the request, not sent raw" {
    // Regression test (found by review while auditing this wave's other
    // changes, not part of any task's original scope): several
    // `nativeSchemeForBase` base ecosystem names contain a literal space
    // ("Red Hat", "Rocky Linux", "Amazon Linux", "Photon OS"). Before this
    // fix, that space was embedded raw in the request URL — `std.Uri.parse`
    // accepts it uncomplainingly (it does no grammar validation), but this
    // loopback server (and, in practice, the real OSV.dev bucket) does not
    // receive the same bytes a real HTTP client would send for a properly
    // escaped path, so the request line itself is the thing this test
    // checks, not just that *a* response came back successfully.
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const body = "PK fake zip contents for the percent-encoding regression test";
    var srv = try TestServer.start(arena, io);
    srv.serve(io, &.{.{ .status = .ok, .body = body, .etag = "\"etag-space\"" }});

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const outcome = try fetchEcosystemZip(gpa, io, tmp.dir, srv.base_url, "Red Hat", .{});
    try srv.finish(io);

    try testing.expectEqualStrings("/Red%20Hat/all.zip", srv.slot.lastTarget());

    const dl = outcome.downloaded;
    defer gpa.free(dl.etag.?);
    defer gpa.free(dl.zip_path);
    try testing.expectEqual(@as(u64, body.len), dl.len);
}

test "fetchEcosystemZip: resumes a partial .part with Range + If-Range" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const full_body = "0123456789ABCDEFGHIJ";
    const have = 10;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "PyPI.part", .data = full_body[0..have] });
    try tmp.dir.writeFile(io, .{ .sub_path = "PyPI.part.etag", .data = "\"same-etag\"" });

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &.{.{
        .status = .partial_content,
        .body = full_body[have..],
        .etag = "\"same-etag\"",
        .content_range = "bytes 10-19/20",
        .expect_range = "bytes=10-",
    }});

    const outcome = try fetchEcosystemZip(gpa, io, tmp.dir, srv.base_url, "PyPI", .{ .etag = "\"same-etag\"" });
    try srv.finish(io);

    const dl = outcome.downloaded;
    defer gpa.free(dl.etag.?);
    defer gpa.free(dl.zip_path);

    try testing.expectEqual(@as(u64, full_body.len), dl.len);
    var expected: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(full_body, &expected, .{});
    try testing.expectEqualSlices(u8, &expected, &dl.blake3);

    const on_disk = try tmp.dir.readFileAlloc(io, dl.zip_path, gpa, .unlimited);
    defer gpa.free(on_disk);
    try testing.expectEqualStrings(full_body, on_disk);
}

test "fetchEcosystemZip: retries a transient failure then succeeds" {
    const gpa = testing.allocator;
    var arena_instance: std.heap.ArenaAllocator = .init(gpa);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const body = "eventually downloaded body";
    var srv = try TestServer.start(arena, io);
    srv.serve(io, &.{
        .{ .status = .service_unavailable },
        .{ .status = .ok, .body = body, .etag = "\"e\"" },
    });

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const outcome = try fetchEcosystemZip(gpa, io, tmp.dir, srv.base_url, "npm", .{});
    try srv.finish(io);

    const dl = outcome.downloaded;
    defer gpa.free(dl.etag.?);
    defer gpa.free(dl.zip_path);
    try testing.expectEqual(@as(u64, body.len), dl.len);
}
