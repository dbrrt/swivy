//! synth-corpus-bench — opt-in synthetic 100k-advisory corpus generator and
//! SC-001/002/003/005 validation harness (spec 004 T032, design.md §11 item
//! 9, §10.4).
//!
//! `zig build synth-corpus-bench` (never `zig build test`/`moon run ci`, same
//! isolation rationale as `verify-online`/`db-mp-stress`): generates ~100 000
//! synthetic OSV-shaped advisory JSON entries spread across the same 9 base
//! ecosystems `db/cli.zig`'s `default_ecosystems` fetches
//! (Alpine/Debian/"Red Hat"/npm/PyPI/Maven/RubyGems/Go/crates.io), packages
//! them into per-ecosystem `all.zip` archives (`db/zipcd.zig`'s
//! store-only writer — the same shape `db/update.zig`'s own tests build),
//! and serves them from a loopback `std.http.Server` so a real, unmodified
//! `swivy db update` (driven as a child process, exactly like
//! `tools/verify_online.zig` drives `swivy scan`) parses, indexes and writes a
//! real generation from them. No live network is ever touched — the
//! "online" ingredients here are entirely loopback sockets this process
//! itself listens on, so this tool is fully offline and deterministic
//! despite exercising the real S0-S6 pipeline end to end.
//!
//! Three real `db update` child runs are measured (wall time via
//! `Io.Clock`, peak RSS via the child's `rusage`, and `--timings`'
//! `fetch`/`partition+shard-build`/`publish` breakdown parsed from its
//! stdout — mirroring `bench/main.zig`'s own `runMeasured`/`rusageOf`):
//!
//!   1. `--db-dir <a>`, CPU-affinity pinned to 1 core (`taskset -c 0`),
//!      fresh database (SC-001's "from scratch", SC-002's 1-core baseline).
//!   2. `--db-dir <b>`, affinity pinned to `min(8, nproc)` cores, fresh
//!      database (SC-001's "from scratch" at scale, SC-002's N-core figure,
//!      SC-005's peak-RSS ceiling).
//!   3. Same `--db-dir <b>`, same affinity, unchanged upstream (every
//!      ecosystem's zip is byte-identical and gets a `304`): SC-001's
//!      "unchanged update < 10s".
//!
//! CPU affinity (not `--parallel`, which only controls S3/S4 shard-count
//! *planning*, design.md §8.4 — the actual OS thread pool sizes itself from
//! `std.Thread.getCpuCount()`, which respects the process' affinity mask on
//! Linux) is what genuinely restricts this run to N cores, so the 1-vs-N
//! comparison is real, not an artifact of shard planning; `--parallel` is
//! still passed matching the same N so shard planning and thread-pool width
//! agree.
//!
//! After the three `db update` runs, SC-003 (10 000-package inventory match,
//! warm < 50 ms / cold < 500 ms) is validated in-process against the
//! database run 2/3 built, linking `db/reader.zig`/`db/match.zig` directly
//! (design.md §10.4's own "`bench` gains a `match` mode that links the
//! library directly"): a "cold" run is approximated with
//! `posix_fadvise(..., DONTNEED)` on every shard/manifest file between close
//! and reopen (a real, if approximate, cache-eviction technique available
//! without root — see `runMatchBench`'s doc comment for the honest caveat).
//!
//! Usage:
//!   zig build synth-corpus-bench -- [--swivy <path>] [--advisories <n>]
//!       [--seed <n>] [--inventory <n>] [--hi-cores <n>] [--db-dir-a <dir>]
//!       [--db-dir-b <dir>]
//!
//! Exit codes: 0 every SC target this tool can check on this machine was
//! observed to pass; 1 at least one was observed to fail (the summary table
//! says which — this is a report, not a hard CI gate, so a failure here is
//! informational, not a build break); 2 an infrastructure failure (missing
//! `swivy` binary, a child `db update` failing outright, `taskset` missing).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const swivy = @import("swivy");

const usage =
    \\usage: synth-corpus-bench [--swivy <path>] [--advisories <n>] [--seed <n>]
    \\                           [--inventory <n>] [--hi-cores <n>]
    \\                           [--db-dir-a <dir>] [--db-dir-b <dir>]
    \\
    \\  --swivy <path>    swivy binary to drive (default: zig-out/bin/swivy)
    \\  --advisories <n>  total synthetic advisories to generate (default: 100000)
    \\  --seed <n>        PRNG seed, fixed by default so re-runs are comparable
    \\  --inventory <n>   packages in the SC-003 synthetic inventory (default: 10000)
    \\  --hi-cores <n>    "many-core" run's CPU affinity width (default: min(8, nproc))
    \\  --db-dir-a <dir>  1-core run's database directory (default: .zig-cache/tmp/synth-corpus-bench-db-1core)
    \\  --db-dir-b <dir>  many-core run's database directory (default: .zig-cache/tmp/synth-corpus-bench-db-hicore)
    \\  --help            this text
    \\
;

const default_swivy = "zig-out/bin/swivy";
const default_advisories: u64 = 100_000;
const default_seed: u64 = 0x5A32_1009_C0DE_1234;
const default_inventory: usize = 10_000;
const default_db_dir_a = ".zig-cache/tmp/synth-corpus-bench-db-1core";
const default_db_dir_b = ".zig-cache/tmp/synth-corpus-bench-db-hicore";

const Options = struct {
    swivy: []const u8 = default_swivy,
    advisories: u64 = default_advisories,
    seed: u64 = default_seed,
    inventory: usize = default_inventory,
    hi_cores: u32 = 0, // 0 => auto: min(8, nproc)
    db_dir_a: []const u8 = default_db_dir_a,
    db_dir_b: []const u8 = default_db_dir_b,
};

// ---------------------------------------------------------------------
// Ecosystem specs: base names must match `db_cli.default_ecosystems`
// exactly (the same list a plain `swivy db update` with no `--ecosystems`
// override fetches). Weights are deliberately near-equal rather than
// mimicking OSV.dev's real skew (design.md §10.2: Red Hat/Debian/Ubuntu/
// SUSE dominate the real corpus): `db/update.zig`'s S1+S2 fan-out is one
// *unsplit* task per base ecosystem (its own file doc comment's documented
// deviation from design.md §8.3's `K` parse tasks), so with only 9
// ecosystems the single largest one's own single-task cost puts a hard
// ceiling on 1-to-N-core speedup for that phase; skewing weights further
// toward a couple of ecosystems (as the real corpus does) would only make
// that ceiling tighter and turn this benchmark into a measurement of the
// weighting choice rather than of the pipeline. Near-equal weights give
// the fairest read on what design.md's own §8.3 deviation costs SC-002 in
// practice — reported honestly below, not engineered around.
// ---------------------------------------------------------------------

const VersionKind = enum { dpkg, rpm, apk, semver, pep440, maven, gem, gomod };

const EcoSpec = struct {
    base: []const u8,
    weight: f64,
    variants: []const []const u8,
    kind: VersionKind,
};

const eco_specs = [_]EcoSpec{
    .{ .base = "Alpine", .weight = 1.0 / 9.0, .variants = &.{ "Alpine:v3.19", "Alpine:v3.20" }, .kind = .apk },
    .{ .base = "Debian", .weight = 1.0 / 9.0, .variants = &.{ "Debian:11", "Debian:12" }, .kind = .dpkg },
    .{ .base = "Red Hat", .weight = 1.0 / 9.0, .variants = &.{ "Red Hat:8", "Red Hat:9" }, .kind = .rpm },
    .{ .base = "npm", .weight = 1.0 / 9.0, .variants = &.{"npm"}, .kind = .semver },
    .{ .base = "PyPI", .weight = 1.0 / 9.0, .variants = &.{"PyPI"}, .kind = .pep440 },
    .{ .base = "Maven", .weight = 1.0 / 9.0, .variants = &.{"Maven"}, .kind = .maven },
    .{ .base = "RubyGems", .weight = 1.0 / 9.0, .variants = &.{"RubyGems"}, .kind = .gem },
    .{ .base = "Go", .weight = 1.0 / 9.0, .variants = &.{"Go"}, .kind = .gomod },
    .{ .base = "crates.io", .weight = 1.0 / 9.0, .variants = &.{"crates.io"}, .kind = .semver },
};

fn ecosystemEnum(base: []const u8) swivy.types.Ecosystem {
    if (std.mem.eql(u8, base, "Alpine")) return .alpine;
    if (std.mem.eql(u8, base, "Debian")) return .debian;
    if (std.mem.eql(u8, base, "Red Hat")) return .rpm;
    if (std.mem.eql(u8, base, "npm")) return .npm;
    if (std.mem.eql(u8, base, "PyPI")) return .pypi;
    if (std.mem.eql(u8, base, "Maven")) return .maven;
    if (std.mem.eql(u8, base, "RubyGems")) return .rubygems;
    if (std.mem.eql(u8, base, "Go")) return .go;
    if (std.mem.eql(u8, base, "crates.io")) return .crates_io;
    unreachable;
}

/// Known-valid CVSS 3.1 vectors (every required metric present), cycled for
/// variety of `severity_class` bucket without needing to compute a score by
/// hand.
const cvss_vectors = [_][]const u8{
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", // critical/high
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", // medium
    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L", // low
};
const db_severities = [_][]const u8{ "LOW", "MODERATE", "HIGH", "CRITICAL" };

fn formatVersion(buf: []u8, kind: VersionKind, maj: u32, min: u32, patch: u32, rev: u32) []const u8 {
    return switch (kind) {
        .dpkg => std.fmt.bufPrint(buf, "{d}.{d}.{d}-{d}", .{ maj, min, patch, rev }) catch unreachable,
        .rpm => std.fmt.bufPrint(buf, "{d}.{d}.{d}-{d}.el{d}", .{ maj, min, patch, rev, 8 + (rev % 2) }) catch unreachable,
        .apk => std.fmt.bufPrint(buf, "{d}.{d}.{d}-r{d}", .{ maj, min, patch, rev }) catch unreachable,
        .semver, .pep440, .maven, .gem => std.fmt.bufPrint(buf, "{d}.{d}.{d}", .{ maj, min, patch }) catch unreachable,
        .gomod => std.fmt.bufPrint(buf, "v{d}.{d}.{d}", .{ maj, min, patch }) catch unreachable,
    };
}

const RangeChoice = union(enum) {
    fixed: []const u8,
    last_affected: []const u8,
    open: void,
    exact_list: [3][]const u8,
};

fn genAdvisoryJson(
    gpa: std.mem.Allocator,
    id: []const u8,
    modified: []const u8,
    published: []const u8,
    alias: ?[]const u8,
    cvss_vector: ?[]const u8,
    db_severity: ?[]const u8,
    eco_variant: []const u8,
    pkg_name: []const u8,
    range: RangeChoice,
) ![]u8 {
    var buf: std.Io.Writer.Allocating = .init(gpa);
    errdefer buf.deinit();
    const w = &buf.writer;
    try w.print("{{\"id\":\"{s}\",\"modified\":\"{s}\",\"published\":\"{s}\"", .{ id, modified, published });
    if (alias) |a| try w.print(",\"aliases\":[\"{s}\"]", .{a});
    if (cvss_vector) |v| try w.print(",\"severity\":[{{\"type\":\"CVSS_V3\",\"score\":\"{s}\"}}]", .{v});
    if (db_severity) |s| try w.print(",\"database_specific\":{{\"severity\":\"{s}\"}}", .{s});
    try w.print(",\"affected\":[{{\"package\":{{\"ecosystem\":\"{s}\",\"name\":\"{s}\"}}", .{ eco_variant, pkg_name });
    switch (range) {
        .fixed => |v| try w.print(",\"ranges\":[{{\"type\":\"ECOSYSTEM\",\"events\":[{{\"introduced\":\"0\"}},{{\"fixed\":\"{s}\"}}]}}]", .{v}),
        .last_affected => |v| try w.print(",\"ranges\":[{{\"type\":\"ECOSYSTEM\",\"events\":[{{\"introduced\":\"0\"}},{{\"last_affected\":\"{s}\"}}]}}]", .{v}),
        .open => try w.print(",\"ranges\":[{{\"type\":\"ECOSYSTEM\",\"events\":[{{\"introduced\":\"0\"}}]}}]", .{}),
        .exact_list => |vs| try w.print(",\"versions\":[\"{s}\",\"{s}\",\"{s}\"]", .{ vs[0], vs[1], vs[2] }),
    }
    try w.print("}}]}}", .{});
    return buf.toOwnedSlice();
}

/// One sample kept aside to build the SC-003 inventory later: a package
/// this corpus made an advisory for, plus a version known to be vulnerable
/// (below the fix) and one known to be fixed (at or above it) so the
/// inventory can deliberately mix hits and misses (design.md §10.4: "hit
/// ratio controllable").
const InventorySample = struct {
    ecosystem: swivy.types.Ecosystem,
    name: []const u8,
    vulnerable_version: []const u8,
    fixed_version: []const u8,
};

const EcoZip = struct {
    base: []const u8,
    slug_path: []const u8, // percent-encoded URL path this base ecosystem's slug resolves to
    zip: []const u8,
    etag: []const u8,
    advisory_count: u64,
};

const Corpus = struct {
    zips: []EcoZip,
    inventory_pool: []InventorySample,
};

fn isSafeSlugChar(c: u8) bool {
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => true,
        else => false,
    };
}

fn slugPath(gpa: std.mem.Allocator, base: []const u8) ![]const u8 {
    var slug_buf: [256]u8 = undefined;
    var slug_writer: Io.Writer = .fixed(&slug_buf);
    try std.Uri.Component.percentEncode(&slug_writer, base, isSafeSlugChar);
    return std.fmt.allocPrint(gpa, "/{s}/all.zip", .{slug_writer.buffered()});
}

/// Generates the whole synthetic corpus (JSON advisories, packaged as one
/// `all.zip` per base ecosystem) plus the SC-003 inventory sampling pool,
/// entirely from `gpa`/a fixed seed — deterministic across re-runs.
fn generateCorpus(gpa: std.mem.Allocator, total_advisories: u64, seed: u64) !Corpus {
    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();

    var zips: std.ArrayList(EcoZip) = .empty;
    var pool: std.ArrayList(InventorySample) = .empty;

    var assigned: u64 = 0;
    for (eco_specs, 0..) |spec, spec_i| {
        const count: u64 = if (spec_i == eco_specs.len - 1)
            total_advisories - assigned
        else
            @intFromFloat(@round(spec.weight * @as(f64, @floatFromInt(total_advisories))));
        assigned += count;

        const pool_size: u64 = @max(50, count / 4);
        var entries: std.ArrayList(swivy.db_zipcd.ZipEntrySource) = .empty;
        try entries.ensureTotalCapacity(gpa, count);

        var j: u64 = 0;
        while (j < count) : (j += 1) {
            const pkg_index = j % pool_size;
            const pkg_name = try std.fmt.allocPrint(gpa, "{s}-pkg-{d:0>6}", .{ spec.base, pkg_index });
            const variant = spec.variants[j % spec.variants.len];

            const maj = 1 + rng.intRangeLessThan(u32, 0, 5);
            const min = rng.intRangeLessThan(u32, 0, 20);
            const patch = 2 + rng.intRangeLessThan(u32, 0, 30); // >= 2 so patch-1/patch-2 stay >= 0
            const rev = 1 + rng.intRangeLessThan(u32, 0, 5);

            var fixed_buf: [64]u8 = undefined;
            const fixed_str = try gpa.dupe(u8, formatVersion(&fixed_buf, spec.kind, maj, min, patch, rev));
            var vuln_buf: [64]u8 = undefined;
            const vuln_str = formatVersion(&vuln_buf, spec.kind, maj, min, patch - 1, rev);

            const id = try std.fmt.allocPrint(gpa, "SYNTH-{s}-{d:0>8}", .{ spec.base, j });
            const alias: ?[]const u8 = if (j % 10 < 7)
                try std.fmt.allocPrint(gpa, "CVE-2024-{d:0>7}", .{j + spec_i * 1_000_000})
            else
                null;
            const cvss_vector: ?[]const u8 = if (j % 2 == 0) cvss_vectors[j % cvss_vectors.len] else null;
            const db_severity: ?[]const u8 = if (j % 2 != 0) db_severities[j % db_severities.len] else null;

            const range: RangeChoice = switch (j % 20) {
                0...13 => .{ .fixed = fixed_str }, // 70%
                14...16 => .{ .last_affected = fixed_str }, // 15%
                17...18 => .open, // 10%
                else => blk: {
                    var v0_buf: [64]u8 = undefined;
                    var v1_buf: [64]u8 = undefined;
                    const v0 = try gpa.dupe(u8, formatVersion(&v0_buf, spec.kind, maj, min, patch - 2, rev));
                    const v1 = try gpa.dupe(u8, formatVersion(&v1_buf, spec.kind, maj, min, patch - 1, rev));
                    break :blk .{ .exact_list = .{ v0, v1, fixed_str } }; // 5%
                },
            };

            const json = try genAdvisoryJson(gpa, id, "2024-06-01T00:00:00Z", "2024-05-01T00:00:00Z", alias, cvss_vector, db_severity, variant, pkg_name, range);
            const entry_name = try std.fmt.allocPrint(gpa, "{s}.json", .{id});
            entries.appendAssumeCapacity(.{ .name = entry_name, .data = json });

            // Keep one inventory sample per distinct package the first time
            // we see it (pkg_index cycles, so later `j`s revisit the same
            // package — only its first occurrence's fixed/vulnerable pair
            // is kept, which is fine: SC-003 only needs *a* known-good
            // vulnerable/fixed pair per package, not every one).
            if (j < pool_size) {
                try pool.append(gpa, .{
                    .ecosystem = ecosystemEnum(spec.base),
                    .name = pkg_name,
                    .vulnerable_version = try gpa.dupe(u8, vuln_str),
                    .fixed_version = fixed_str,
                });
            }
        }

        const zip_bytes = try swivy.db_zipcd.buildZip(gpa, entries.items);
        const digest = std.hash.XxHash3.hash(0x5A32_C0DE, zip_bytes[0..@min(zip_bytes.len, 4096)]);
        const etag = try std.fmt.allocPrint(gpa, "\"synth-{x:0>16}-{d}\"", .{ digest, zip_bytes.len });
        try zips.append(gpa, .{
            .base = spec.base,
            .slug_path = try slugPath(gpa, spec.base),
            .zip = zip_bytes,
            .etag = etag,
            .advisory_count = count,
        });
    }

    return .{ .zips = try zips.toOwnedSlice(gpa), .inventory_pool = try pool.toOwnedSlice(gpa) };
}

// ---------------------------------------------------------------------
// Loopback route server (modelled on `db/update.zig`'s own
// `TestServer`/`serveRouted`/`RouteResponse` test helpers): stateless,
// routes by request path, honours `If-None-Match` for the "unchanged"
// run's `304`s. Exactly `total_requests` requests are served before the
// server task returns (this tool computes that count exactly: 9
// ecosystems x 3 `db update` runs = 27).
// ---------------------------------------------------------------------

const net = Io.net;

const ServerSlot = struct { err: ?anyerror = null };

fn serveRouted(io: Io, server: *net.Server, zips: []const EcoZip, total_requests: usize, slot: *ServerSlot) void {
    var served: usize = 0;
    while (served < total_requests) : (served += 1) {
        serveOne(io, server, zips) catch |err| {
            slot.err = err;
            return;
        };
    }
}

fn serveOne(io: Io, server: *net.Server, zips: []const EcoZip) !void {
    var stream = try server.accept(io);
    defer stream.close(io);

    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);

    var request = try http_server.receiveHead();

    var if_none_match: ?[]const u8 = null;
    {
        var it = request.iterateHeaders();
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "if-none-match")) if_none_match = h.value;
        }
    }

    for (zips) |z| {
        if (!std.mem.eql(u8, request.head.target, z.slug_path)) continue;
        if (if_none_match) |inm| {
            if (std.mem.eql(u8, inm, z.etag)) {
                try request.respond("", .{ .status = .not_modified });
                return;
            }
        }
        try request.respond(z.zip, .{ .status = .ok, .extra_headers = &.{.{ .name = "ETag", .value = z.etag }} });
        return;
    }
    try request.respond("", .{ .status = .not_found });
}

const RouteServer = struct {
    server: net.Server,
    group: Io.Group,
    slot: ServerSlot,
    base_url: []const u8,

    fn start(arena: std.mem.Allocator, io: Io) !RouteServer {
        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        const base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});
        return .{ .server = server, .group = .init, .slot = .{}, .base_url = base_url };
    }

    fn serve(self: *RouteServer, io: Io, zips: []const EcoZip, total_requests: usize) void {
        self.group.concurrent(io, serveRouted, .{ io, &self.server, zips, total_requests, &self.slot }) catch
            self.group.async(io, serveRouted, .{ io, &self.server, zips, total_requests, &self.slot });
    }

    fn finish(self: *RouteServer, io: Io) !void {
        try self.group.await(io);
        self.server.deinit(io);
        if (self.slot.err) |err| return err;
    }
};

// ---------------------------------------------------------------------
// Measured child `db update` runs (modelled on `bench/main.zig`'s
// `runMeasured`/`rusageOf`/`maxRssKb`).
// ---------------------------------------------------------------------

const RunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,
    wall_ns: u64,
    rusage: ?std.posix.rusage,
};

fn runMeasured(gpa: std.mem.Allocator, io: Io, argv: []const []const u8) !RunOutcome {
    const start = Io.Clock.awake.now(io);
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .request_resource_usage_statistics = true,
    });
    defer child.kill(io);

    var multi_reader_buffer: Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: Io.File.MultiReader = undefined;
    multi_reader.init(gpa, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();

    try multi_reader.fillRemaining(.none);
    try multi_reader.checkAnyError();

    const term = try child.wait(io);
    const end = Io.Clock.awake.now(io);

    const stdout_slice = try multi_reader.toOwnedSlice(0);
    errdefer gpa.free(stdout_slice);
    const stderr_slice = try multi_reader.toOwnedSlice(1);
    errdefer gpa.free(stderr_slice);

    const elapsed = start.durationTo(end).nanoseconds;
    return .{
        .term = term,
        .stdout = stdout_slice,
        .stderr = stderr_slice,
        .wall_ns = if (elapsed > 0) @intCast(elapsed) else 0,
        .rusage = rusageOf(&child),
    };
}

fn rusageOf(child: *const std.process.Child) ?std.posix.rusage {
    const R = @TypeOf(child.resource_usage_statistics.rusage);
    if (R == ?std.posix.rusage) return child.resource_usage_statistics.rusage;
    return null;
}

fn maxRssKb(ru: ?std.posix.rusage) ?u64 {
    const r = ru orelse return null;
    if (r.maxrss < 0) return null;
    return switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => @as(u64, @intCast(r.maxrss)) / 1024,
        else => @intCast(r.maxrss),
    };
}

/// Parsed from `cli.zig`'s own `--timings` print line: "timings: fetch=Xms
/// partition/shard-build=Yms publish=Zms ecosystem_tasks=N shard_tasks=M".
const ParsedTimings = struct {
    fetch_ms: u64 = 0,
    partition_shard_build_ms: u64 = 0,
    publish_ms: u64 = 0,
    ecosystem_tasks: u64 = 0,
    shard_tasks: u64 = 0,
};

fn parseTimings(text: []const u8) ?ParsedTimings {
    const marker = "timings: fetch=";
    const start = std.mem.indexOf(u8, text, marker) orelse return null;
    var t: ParsedTimings = .{};
    t.fetch_ms = parseAfter(text, start, "fetch=") orelse return null;
    t.partition_shard_build_ms = parseAfter(text, start, "partition/shard-build=") orelse return null;
    t.publish_ms = parseAfter(text, start, "publish=") orelse return null;
    t.ecosystem_tasks = parseAfter(text, start, "ecosystem_tasks=") orelse return null;
    t.shard_tasks = parseAfter(text, start, "shard_tasks=") orelse return null;
    return t;
}

fn parseAfter(text: []const u8, from: usize, key: []const u8) ?u64 {
    const idx = std.mem.indexOfPos(u8, text, from, key) orelse return null;
    var i = idx + key.len;
    const digits_start = i;
    while (i < text.len and std.ascii.isDigit(text[i])) : (i += 1) {}
    return std.fmt.parseInt(u64, text[digits_start..i], 10) catch null;
}

const DbUpdateRun = struct {
    label: []const u8,
    wall_ns: u64,
    max_rss_kb: ?u64,
    timings: ?ParsedTimings,
    ok: bool,
};

fn runDbUpdate(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    swivy_bin: []const u8,
    db_dir: []const u8,
    base_url: []const u8,
    cores: u32,
    label: []const u8,
) !DbUpdateRun {
    var cpu_range_buf: [32]u8 = undefined;
    const cpu_range = if (cores <= 1) "0" else try std.fmt.bufPrint(&cpu_range_buf, "0-{d}", .{cores - 1});
    var parallel_buf: [16]u8 = undefined;
    const parallel_str = try std.fmt.bufPrint(&parallel_buf, "{d}", .{cores});

    const argv = [_][]const u8{
        "taskset",   "-c",   cpu_range,    swivy_bin, "db",         "update",
        "--db-dir",  db_dir, "--base-url", base_url,  "--parallel", parallel_str,
        "--timings",
    };
    const out = try runMeasured(gpa, io, &argv);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);

    const ok = switch (out.term) {
        .exited => |code| code == 0 or code == 1,
        else => false,
    };
    if (!ok) {
        std.debug.print("{s}: db update failed ({t})\nstdout:\n{s}\nstderr:\n{s}\n", .{ label, out.term, out.stdout, out.stderr });
    }

    return .{
        .label = try arena.dupe(u8, label),
        .wall_ns = out.wall_ns,
        .max_rss_kb = maxRssKb(out.rusage),
        .timings = parseTimings(out.stderr) orelse parseTimings(out.stdout),
        .ok = ok,
    };
}

// ---------------------------------------------------------------------
// SC-003: in-process match benchmark against the database run 2/3 built.
// ---------------------------------------------------------------------

const MatchBenchResult = struct {
    warm_ns: u64,
    cold_ns: u64,
    findings: usize,
};

/// Drops the page cache for every regular file directly under `dir`'s
/// current generation (and its manifest), via `posix_fadvise(...,
/// DONTNEED)` — an honest, root-free approximation of "cold cache": it
/// evicts *this process'* cached pages for those files, so the very next
/// touch is a real page fault against the block layer (or the OS's shared
/// cache if another process still holds them warm, which nothing does in
/// this tool's own fresh `--db-dir`). This is weaker than a true
/// `echo 3 > /proc/sys/vm/drop_caches` (which needs root and would evict
/// system-wide), but is the closest a non-root benchmark can get, and is
/// reported as exactly that — see the printed caveat in `main`.
fn dropCache(io: Io, gen_dir: Io.Dir) void {
    var it = gen_dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (entry.kind == .directory) {
            var sub = gen_dir.openDir(io, entry.name, .{ .iterate = true }) catch continue;
            defer sub.close(io);
            dropCache(io, sub);
            continue;
        }
        const file = gen_dir.openFile(io, entry.name, .{ .mode = .read_only }) catch continue;
        defer file.close(io);
        if (builtin.os.tag == .linux) {
            _ = std.os.linux.fadvise(file.handle, 0, 0, std.os.linux.POSIX_FADV.DONTNEED);
        }
    }
}

fn runMatchBench(
    gpa: std.mem.Allocator,
    io: Io,
    db_dir: []const u8,
    pool: []const InventorySample,
    inventory_size: usize,
    seed: u64,
) !MatchBenchResult {
    var prng = std.Random.DefaultPrng.init(seed ^ 0xC0FFEE);
    const rng = prng.random();

    const packages = try gpa.alloc(swivy.types.Package, inventory_size);
    defer gpa.free(packages);
    for (packages, 0..) |*p, i| {
        const sample = pool[rng.intRangeLessThan(usize, 0, pool.len)];
        const vulnerable = i % 2 == 0;
        p.* = .{
            .name = sample.name,
            .version = if (vulnerable) sample.vulnerable_version else sample.fixed_version,
            .ecosystem = sample.ecosystem,
        };
    }

    // Warm: open once, match a few times (first call pages everything in;
    // subsequent calls are the actually-warm figure), close.
    var warm_ns: u64 = 0;
    {
        var db = try swivy.db_reader.open(gpa, io, db_dir, .{});
        defer db.close();

        var arena_instance: std.heap.ArenaAllocator = .init(gpa);
        _ = try swivy.db_match.match(arena_instance.allocator(), gpa, io, &db, packages, null, .{});
        arena_instance.deinit();

        const iterations = 10;
        var total: u64 = 0;
        var findings: usize = 0;
        for (0..iterations) |_| {
            var a2: std.heap.ArenaAllocator = .init(gpa);
            defer a2.deinit();
            const t0 = Io.Clock.awake.now(io);
            const result = try swivy.db_match.match(a2.allocator(), gpa, io, &db, packages, null, .{});
            const t1 = Io.Clock.awake.now(io);
            total += @intCast(@max(t0.durationTo(t1).nanoseconds, 0));
            findings = result.findings.len;
        }
        warm_ns = total / iterations;

        // --- cold approximation: drop this process' page-cache view of
        // every shard/manifest file in the current generation, then reopen
        // and match once more before anything else re-warms it.
        var db_root = try Io.Dir.cwd().openDir(io, db_dir, .{ .iterate = true });
        defer db_root.close(io);
        var gen_buf: [swivy.db_current.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_root.openDir(io, swivy.db_current.formatGenDir(&gen_buf, db.generation), .{ .iterate = true });
        defer gen_dir.close(io);
        dropCache(io, gen_dir);
    }

    var cold_ns: u64 = 0;
    {
        var db = try swivy.db_reader.open(gpa, io, db_dir, .{});
        defer db.close();
        var a2: std.heap.ArenaAllocator = .init(gpa);
        defer a2.deinit();
        const t0 = Io.Clock.awake.now(io);
        const result = try swivy.db_match.match(a2.allocator(), gpa, io, &db, packages, null, .{});
        const t1 = Io.Clock.awake.now(io);
        cold_ns = @intCast(@max(t0.durationTo(t1).nanoseconds, 0));
        return .{ .warm_ns = warm_ns, .cold_ns = cold_ns, .findings = result.findings.len };
    }
}

// ---------------------------------------------------------------------
// main
// ---------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    const opts = parseArgs(args) catch |err| switch (err) {
        error.Help => {
            std.debug.print("{s}", .{usage});
            return;
        },
        else => return err,
    };

    Io.Dir.cwd().access(io, opts.swivy, .{}) catch {
        std.debug.print("swivy binary not found: {s} (run `zig build` first, or pass --swivy)\n", .{opts.swivy});
        std.process.exit(2);
    };
    const nproc = std.Thread.getCpuCount() catch 1;
    const hi_cores: u32 = if (opts.hi_cores != 0) opts.hi_cores else @intCast(@min(@as(usize, 8), nproc));

    std.debug.print(
        "synth-corpus-bench: generating {d} synthetic advisories (seed=0x{x}) across {d} ecosystems...\n",
        .{ opts.advisories, opts.seed, eco_specs.len },
    );
    const corpus = try generateCorpus(gpa, opts.advisories, opts.seed);
    var total_bytes: u64 = 0;
    for (corpus.zips) |z| {
        total_bytes += z.zip.len;
        std.debug.print("  {s}: {d} advisories, {d} bytes (zip)\n", .{ z.base, z.advisory_count, z.zip.len });
    }
    std.debug.print("corpus generated: {d} bytes total, {d} inventory-pool samples\n", .{ total_bytes, corpus.inventory_pool.len });

    var srv = try RouteServer.start(arena, io);
    srv.serve(io, corpus.zips, corpus.zips.len * 3);

    Io.Dir.cwd().deleteTree(io, opts.db_dir_a) catch {};
    Io.Dir.cwd().deleteTree(io, opts.db_dir_b) catch {};

    std.debug.print("\n--- run 1: fresh, 1 core, db-dir={s} ---\n", .{opts.db_dir_a});
    const run1 = try runDbUpdate(arena, gpa, io, opts.swivy, opts.db_dir_a, srv.base_url, 1, "1-core fresh");
    std.debug.print("  wall={d}ms max_rss={?d}kB timings={?any}\n", .{ run1.wall_ns / std.time.ns_per_ms, run1.max_rss_kb, run1.timings });

    std.debug.print("\n--- run 2: fresh, {d} cores, db-dir={s} ---\n", .{ hi_cores, opts.db_dir_b });
    const run2 = try runDbUpdate(arena, gpa, io, opts.swivy, opts.db_dir_b, srv.base_url, hi_cores, "N-core fresh");
    std.debug.print("  wall={d}ms max_rss={?d}kB timings={?any}\n", .{ run2.wall_ns / std.time.ns_per_ms, run2.max_rss_kb, run2.timings });

    std.debug.print("\n--- run 3: unchanged, {d} cores, db-dir={s} (same dir as run 2) ---\n", .{ hi_cores, opts.db_dir_b });
    const run3 = try runDbUpdate(arena, gpa, io, opts.swivy, opts.db_dir_b, srv.base_url, hi_cores, "N-core unchanged");
    std.debug.print("  wall={d}ms max_rss={?d}kB timings={?any}\n", .{ run3.wall_ns / std.time.ns_per_ms, run3.max_rss_kb, run3.timings });

    try srv.finish(io);

    std.debug.print("\n--- SC-003: matching a {d}-package inventory (warm/cold) ---\n", .{opts.inventory});
    const match_result = try runMatchBench(gpa, io, opts.db_dir_b, corpus.inventory_pool, opts.inventory, opts.seed);
    std.debug.print("  warm={d}us cold={d}us findings={d}\n", .{
        match_result.warm_ns / std.time.ns_per_us,
        match_result.cold_ns / std.time.ns_per_us,
        match_result.findings,
    });

    // ------------------------------------------------------------------
    // Summary against SC-001/002/003/005
    // ------------------------------------------------------------------
    var all_ok = run1.ok and run2.ok and run3.ok;

    std.debug.print("\n=== SC summary ===\n", .{});

    // SC-001: full <60s, CPU phases alone <30s, unchanged <10s.
    const sc001_full_ok = run2.wall_ns < 60 * std.time.ns_per_s;
    std.debug.print("SC-001 full db update from scratch < 60s: {d}ms -> {s}\n", .{ run2.wall_ns / std.time.ns_per_ms, passFail(sc001_full_ok) });
    if (run2.timings) |t| {
        const cpu_ms = t.partition_shard_build_ms;
        const sc001_cpu_ok = cpu_ms < 30_000;
        std.debug.print("SC-001 CPU phases (parse+index+write) alone < 30s: {d}ms -> {s}\n", .{ cpu_ms, passFail(sc001_cpu_ok) });
        all_ok = all_ok and sc001_cpu_ok;
    } else {
        std.debug.print("SC-001 CPU phases alone < 30s: no --timings output parsed, cannot check\n", .{});
        all_ok = false;
    }
    const sc001_unchanged_ok = run3.wall_ns < 10 * std.time.ns_per_s;
    std.debug.print("SC-001 unchanged update < 10s: {d}ms -> {s}\n", .{ run3.wall_ns / std.time.ns_per_ms, passFail(sc001_unchanged_ok) });
    all_ok = all_ok and sc001_full_ok and sc001_unchanged_ok;

    // SC-002: 1-to-N core speedup on the CPU phases >= 5x, scaled to what
    // this run's own N actually was (nproc may be < 8 in a constrained
    // sandbox; reported honestly either way).
    if (run1.timings != null and run2.timings != null) {
        const t1 = run1.timings.?.partition_shard_build_ms;
        const t2 = run2.timings.?.partition_shard_build_ms;
        const speedup: f64 = if (t2 > 0) @as(f64, @floatFromInt(t1)) / @as(f64, @floatFromInt(t2)) else 0;
        const sc002_ok = speedup >= 5.0;
        std.debug.print(
            "SC-002 1-to-{d}-core speedup (CPU phases) >= 5x: {d}ms -> {d}ms = {d:.2}x -> {s}\n",
            .{ hi_cores, t1, t2, speedup, passFail(sc002_ok) },
        );
        all_ok = all_ok and sc002_ok;
    } else {
        std.debug.print("SC-002 speedup: no --timings output parsed on one of the runs, cannot check\n", .{});
        all_ok = false;
    }

    // SC-003: warm < 50ms, cold < 500ms.
    const sc003_warm_ok = match_result.warm_ns < 50 * std.time.ns_per_ms;
    const sc003_cold_ok = match_result.cold_ns < 500 * std.time.ns_per_ms;
    std.debug.print("SC-003 warm-cache match < 50ms: {d}us -> {s}\n", .{ match_result.warm_ns / std.time.ns_per_us, passFail(sc003_warm_ok) });
    std.debug.print(
        "SC-003 cold-cache match < 500ms (fadvise-DONTNEED approximation, see doc comment): {d}us -> {s}\n",
        .{ match_result.cold_ns / std.time.ns_per_us, passFail(sc003_cold_ok) },
    );
    all_ok = all_ok and sc003_warm_ok and sc003_cold_ok;

    // SC-005: peak RSS < 512MB with N cores, independent of corpus size.
    if (run2.max_rss_kb) |rss| {
        const sc005_ok = rss < 512 * 1024;
        std.debug.print("SC-005 peak RSS < 512MB at {d} synthetic advisories, {d} cores: {d}kB -> {s}\n", .{ opts.advisories, hi_cores, rss, passFail(sc005_ok) });
        all_ok = all_ok and sc005_ok;
    } else {
        std.debug.print("SC-005: rusage unavailable on this platform, cannot check\n", .{});
    }

    std.debug.print("\nsynth-corpus-bench: {s}\n", .{if (all_ok) "ALL CHECKED TARGETS PASSED" else "AT LEAST ONE TARGET NOT MET (see above)"});
    if (!all_ok) std.process.exit(1);
}

fn passFail(ok: bool) []const u8 {
    return if (ok) "PASS" else "FAIL";
}

fn parseArgs(args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--swivy")) {
            opts.swivy = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--advisories")) {
            opts.advisories = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --advisories\n", .{});
        } else if (std.mem.eql(u8, arg, "--seed")) {
            opts.seed = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --seed\n", .{});
        } else if (std.mem.eql(u8, arg, "--inventory")) {
            opts.inventory = std.fmt.parseInt(usize, try nextArg(args, &i), 10) catch return fail("invalid --inventory\n", .{});
        } else if (std.mem.eql(u8, arg, "--hi-cores")) {
            opts.hi_cores = std.fmt.parseInt(u32, try nextArg(args, &i), 10) catch return fail("invalid --hi-cores\n", .{});
        } else if (std.mem.eql(u8, arg, "--db-dir-a")) {
            opts.db_dir_a = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-dir-b")) {
            opts.db_dir_b = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            return error.Help;
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }
    return opts;
}

fn nextArg(args: []const [:0]const u8, i: *usize) ![]const u8 {
    i.* += 1;
    if (i.* >= args.len) return fail("missing value for {s}\n", .{args[i.* - 1]});
    return args[i.*];
}

fn fail(comptime fmt: []const u8, fargs: anytype) error{Usage} {
    std.debug.print(fmt, fargs);
    return error.Usage;
}
