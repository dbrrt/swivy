//! Client for the OSV.dev vulnerability database (https://osv.dev).
//!
//! `queryBatch` follows OSV pagination to completion (FR-007) and retries
//! transient `429`/`5xx` failures with jittered exponential backoff
//! (FR-008), via the shared `fetchWithRetry` helper. Every HTTP call is
//! routed through `QueryOptions.base_url` so tests can point at a loopback
//! server instead of the real OSV.dev host.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const osrelease = @import("osrelease.zig");
const cvss = @import("db/cvss.zig");
const db_format = @import("db/format.zig");

pub const querybatch_url = "https://api.osv.dev/v1/querybatch";

/// Total attempts (including the first) `fetchWithRetry` makes for a single
/// request before giving up on a retryable (429/5xx) status.
const max_attempts = 3;
/// Base backoff before the first retry; doubles on each subsequent attempt
/// (`200ms * 2^attempt`), per FR-008.
const base_backoff_ms: i64 = 200;

/// Options that vary a `queryBatch` call away from its production defaults.
pub const QueryOptions = struct {
    /// The `querybatch` endpoint to POST to. Defaults to the real OSV.dev
    /// host; tests override this with a loopback server URL so no test ever
    /// reaches the network (Constitution Principle IV).
    base_url: []const u8 = querybatch_url,
};

const Query = struct {
    package: struct {
        name: []const u8,
        ecosystem: []const u8,
    },
    version: []const u8,
    /// Set only on a pagination follow-up request, to continue a single
    /// query past its first page. Omitted (not emitted as JSON `null`) on
    /// every other request.
    page_token: ?[]const u8 = null,
};

const Payload = struct { queries: []const Query };

/// One OSV.dev `severity[]` entry (spec 006 clarification): `type` is
/// `"CVSS_V3"` or `"CVSS_V4"` (any other value is ignored — OSV.dev's
/// schema also allows `"Ubuntu"` for a distro-native scale we don't parse
/// here), `score` the CVSS vector string itself (OSV.dev's naming, despite
/// holding a vector rather than a bare number).
const SeverityEntry = struct {
    type: []const u8 = "",
    score: []const u8 = "",
};

/// OSV.dev `database_specific.severity`: a plain distro-assigned string
/// (`"CRITICAL"`/`"HIGH"`/`"MEDIUM"`/`"LOW"`/`"NEGLIGIBLE"`/...), never a
/// CVSS vector. Every other `database_specific` key is ignored (parsing
/// already sets `ignore_unknown_fields`).
const DatabaseSpecific = struct {
    severity: ?[]const u8 = null,
};

const Reference = struct {
    url: []const u8 = "",
};

const VulnRef = struct {
    id: []const u8 = "",
    modified: []const u8 = "",
    summary: []const u8 = "",
    severity: []const SeverityEntry = &.{},
    database_specific: ?DatabaseSpecific = null,
    references: []const Reference = &.{},
    aliases: []const []const u8 = &.{},
};

const QueryResult = struct {
    vulns: ?[]const VulnRef = null,
    next_page_token: ?[]const u8 = null,
};

const BatchResponse = struct { results: []const QueryResult };

/// Queries OSV.dev for all `packages` in a batch request and returns
/// findings for packages with at least one known vulnerability. Pagination
/// is followed to completion before returning: any query whose result
/// carries a `next_page_token` is re-queried (concurrently with every other
/// still-paginating query) until no token remains.
///
/// When `os_release` is non-null, an OS-family package's (`alpine`/`debian`/
/// `rpm` — `types.Ecosystem.isOsFamily`) query ecosystem string is
/// `os_release.?.osvEcosystem(arena)` (release-precise, e.g. `Alpine:v3.20`)
/// instead of `pkg.ecosystem.osvName()` (the generic family name). Every
/// other package (a language ecosystem — spec 005) always uses
/// `pkg.ecosystem.osvName()` regardless of `os_release`, since OSV.dev names
/// those precisely already and has no notion of an OS release for them.
///
/// All results are allocated from `arena`. Threadsafe as long as each caller
/// passes its own arena.
pub fn queryBatch(
    arena: std.mem.Allocator,
    io: Io,
    packages: []const types.Package,
    os_release: ?osrelease.OsRelease,
    options: QueryOptions,
) ![]types.Finding {
    if (packages.len == 0) return &.{};

    const queries = try arena.alloc(Query, packages.len);
    for (packages, queries) |pkg, *q| {
        const ecosystem = try queryEcosystem(arena, pkg, os_release);
        q.* = .{
            .package = .{ .name = pkg.name, .ecosystem = ecosystem },
            .version = pkg.version,
        };
    }

    // Accumulates vulnerabilities per package across every page fetched.
    const vulns = try arena.alloc(std.ArrayList(VulnRef), packages.len);
    for (vulns) |*v| v.* = .empty;

    {
        const body = try std.json.Stringify.valueAlloc(arena, Payload{ .queries = queries }, .{
            .emit_null_optional_fields = false,
        });
        var response: Io.Writer.Allocating = .init(arena);
        const status = try fetchWithRetry(arena, io, options.base_url, body, &response);
        if (status != .ok) {
            std.log.err("OSV querybatch returned {d}: {s}", .{
                @intFromEnum(status),
                response.written(),
            });
            return error.OsvRequestFailed;
        }

        const parsed = try std.json.parseFromSliceLeaky(BatchResponse, arena, response.written(), .{
            .ignore_unknown_fields = true,
        });
        if (parsed.results.len != packages.len) return error.OsvResultCountMismatch;

        var pending: std.ArrayList(Pending) = .empty;
        for (parsed.results, 0..) |res, i| {
            if (res.vulns) |vs| try vulns[i].appendSlice(arena, vs);
            if (res.next_page_token) |tok| try pending.append(arena, .{ .idx = i, .token = tok });
        }
        try followPagination(arena, io, options.base_url, queries, vulns, &pending);
    }

    var findings: std.ArrayList(types.Finding) = .empty;
    for (packages, vulns) |pkg, list| {
        if (list.items.len == 0) continue;
        const out = try arena.alloc(types.Vulnerability, list.items.len);
        for (list.items, out) |v, *o| o.* = try buildVulnerability(arena, v);
        try findings.append(arena, .{ .package = pkg, .vulns = out });
    }
    return findings.toOwnedSlice(arena);
}

/// Converts a `db/cvss.zig`/`db/format.zig`-flavoured severity class to
/// `types.Vulnerability`'s own (structurally identical, but distinct-type)
/// inline enum. Same explicit-switch shape as `db/match.zig`'s
/// `toVulnSeverity` (see that file's doc comment on why this is
/// duplicated rather than shared, given this task's match.zig/osv.zig-only
/// scope).
fn toVulnSeverity(c: db_format.SeverityClass) @FieldType(types.Vulnerability, "severity_class") {
    return switch (c) {
        .unknown => .unknown,
        .low => .low,
        .medium => .medium,
        .high => .high,
        .critical => .critical,
    };
}

/// Picks the primary identifier for an advisory — see `db/match.zig`'s
/// `pickPrimaryId` doc comment (same rule, same "duplicated on purpose for
/// this wave" note); `raw_id`/`raw_aliases` must already be `arena`-owned.
fn pickPrimaryId(arena: std.mem.Allocator, raw_id: []const u8, raw_aliases: []const []const u8) !struct {
    id: []const u8,
    aliases: []const []const u8,
} {
    if (std.mem.startsWith(u8, raw_id, "CVE-")) return .{ .id = raw_id, .aliases = raw_aliases };
    for (raw_aliases, 0..) |a, i| {
        if (!std.mem.startsWith(u8, a, "CVE-")) continue;
        const out = try arena.alloc([]const u8, raw_aliases.len);
        out[0] = raw_id;
        var w: usize = 1;
        for (raw_aliases, 0..) |a2, j| {
            if (j == i) continue;
            out[w] = a2;
            w += 1;
        }
        return .{ .id = a, .aliases = out[0..w] };
    }
    return .{ .id = raw_id, .aliases = raw_aliases };
}

/// Picks one CVSS vector to score out of OSV's `severity[]` array
/// (spec 006 clarification): CVSS v3 preferred over v4 when both are
/// present, mirroring `db/partition.zig`'s `pickCvss` build-time
/// precedence for the local-db path (design.md/wave 4), so the two paths
/// agree whenever an advisory carries both.
fn pickSeverityVector(list: []const SeverityEntry) ?[]const u8 {
    var v4: ?[]const u8 = null;
    for (list) |s| {
        if (s.score.len == 0) continue;
        if (std.mem.eql(u8, s.type, "CVSS_V3")) return s.score;
        if (v4 == null and std.mem.eql(u8, s.type, "CVSS_V4")) v4 = s.score;
    }
    return v4;
}

/// Maps OSV's `database_specific.severity` free-text string to a severity
/// bucket, `null` when it doesn't match a known value. Same case-
/// insensitive mapping `db/partition.zig`'s `pickCvss` uses for the
/// local-db path's own `database_specific.severity` fallback.
fn severityClassFromString(s: []const u8) ?@FieldType(types.Vulnerability, "severity_class") {
    if (std.ascii.eqlIgnoreCase(s, "low")) return .low;
    if (std.ascii.eqlIgnoreCase(s, "medium") or std.ascii.eqlIgnoreCase(s, "moderate")) return .medium;
    if (std.ascii.eqlIgnoreCase(s, "high")) return .high;
    if (std.ascii.eqlIgnoreCase(s, "critical")) return .critical;
    return null;
}

/// Builds one `types.Vulnerability` from a raw, already-`arena`-owned
/// `VulnRef` (spec 006 T004): CVSS score/vector from `severity[]` (via
/// `db/cvss.zig` — never re-implemented here), severity class preferring
/// `database_specific.severity` over the CVSS-derived class when both are
/// present (spec 006 clarification — the *opposite* precedence from wave
/// 4's `db/partition.zig`, which is a build-time decision on the local-db
/// path outside this file's/`db/match.zig`'s scope to change; see this
/// task's final report), and the CVE-preferred primary id.
///
/// `fixed_version` is always `null`: a known parity gap against the
/// local-db path, not a shortcut. OSV's online response carries a fix
/// only buried in `affected[].ranges[].events[].fixed`, which needs
/// exactly the interval-sweep-and-pick-the-lowest-fix logic
/// `db/partition.zig` already implements for the local-db build path
/// (`sweepRange`) — reimplementing that here, against a differently-
/// shaped JSON payload, for one field, would either duplicate that
/// algorithm or produce a shortcut that's wrong on any advisory with more
/// than one affected range. Documented here rather than guessed at,
/// per this task's instructions.
fn buildVulnerability(arena: std.mem.Allocator, v: VulnRef) !types.Vulnerability {
    var cvss_vector: []const u8 = "";
    var cvss_score: ?f32 = null;
    if (pickSeverityVector(v.severity)) |vec| {
        if (cvss.baseScore(vec)) |score| {
            cvss_vector = vec;
            cvss_score = @floatCast(score);
        } else |_| {
            // An unparsable vector (spec doesn't require rejecting the
            // whole finding over one bad string): leave score/vector
            // unset, same as "no CVSS data at all".
        }
    }

    var severity_class: @FieldType(types.Vulnerability, "severity_class") = .unknown;
    const distro_class: ?@FieldType(types.Vulnerability, "severity_class") = if (v.database_specific) |ds|
        (if (ds.severity) |sev| severityClassFromString(sev) else null)
    else
        null;
    if (distro_class) |c| {
        severity_class = c;
    } else if (cvss_score) |s| {
        severity_class = toVulnSeverity(cvss.severityClass(s));
    }

    const aliases = try arena.alloc([]const u8, v.aliases.len);
    @memcpy(aliases, v.aliases);
    const picked = try pickPrimaryId(arena, v.id, aliases);

    const references = try arena.alloc([]const u8, v.references.len);
    for (v.references, references) |r, *o| o.* = r.url;

    return .{
        .id = picked.id,
        .modified = v.modified,
        .aliases = picked.aliases,
        .severity_class = severity_class,
        .cvss_score = cvss_score,
        .cvss_vector = cvss_vector,
        .fixed_version = null,
        .summary = v.summary,
        .references = references,
    };
}

/// Deep-copies a `VulnRef` (including every nested slice/string) into
/// `arena`. Needed only for a pagination follow-up's result (`slot.vulns`
/// lives in that follow-up task's own arena, which is deinitialised right
/// after `followPagination`'s merge loop — design.md-style exclusive-slot
/// ownership, same reason `id`/`modified` were already deep-copied here
/// before this task). The very first page's results need no such copy:
/// they already live in `queryBatch`'s own `arena` straight out of
/// `parseFromSliceLeaky`.
fn dupeVulnRef(arena: std.mem.Allocator, v: VulnRef) !VulnRef {
    const severity = try arena.alloc(SeverityEntry, v.severity.len);
    for (v.severity, severity) |s, *o| o.* = .{
        .type = try arena.dupe(u8, s.type),
        .score = try arena.dupe(u8, s.score),
    };

    const database_specific: ?DatabaseSpecific = if (v.database_specific) |ds|
        .{ .severity = if (ds.severity) |sev| try arena.dupe(u8, sev) else null }
    else
        null;

    const references = try arena.alloc(Reference, v.references.len);
    for (v.references, references) |r, *o| o.* = .{ .url = try arena.dupe(u8, r.url) };

    const aliases = try arena.alloc([]const u8, v.aliases.len);
    for (v.aliases, aliases) |a, *o| o.* = try arena.dupe(u8, a);

    return .{
        .id = try arena.dupe(u8, v.id),
        .modified = try arena.dupe(u8, v.modified),
        .summary = try arena.dupe(u8, v.summary),
        .severity = severity,
        .database_specific = database_specific,
        .references = references,
        .aliases = aliases,
    };
}

/// Picks one package's OSV.dev ecosystem query string (spec 005 T014, see
/// `queryBatch`'s doc comment): an OS-family package uses the release-
/// qualified `os_release` ecosystem when one was detected; every other
/// package (every language ecosystem) always uses its own
/// `Ecosystem.osvName()`, regardless of whether an OS release was also
/// detected in the same image.
fn queryEcosystem(arena: std.mem.Allocator, pkg: types.Package, os_release: ?osrelease.OsRelease) ![]const u8 {
    if (os_release) |rel| {
        if (pkg.ecosystem.isOsFamily()) return rel.osvEcosystem(arena);
    }
    return pkg.ecosystem.osvName();
}

const Pending = struct {
    /// Index into `packages`/`queries`/`vulns`.
    idx: usize,
    token: []const u8,
};

/// One pagination follow-up's own slot: its own arena (per Principle II —
/// exclusive-slot concurrency, the same pattern `scanner.zig`'s `LayerSlot`
/// and `OsvSlot` use), so concurrent follow-up tasks never share mutable
/// state.
const PageSlot = struct {
    arena: std.heap.ArenaAllocator,
    vulns: []const VulnRef = &.{},
    next_page_token: ?[]const u8 = null,
    err: ?anyerror = null,
};

/// Spawns `function` concurrently when the Io implementation supports it,
/// falling back to plain async (which may run eagerly inline) otherwise.
/// Mirrors `scanner.zig`'s helper of the same name/shape.
fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Follows OSV pagination to completion for `pending`. Each round fans out
/// one concurrent follow-up request per still-paginating query (one
/// `page_token` each) via `Io.Group`, with a private arena per task, exactly
/// like `scanner.zig`'s `scanLayerTask`/`osvChunkTask` spawn+slot+merge
/// pattern. Merged vulnerabilities are appended to `vulns[idx]`; a follow-up
/// response that itself carries a `next_page_token` re-enters `pending` for
/// the next round. Returns once no query has a token left.
fn followPagination(
    arena: std.mem.Allocator,
    io: Io,
    base_url: []const u8,
    queries: []const Query,
    vulns: []std.ArrayList(VulnRef),
    pending: *std.ArrayList(Pending),
) !void {
    while (pending.items.len > 0) {
        const round = try arena.dupe(Pending, pending.items);
        pending.clearRetainingCapacity();

        const slots = try arena.alloc(PageSlot, round.len);
        for (slots) |*slot| slot.* = .{ .arena = .init(std.heap.smp_allocator) };
        defer for (slots) |*slot| slot.arena.deinit();

        var group: Io.Group = .init;
        for (round, slots) |p, *slot| {
            var query = queries[p.idx];
            query.page_token = p.token;
            spawn(&group, io, paginationTask, .{ io, base_url, query, slot });
        }
        try group.await(io);

        for (round, slots) |p, *slot| {
            if (slot.err) |err| return err;
            if (slot.vulns.len > 0) {
                const out = try arena.alloc(VulnRef, slot.vulns.len);
                for (slot.vulns, out) |v, *o| o.* = try dupeVulnRef(arena, v);
                try vulns[p.idx].appendSlice(arena, out);
            }
            if (slot.next_page_token) |tok| {
                try pending.append(arena, .{ .idx = p.idx, .token = try arena.dupe(u8, tok) });
            }
        }
    }
}

/// Concurrent task: fetch one more page for a single still-paginating query.
/// Writes only to `slot`.
fn paginationTask(io: Io, base_url: []const u8, query: Query, slot: *PageSlot) void {
    paginationTaskFallible(io, base_url, query, slot) catch |err| {
        slot.err = err;
    };
}

fn paginationTaskFallible(io: Io, base_url: []const u8, query: Query, slot: *PageSlot) !void {
    const gpa = slot.arena.allocator();

    const body = try std.json.Stringify.valueAlloc(gpa, Payload{ .queries = &.{query} }, .{
        .emit_null_optional_fields = false,
    });
    var response: Io.Writer.Allocating = .init(gpa);
    const status = try fetchWithRetry(gpa, io, base_url, body, &response);
    if (status != .ok) {
        std.log.err("OSV querybatch page request returned {d}: {s}", .{
            @intFromEnum(status),
            response.written(),
        });
        return error.OsvRequestFailed;
    }

    const parsed = try std.json.parseFromSliceLeaky(BatchResponse, gpa, response.written(), .{
        .ignore_unknown_fields = true,
    });
    if (parsed.results.len != 1) return error.OsvResultCountMismatch;
    slot.vulns = parsed.results[0].vulns orelse &.{};
    slot.next_page_token = parsed.results[0].next_page_token;
}

fn isRetryableStatus(status: std.http.Status) bool {
    return status == .too_many_requests or
        (@intFromEnum(status) >= 500 and @intFromEnum(status) < 600);
}

/// POSTs `body` as JSON to `url` (a fresh `std.http.Client` per attempt,
/// allocated from `gpa`), retrying up to `max_attempts` attempts total when
/// the response status is HTTP 429 or 5xx. Sleeps `200ms * 2^attempt` plus
/// up to ±25% random jitter between attempts, via `io`'s clock/sleep
/// capability (`Io.Clock.Duration.sleep`) — this codebase's `std.Io` idiom
/// for timing, not a direct OS sleep. Non-retryable statuses (any 4xx other
/// than 429) are returned immediately without retrying; callers are
/// responsible for treating a non-`.ok` status as fatal. Exhausting all
/// `max_attempts` on a retryable status returns `error.OsvRequestFailed`.
///
/// `response` is cleared before each attempt and holds the last attempt's
/// body when this returns.
fn fetchWithRetry(
    gpa: std.mem.Allocator,
    io: Io,
    url: []const u8,
    body: []const u8,
    response: *Io.Writer.Allocating,
) !std.http.Status {
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        response.clearRetainingCapacity();

        var client: std.http.Client = .{ .allocator = gpa, .io = io };
        defer client.deinit();
        const result = try client.fetch(.{
            .location = .{ .url = url },
            .method = .POST,
            .payload = body,
            .headers = .{ .content_type = .{ .override = "application/json" } },
            .response_writer = &response.writer,
        });
        if (!isRetryableStatus(result.status)) return result.status;

        if (attempt + 1 >= max_attempts) {
            // Logged at `.warn`, not `.err`: this failure is also returned
            // as `error.OsvRequestFailed`, so the caller (which decides
            // whether it's fatal — see `queryBatch`'s doc comment) is the
            // one that should log it at `.err` severity if it treats it as
            // fatal, rather than this helper logging it twice.
            std.log.warn("OSV querybatch failed after {d} attempts, last status {d}: {s}", .{
                max_attempts,
                @intFromEnum(result.status),
                response.written(),
            });
            return error.OsvRequestFailed;
        }

        std.log.warn("OSV querybatch returned {d}, retrying (attempt {d}/{d})", .{
            @intFromEnum(result.status),
            attempt + 2,
            max_attempts,
        });
        try backoffDelay(io, attempt).sleep(io);
    }
}

/// `200ms * 2^attempt`, plus up to ±25% random jitter, as an `Io.Clock`
/// duration ready to `.sleep(io)`.
fn backoffDelay(io: Io, attempt: usize) Io.Clock.Duration {
    const shift: u6 = @intCast(attempt);
    const base_ns: i64 = (@as(i64, base_backoff_ms) * std.time.ns_per_ms) << shift;

    // Seed from the Io-provided clock (this codebase has no other source of
    // entropy/time — see research.md §7) mixed with the attempt number and
    // thread id, so concurrent retries on different tasks don't line up.
    const ts = Io.Clock.awake.now(io);
    const seed: u64 = @as(u64, @truncate(@as(u128, @bitCast(@as(i128, ts.nanoseconds))))) ^
        (@as(u64, attempt) *% 0x9E3779B97F4A7C15) ^
        @as(u64, std.Thread.getCurrentId());
    var prng = std.Random.DefaultPrng.init(seed);
    const jitter_max = @divTrunc(base_ns, 4);
    const jitter = prng.random().intRangeAtMost(i64, -jitter_max, jitter_max);

    return .{ .raw = .fromNanoseconds(@as(i96, base_ns + jitter)), .clock = .awake };
}

const testing = std.testing;
const net = Io.net;

/// A single scripted HTTP response for the test loopback server below.
const TestResponse = struct {
    status: std.http.Status,
    body: []const u8,
};

const ServerSlot = struct {
    err: ?anyerror = null,
};

/// Test-only loopback HTTP server: serves exactly `responses.len` requests,
/// one accepted connection per scripted response, then returns. Used so
/// `queryBatch`'s pagination/retry tests never reach the real network
/// (Constitution Principle IV).
fn serveScriptedResponses(io: Io, server: *net.Server, responses: []const TestResponse, slot: *ServerSlot) void {
    for (responses) |resp| {
        serveOne(io, server, resp) catch |err| {
            slot.err = err;
            return;
        };
    }
}

fn serveOne(io: Io, server: *net.Server, resp: TestResponse) !void {
    var stream = try server.accept(io);
    defer stream.close(io);

    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);

    var request = try http_server.receiveHead();
    try request.respond(resp.body, .{
        .status = resp.status,
        .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
    });
}

/// A loopback listener bound to an ephemeral port, with
/// `serveScriptedResponses` already spawned against it via `group`.
///
/// `threaded`/`io` are deliberately *not* part of this struct: `Io.Threaded`
/// captures its own address in the `Io` value returned by `.io()`, so it
/// must stay pinned at the call site's address for as long as `io` (or
/// anything derived from it) is used — a test creates its own `var
/// threaded: Io.Threaded` and passes `io` in here, rather than this helper
/// owning (and thus potentially relocating, by being returned by value)
/// the `Threaded` instance itself.
const TestServer = struct {
    server: net.Server,
    group: Io.Group,
    slot: ServerSlot,
    base_url: []const u8,

    /// Binds a loopback listener and spawns `serveScriptedResponses`
    /// against it, ready for a `queryBatch` call to point at `base_url`.
    fn start(arena: std.mem.Allocator, io: Io) !TestServer {
        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        const base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}/v1/querybatch", .{
            server.socket.address.getPort(),
        });
        return .{ .server = server, .group = .init, .slot = .{}, .base_url = base_url };
    }

    /// Spawns the scripted server task. Must be called after `self` has
    /// reached its final address (i.e. not on a value about to be
    /// returned/copied), since `group`/`slot` are passed to the task by
    /// pointer.
    fn serve(self: *TestServer, io: Io, responses: []const TestResponse) void {
        spawn(&self.group, io, serveScriptedResponses, .{ io, &self.server, responses, &self.slot });
    }

    /// Waits for the scripted server to finish, then tears everything down.
    /// Called after the `queryBatch` call under test has returned.
    fn finish(self: *TestServer, io: Io) !void {
        try self.group.await(io);
        self.server.deinit(io);
        if (self.slot.err) |err| return err;
    }
};

test "queryEcosystem uses the release-qualified OS ecosystem only for OS-family packages" {
    const arena = testing.allocator;
    const rel: osrelease.OsRelease = .{ .family = "alpine", .version_id = "3.20", .pretty_name = "", .id_like = "" };

    // OS-family package + a detected release: release-qualified.
    {
        const eco = try queryEcosystem(arena, .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine }, rel);
        defer arena.free(eco);
        try testing.expectEqualStrings("Alpine:v3.20", eco);
    }

    // Language-ecosystem package on the very same (OS-release-bearing)
    // image must NOT be sent under the OS's ecosystem string — this is the
    // bug spec 005 T014 fixes: before, any package on an image with a
    // detected OS release was queried as if it were an OS package.
    {
        const eco = try queryEcosystem(arena, .{ .name = "lodash", .version = "4.17.21", .ecosystem = .npm }, rel);
        try testing.expectEqualStrings("npm", eco);
    }
    {
        const eco = try queryEcosystem(arena, .{ .name = "django", .version = "4.2.11", .ecosystem = .pypi }, rel);
        try testing.expectEqualStrings("PyPI", eco);
    }

    // No release detected at all: every package falls back to its own
    // generic ecosystem name, OS or not.
    {
        const eco = try queryEcosystem(arena, .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine }, null);
        try testing.expectEqualStrings("Alpine", eco);
    }
}

test "queryBatch follows pagination to completion" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Fixtures mirror testdata/osv/page1.json and testdata/osv/page2.json.
    const page1 =
        \\{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","modified":"2024-01-01T00:00:00Z"}],"next_page_token":"TOKEN1"}]}
    ;
    const page2 =
        \\{"results":[{"vulns":[{"id":"GHSA-dddd-eeee-ffff","modified":"2024-02-01T00:00:00Z"}]}]}
    ;
    const responses = [_]TestResponse{
        .{ .status = .ok, .body = page1 },
        .{ .status = .ok, .body = page2 },
    };

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{
        .{ .name = "libfoo", .version = "1.0.0", .ecosystem = .alpine },
    };
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });

    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqualStrings("libfoo", findings[0].package.name);
    try testing.expectEqual(@as(usize, 2), findings[0].vulns.len);
    try testing.expectEqualStrings("GHSA-aaaa-bbbb-cccc", findings[0].vulns[0].id);
    try testing.expectEqualStrings("GHSA-dddd-eeee-ffff", findings[0].vulns[1].id);
}

test "queryBatch retries on 429 then succeeds" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const responses = [_]TestResponse{
        .{ .status = .too_many_requests, .body = "" },
        .{ .status = .too_many_requests, .body = "" },
        .{ .status = .ok, .body = "{\"results\":[{}]}" },
    };

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{
        .{ .name = "libbar", .version = "2.0.0", .ecosystem = .debian },
    };
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });

    try srv.finish(io);

    try testing.expectEqual(@as(usize, 0), findings.len);
}

test "queryBatch fails after exhausting retries" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const responses = [_]TestResponse{
        .{ .status = .too_many_requests, .body = "" },
        .{ .status = .too_many_requests, .body = "" },
        .{ .status = .too_many_requests, .body = "" },
    };

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{
        .{ .name = "libbaz", .version = "3.0.0", .ecosystem = .rpm },
    };
    try testing.expectError(
        error.OsvRequestFailed,
        queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url }),
    );

    try srv.finish(io);
}

test "queryBatch (spec 006 T004/T005): database_specific.severity wins over a co-present CVSS-derived class, and a CVE alias is promoted to primary id" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H scores 9.8 (critical) on
    // its own — `database_specific.severity: "MEDIUM"` must still win.
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-xxxx-yyyy-zzzz",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "summary":"test advisory",
        \\  "aliases":["CVE-2024-9999"],
        \\  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        \\  "database_specific":{"severity":"MEDIUM"},
        \\  "references":[{"url":"https://example.com/advisory"},{"url":"https://example.com/patch"}]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{.{ .name = "libqux", .version = "1.0.0", .ecosystem = .npm }};
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    const v = findings[0].vulns[0];

    try testing.expectEqualStrings("CVE-2024-9999", v.id);
    try testing.expectEqual(@as(usize, 1), v.aliases.len);
    try testing.expectEqualStrings("GHSA-xxxx-yyyy-zzzz", v.aliases[0]);
    try testing.expectEqualStrings("test advisory", v.summary);

    // database_specific wins the *class*, but the CVSS vector/score are
    // still surfaced (spec 006's Vulnerability shape keeps both).
    try testing.expectEqual(@as(@TypeOf(v.severity_class), .medium), v.severity_class);
    try testing.expect(v.cvss_score != null);
    try testing.expectApproxEqAbs(@as(f32, 9.8), v.cvss_score.?, 0.001);
    try testing.expectEqualStrings("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", v.cvss_vector);

    try testing.expectEqual(@as(usize, 2), v.references.len);
    try testing.expectEqualStrings("https://example.com/advisory", v.references[0]);
    try testing.expectEqualStrings("https://example.com/patch", v.references[1]);

    // Known parity gap (this task's final report): the online path never
    // fills `fixed_version` (see `buildVulnerability`'s doc comment).
    try testing.expect(v.fixed_version == null);
}

test "queryBatch: severity/database_specific/references/aliases survive a paginated follow-up page's arena being freed" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Page 1 has no severity data at all (CVSS-less, database_specific-less
    // GHSA-only finding); page 2 (the paginated follow-up, parsed into a
    // per-task arena `followPagination` frees right after merging) is the
    // one that actually carries every spec 006 field, so this test only
    // passes if `dupeVulnRef` deep-copies all of them into the outer arena
    // before that per-task arena is torn down.
    const page1 =
        \\{"results":[{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc","modified":"2024-01-01T00:00:00Z"}],"next_page_token":"TOKEN1"}]}
    ;
    const page2 =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-dddd-eeee-ffff",
        \\  "modified":"2024-02-01T00:00:00Z",
        \\  "summary":"page 2 advisory",
        \\  "aliases":["CVE-2024-1234"],
        \\  "severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}],
        \\  "database_specific":{"severity":"LOW"},
        \\  "references":[{"url":"https://example.com/p2"}]
        \\}]}]}
    ;
    const responses = [_]TestResponse{
        .{ .status = .ok, .body = page1 },
        .{ .status = .ok, .body = page2 },
    };

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{.{ .name = "libfoo", .version = "1.0.0", .ecosystem = .alpine }};
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 2), findings[0].vulns.len);
    const v = findings[0].vulns[1];

    try testing.expectEqualStrings("CVE-2024-1234", v.id);
    try testing.expectEqual(@as(usize, 1), v.aliases.len);
    try testing.expectEqualStrings("GHSA-dddd-eeee-ffff", v.aliases[0]);
    try testing.expectEqualStrings("page 2 advisory", v.summary);
    try testing.expectEqual(@as(@TypeOf(v.severity_class), .low), v.severity_class);
    try testing.expectEqualStrings("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", v.cvss_vector);
    try testing.expectEqual(@as(usize, 1), v.references.len);
    try testing.expectEqualStrings("https://example.com/p2", v.references[0]);
}
