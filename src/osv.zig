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
const db_partition = @import("db/partition.zig");
const scheme_mod = @import("db/version/scheme.zig");
const policy = @import("policy.zig");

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

/// One `affected[].ranges[].events[]` entry (T018): `introduced` opens an
/// interval, `fixed`/`last_affected`/`limit` closes it — design.md §6.1's
/// event shape, requested here from OSV's online response for the first
/// time (previously `VulnRef` didn't ask for `affected[]` at all, so
/// `fixed_version` had nothing to compute from).
const RangeEvent = struct {
    introduced: ?[]const u8 = null,
    fixed: ?[]const u8 = null,
    last_affected: ?[]const u8 = null,
    limit: ?[]const u8 = null,
};

/// One `affected[].ranges[]` entry: `type` is `"ECOSYSTEM"`, `"SEMVER"` or
/// `"GIT"` (GIT ranges carry no version ordering swivy can compare against and
/// are skipped, same as `db/partition.zig`'s `dropped_git_ranges`).
const AffectedRange = struct {
    type: []const u8 = "",
    events: []const RangeEvent = &.{},
};

const AffectedPackage = struct {
    ecosystem: []const u8 = "",
    name: []const u8 = "",
};

/// One `affected[]` entry. A single advisory can affect several packages
/// (sometimes across several ecosystems); `fixedVersionForAffected` below
/// filters down to the entries that actually describe the package/
/// ecosystem this finding is for.
const Affected = struct {
    package: AffectedPackage = .{},
    ranges: []const AffectedRange = &.{},
};

const VulnRef = struct {
    id: []const u8 = "",
    modified: []const u8 = "",
    summary: []const u8 = "",
    severity: []const SeverityEntry = &.{},
    database_specific: ?DatabaseSpecific = null,
    references: []const Reference = &.{},
    aliases: []const []const u8 = &.{},
    affected: []const Affected = &.{},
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
    for (packages, vulns, queries) |pkg, list, q| {
        if (list.items.len == 0) continue;
        const out = try arena.alloc(types.Vulnerability, list.items.len);
        for (list.items, out) |v, *o| o.* = try buildVulnerability(arena, v, pkg.name, q.package.ecosystem, pkg.version);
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
/// `fixed_version` (spec 006 T018) comes from `fixedVersionForAffected`,
/// which sweeps `v.affected[].ranges[].events[]` for the entries that
/// describe `pkg_name`/`query_ecosystem` and evaluates them against
/// `version` — see that function's doc comment for the algorithm and its
/// deliberate divergences from `db/partition.zig`'s build-time
/// `sweepRange`.
fn buildVulnerability(
    arena: std.mem.Allocator,
    v: VulnRef,
    pkg_name: []const u8,
    query_ecosystem: []const u8,
    version: []const u8,
) !types.Vulnerability {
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

    const fixed_version = try fixedVersionForAffected(arena, v.affected, pkg_name, query_ecosystem, version);

    return .{
        .id = picked.id,
        .modified = v.modified,
        .aliases = picked.aliases,
        .severity_class = severity_class,
        .cvss_score = cvss_score,
        .cvss_vector = cvss_vector,
        .fixed_version = fixed_version,
        .summary = v.summary,
        .references = references,
    };
}

// ---------------------------------------------------------------------
// spec 006 T018: fixed_version on the online path
// ---------------------------------------------------------------------
//
// `db/partition.zig` already implements design.md §6.1's interval sweep
// (`sweepRange`/`flattenEvents`/`stableSortEvents`) for the local-db build
// path, against `OsvRange`/`OsvEvent` structs it parses from the same OSV
// advisory JSON shape. The functions below are a deliberate *duplicate* of
// that algorithm, not a shared call into `db/partition.zig`, for two
// reasons:
//
//  1. Concurrency: another agent is fixing an unrelated bug in
//     `db/partition.zig` at the same time as this task, in the same
//     review wave. This task was explicitly scoped to avoid touching that
//     file's logic at all (not even a call-site change to route through a
//     new shared helper), to give that concurrent edit zero surface to
//     conflict with.
//  2. Shape mismatch even if it weren't for (1): `db/partition.zig`'s
//     `sweepRange` builds `Row`s carrying *order-preserving encoded keys*
//     (`scheme_mod.encode`) for on-disk shard storage — that's the whole
//     point of the local-db build path. This online path never persists
//     anything; it only needs a yes/no "does this interval contain
//     `version`" answer, which is answered directly with the scheme's
//     native `compare` (exactly what `db/match.zig`'s own raw-fallback
//     path already does for un-encodable bounds). Sharing `sweepRange`
//     itself would mean either forcing this path through the encode step
//     for no reason, or splitting `sweepRange` into an encode-free core
//     anyway — at which point the "shared" function is this one.
//
// What *is* reused, not duplicated: `db/partition.zig`'s
// `nativeSchemeForBase` (design.md §6.1's ecosystem→scheme table) is a
// pure, already-`pub`, already-exported function with no build-time-only
// dependency — reimplementing that table here would be the kind of
// "shortcut that's wrong on any advisory this table doesn't cover
// identically" this task's original doc comment warned against, not a
// legitimate duplication. It's called directly below.

/// True when an `affected[].package.ecosystem` string belongs to the
/// ecosystem a package was queried under: the same string, or that string
/// followed by `:` and a channel/stream suffix — the relation
/// `db/reader.zig`'s `resolveEcosystemPrefix` implements for the local
/// database (spec 007 T005). RHEL is the case: the query is
/// `Red Hat:enterprise_linux:9` and OSV's entries read
/// `Red Hat:enterprise_linux:9::baseos`, `::appstream`, ...; `Debian:12`
/// against `Debian:12` is the ordinary exact case.
fn ecosystemMatchesQuery(affected_ecosystem: []const u8, query_ecosystem: []const u8) bool {
    if (std.mem.eql(u8, affected_ecosystem, query_ecosystem)) return true;
    return affected_ecosystem.len > query_ecosystem.len + 1 and
        std.mem.startsWith(u8, affected_ecosystem, query_ecosystem) and
        affected_ecosystem[query_ecosystem.len] == ':';
}

test ecosystemMatchesQuery {
    try testing.expect(ecosystemMatchesQuery("Debian:12", "Debian:12"));
    try testing.expect(ecosystemMatchesQuery("Red Hat:enterprise_linux:9::baseos", "Red Hat:enterprise_linux:9"));
    try testing.expect(ecosystemMatchesQuery("Red Hat:enterprise_linux:9::appstream", "Red Hat:enterprise_linux:9"));
    try testing.expect(!ecosystemMatchesQuery("Red Hat:rhel_eus:9.4::baseos", "Red Hat:enterprise_linux:9"));
    try testing.expect(!ecosystemMatchesQuery("Red Hat:enterprise_linux:9", "Red Hat:enterprise_linux:9::baseos"));
    try testing.expect(!ecosystemMatchesQuery("Debian:12", "Debian:1"));
    // A bare base query (no OS release detected) accepts every release of
    // that base — the same "match every run" rule the local-db path applies
    // to a bare base name.
    try testing.expect(ecosystemMatchesQuery("Debian:12", "Debian"));
}

/// Determines `Vulnerability.fixed_version` for one package from OSV's raw
/// `affected[]` entries.
///
/// Considers only `affected[]` entries whose `package.ecosystem` belongs to
/// `query_ecosystem` (`ecosystemMatchesQuery`: the same string this package
/// was queried under — release-qualified for OS families, e.g.
/// `"Alpine:v3.20"`, or generic when no OS release was detected — or a
/// channel-suffixed form of it) and whose `package.name`
/// matches `pkg_name` case-insensitively (OSV normalises some ecosystems'
/// names, e.g. PyPI's PEP 503 casefold); every other `affected[]` entry
/// describes a different package, or the same package under a different
/// (e.g. differently-release-qualified) ecosystem string the same
/// advisory also affects, and is irrelevant to this finding.
///
/// Within those entries, sweeps every `ranges[]` block into open/closed
/// intervals (design.md §6.1: `introduced` opens, the next
/// `fixed`/`last_affected`/`limit` closes it, a trailing unclosed
/// `introduced` is open-above) and evaluates each interval against
/// `version`. A `.fixed`/`.limit`-closed interval that contains `version`
/// contributes its closing value as a candidate fix; a `.last_affected`-
/// closed or open-above containing interval contributes none — exactly
/// `db/match.zig`'s own `RangeRow.kind` handling (only `.fixed`/`.limit`
/// ever populate `fixed_version`; see that file's `matchOnePackage`).
///
/// When more than one interval contains `version` — an advisory with more
/// than one disjoint affected range, or more than one matching
/// `affected[]` entry, both allowed by the schema though rare in
/// practice — the *smallest* candidate fix wins, matching
/// `types.Vulnerability.fixed_version`'s own doc comment ("the smallest
/// fixed version above the installed version, across all affected
/// ranges"). Comparing candidates that came from intervals of *different*
/// schemes (only possible when one `ranges[]` block is `SEMVER`-typed and
/// another is the base ecosystem's differently-schemed native type within
/// the same advisory) has no well-defined single comparator to rank them
/// with; documented simplification, same spirit as this codebase's other
/// "documented gap, not a shortcut" notes: the first such candidate found
/// (JSON array order) wins rather than guessing which scheme should take
/// precedence.
fn fixedVersionForAffected(
    sa: std.mem.Allocator,
    affected: []const Affected,
    pkg_name: []const u8,
    query_ecosystem: []const u8,
    version: []const u8,
) !?[]const u8 {
    var best: ?[]const u8 = null;
    var best_scheme: scheme_mod.Scheme = .none;

    for (affected) |aff| {
        if (!ecosystemMatchesQuery(aff.package.ecosystem, query_ecosystem)) continue;
        if (!std.ascii.eqlIgnoreCase(aff.package.name, pkg_name)) continue;

        const base_eco = baseEcoOf(aff.package.ecosystem);
        for (aff.ranges) |range| {
            // GIT ranges carry commit hashes, not orderable versions — no
            // scheme can compare them, same as `db/partition.zig`'s
            // `dropped_git_ranges`.
            if (std.mem.eql(u8, range.type, "GIT")) continue;

            const scheme: scheme_mod.Scheme = if (std.mem.eql(u8, range.type, "SEMVER"))
                .semver
            else
                db_partition.nativeSchemeForBase(base_eco);
            // §6.1: a base ecosystem with no native ordering (e.g. NuGet)
            // and an `ECOSYSTEM`-typed range carries no comparable bound —
            // same as the local-db path, which stores no RANGE row for it.
            if (scheme == .none) continue;

            const candidate = try sweepFixedCandidate(sa, scheme, range.events, version) orelse continue;
            if (best) |b| {
                if (best_scheme == scheme and scheme_mod.compare(scheme, candidate, b) == .lt) {
                    best = candidate;
                }
                // Else: either the same scheme but not smaller, or a
                // different scheme than the current best — see the
                // "documented simplification" above.
            } else {
                best = candidate;
                best_scheme = scheme;
            }
        }
    }
    return best;
}

fn baseEcoOf(eco_string: []const u8) []const u8 {
    const i = std.mem.indexOfScalar(u8, eco_string, ':') orelse return eco_string;
    return eco_string[0..i];
}

const RangeEventKind = enum { introduced, fixed, last_affected, limit };
const FlatRangeEvent = struct { kind: RangeEventKind, value: []const u8 };

fn flattenRangeEvents(sa: std.mem.Allocator, raw: []const RangeEvent) ![]FlatRangeEvent {
    var out: std.ArrayList(FlatRangeEvent) = .empty;
    for (raw) |e| {
        if (e.introduced) |v| try out.append(sa, .{ .kind = .introduced, .value = v });
        if (e.fixed) |v| try out.append(sa, .{ .kind = .fixed, .value = v });
        if (e.last_affected) |v| try out.append(sa, .{ .kind = .last_affected, .value = v });
        if (e.limit) |v| try out.append(sa, .{ .kind = .limit, .value = v });
    }
    return out.toOwnedSlice(sa);
}

/// Stable insertion sort by the scheme's native `compare` — same shape and
/// same rationale as `db/partition.zig`'s `stableSortEvents` (event counts
/// per range are tiny, and stability preserves OSV's already-mostly-sorted
/// file order on ties).
fn stableSortRangeEvents(scheme: scheme_mod.Scheme, events: []FlatRangeEvent) void {
    var i: usize = 1;
    while (i < events.len) : (i += 1) {
        const key = events[i];
        var j = i;
        while (j > 0 and scheme_mod.compare(scheme, events[j - 1].value, key.value) == .gt) : (j -= 1) {
            events[j] = events[j - 1];
        }
        events[j] = key;
    }
}

/// Sweeps one `ranges[].events[]` block (design.md §6.1) and returns the
/// closing `fixed`/`limit` value of the interval that contains `version`,
/// or `null` when `version` isn't covered by a `.fixed`/`.limit`-closed
/// interval at all (unaffected entirely, covered only by a
/// `.last_affected`-closed interval, or covered by a trailing open-above
/// interval).
fn sweepFixedCandidate(
    sa: std.mem.Allocator,
    scheme: scheme_mod.Scheme,
    raw_events: []const RangeEvent,
    version: []const u8,
) !?[]const u8 {
    const events = try flattenRangeEvents(sa, raw_events);
    stableSortRangeEvents(scheme, events);

    var pending: std.ArrayList([]const u8) = .empty;
    defer pending.deinit(sa);

    for (events) |ev| {
        switch (ev.kind) {
            .introduced => try pending.append(sa, ev.value),
            .fixed, .last_affected, .limit => {
                if (pending.items.len == 0) {
                    if (intervalContainsVersion(scheme, null, ev.kind, ev.value, version) and
                        (ev.kind == .fixed or ev.kind == .limit)) return ev.value;
                } else {
                    for (pending.items) |lo| {
                        if (intervalContainsVersion(scheme, lo, ev.kind, ev.value, version) and
                            (ev.kind == .fixed or ev.kind == .limit)) return ev.value;
                    }
                }
                pending.clearRetainingCapacity();
            },
        }
    }
    // Trailing unclosed `introduced`(s): open-above, never a candidate fix
    // — design.md §6.1's `.open` kind, which `db/match.zig` never sets
    // `fixed_version` from either.
    return null;
}

/// True when `version` falls within `[lo, hi)`/`[lo, hi]` depending on
/// `kind` (`.fixed`/`.limit` exclusive of `hi`, `.last_affected` inclusive
/// — design.md §6.1/`db/match.zig`'s own `kind` switch), `lo == null` or
/// `"0"` meaning unbounded below.
fn intervalContainsVersion(
    scheme: scheme_mod.Scheme,
    lo: ?[]const u8,
    kind: RangeEventKind,
    hi: []const u8,
    version: []const u8,
) bool {
    const lo_unbounded = lo == null or std.mem.eql(u8, lo.?, "0");
    if (!lo_unbounded and scheme_mod.compare(scheme, version, lo.?) == .lt) return false;
    return switch (kind) {
        .fixed, .limit => scheme_mod.compare(scheme, version, hi) == .lt,
        .last_affected => scheme_mod.compare(scheme, version, hi) != .gt,
        .introduced => unreachable,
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

    const affected = try arena.alloc(Affected, v.affected.len);
    for (v.affected, affected) |aff, *ao| {
        const ranges = try arena.alloc(AffectedRange, aff.ranges.len);
        for (aff.ranges, ranges) |r, *ro| {
            const events = try arena.alloc(RangeEvent, r.events.len);
            for (r.events, events) |e, *eo| eo.* = .{
                .introduced = if (e.introduced) |x| try arena.dupe(u8, x) else null,
                .fixed = if (e.fixed) |x| try arena.dupe(u8, x) else null,
                .last_affected = if (e.last_affected) |x| try arena.dupe(u8, x) else null,
                .limit = if (e.limit) |x| try arena.dupe(u8, x) else null,
            };
            ro.* = .{ .type = try arena.dupe(u8, r.type), .events = events };
        }
        ao.* = .{
            .package = .{
                .ecosystem = try arena.dupe(u8, aff.package.ecosystem),
                .name = try arena.dupe(u8, aff.package.name),
            },
            .ranges = ranges,
        };
    }

    return .{
        .id = try arena.dupe(u8, v.id),
        .modified = try arena.dupe(u8, v.modified),
        .summary = try arena.dupe(u8, v.summary),
        .severity = severity,
        .database_specific = database_specific,
        .references = references,
        .aliases = aliases,
        .affected = affected,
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

    // This fixture carries no `affected[]` at all, so there is nothing for
    // `fixedVersionForAffected` to match against — `null` here just means
    // "no range data", not the (now fixed) T018 parity gap. See the
    // `fixed_version` tests below for the populated cases.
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

test "queryBatch (spec 006 T018): a single fixed-closed range yields fixed_version" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // [0, 2.5.0) fixed at 2.5.0; the queried version 2.2.0 is inside it.
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-t018-fix1-0001",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"npm","name":"libfoo"},
        \\    "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.5.0"}]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{.{ .name = "libfoo", .version = "2.2.0", .ecosystem = .npm }};
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    const v = findings[0].vulns[0];
    try testing.expect(v.fixed_version != null);
    try testing.expectEqualStrings("2.5.0", v.fixed_version.?);
}

test "queryBatch (spec 006 T018): a last_affected-only range yields no fixed_version" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // [0, 2.9.0] last_affected — never fixed; the queried version 2.2.0 is
    // inside it, but `last_affected` must never populate `fixed_version`
    // (design.md §6.1 / `db/match.zig`'s own `RangeRow.kind` handling).
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-t018-lafx-0002",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"npm","name":"libfoo"},
        \\    "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"2.9.0"}]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{.{ .name = "libfoo", .version = "2.2.0", .ecosystem = .npm }};
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    try testing.expect(findings[0].vulns[0].fixed_version == null);
}

test "queryBatch (spec 006 T018): multiple disjoint ranges pick the fix for the installed version's own interval, not the first range" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Two disjoint vulnerable spans on the same advisory: [0, 1.0.0) fixed
    // at 1.0.0, and [2.0.0, 3.0.0) fixed at 3.0.0. A naive "grab the first
    // range's fixed event" implementation would answer "1.0.0" for every
    // match; the queried version (2.5.0) is only inside the *second*
    // interval, so the correct answer is "3.0.0".
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-t018-mult-0003",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"npm","name":"libfoo"},
        \\    "ranges":[{"type":"SEMVER","events":[
        \\      {"introduced":"0"},{"fixed":"1.0.0"},
        \\      {"introduced":"2.0.0"},{"fixed":"3.0.0"}
        \\    ]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{.{ .name = "libfoo", .version = "2.5.0", .ecosystem = .npm }};
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    const v = findings[0].vulns[0];
    try testing.expect(v.fixed_version != null);
    try testing.expectEqualStrings("3.0.0", v.fixed_version.?);

    // And a version inside the *first* interval must get *its* fix, not
    // the second interval's.
    const packages2 = [_]types.Package{.{ .name = "libfoo", .version = "0.5.0", .ecosystem = .npm }};
    const responses2 = [_]TestResponse{.{ .status = .ok, .body = body }};
    var srv2 = try TestServer.start(arena, io);
    srv2.serve(io, &responses2);
    const findings2 = try queryBatch(arena, io, &packages2, null, .{ .base_url = srv2.base_url });
    try srv2.finish(io);
    try testing.expectEqualStrings("1.0.0", findings2[0].vulns[0].fixed_version.?);
}

test "queryBatch (spec 006 T018 report check): --ignore-unfixed no longer drops every online-path finding unconditionally" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Two packages: one advisory with a real fix covering the installed
    // version (must survive --ignore-unfixed), one advisory that's only
    // ever closed by `last_affected` (must still be dropped by
    // --ignore-unfixed, same as before this task — the fix is that a real
    // fix is no longer silently thrown away, not that everything is now
    // kept unconditionally).
    const body =
        \\{"results":[
        \\  {"vulns":[{
        \\    "id":"GHSA-t018-pol1-0001",
        \\    "modified":"2024-01-01T00:00:00Z",
        \\    "affected":[{
        \\      "package":{"ecosystem":"npm","name":"libfixed"},
        \\      "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]
        \\    }]
        \\  }]},
        \\  {"vulns":[{
        \\    "id":"GHSA-t018-pol2-0002",
        \\    "modified":"2024-01-01T00:00:00Z",
        \\    "affected":[{
        \\      "package":{"ecosystem":"npm","name":"libunfixed"},
        \\      "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"9.9.9"}]}]
        \\    }]
        \\  }]}
        \\]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const packages = [_]types.Package{
        .{ .name = "libfixed", .version = "1.0.0", .ecosystem = .npm },
        .{ .name = "libunfixed", .version = "1.0.0", .ecosystem = .npm },
    };
    const findings = try queryBatch(arena, io, &packages, null, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 2), findings.len);

    // Before T018, both `fixed_version`s were unconditionally `null`, so
    // `filterIgnoreUnfixed` dropped both findings. Now only the genuinely
    // unfixed one is dropped.
    const kept = try policy.filterIgnoreUnfixed(arena, findings);
    try testing.expectEqual(@as(usize, 1), kept.len);
    try testing.expectEqualStrings("libfixed", kept[0].package.name);
    try testing.expectEqualStrings("2.0.0", kept[0].vulns[0].fixed_version.?);
}

// ---------------------------------------------------------------------
// spec 006 T018 review spot checks: every test above uses a SEMVER-typed
// range (ecosystem "npm"), so none of them ever exercises
// `fixedVersionForAffected`'s other branch — an `ECOSYSTEM`-typed range
// dispatched through `db_partition.nativeSchemeForBase` to the dpkg/rpm/
// apk comparators (`os_release`-qualified ecosystems, e.g. "Debian:12").
// The three tests below close that gap with hand-verified, scheme-specific
// cases chosen so a wrong scheme dispatch or a naive (non-epoch-aware,
// non-pre-release-aware) comparison would make them fail.
// ---------------------------------------------------------------------

test "queryBatch (spec 006 T018 spot check): dpkg ECOSYSTEM range obeys epoch precedence over upstream/revision" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // dpkg's epoch always outranks upstream/revision (db/version/dpkg.zig's
    // `compare`): installed "5.0-1" (implicit epoch 0) is *smaller* than
    // the fix "1:0.1-1" (epoch 1) even though "5.0" dwarfs "0.1"
    // upstream-wise. A wrong scheme dispatch (e.g. falling through to raw
    // byte/semver comparison) or a comparator that ignored the epoch would
    // wrongly conclude this installed version is already past the fix.
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"DSA-t018-dpkg-0001",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"Debian:12","name":"libfoo"},
        \\    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:0.1-1"}]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const rel: osrelease.OsRelease = .{ .family = "debian", .version_id = "12", .pretty_name = "", .id_like = "" };
    const packages = [_]types.Package{.{ .name = "libfoo", .version = "5.0-1", .ecosystem = .debian }};
    const findings = try queryBatch(arena, io, &packages, rel, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    try testing.expectEqualStrings("1:0.1-1", findings[0].vulns[0].fixed_version.?);
}

test "queryBatch (spec 006 T018 spot check): rpm ECOSYSTEM range obeys epoch precedence over version/release" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Same property as the dpkg case above, independently implemented in
    // db/version/rpm.zig: installed "99.0-1" (implicit epoch 0) is smaller
    // than the fix "1:1.0-1" (epoch 1) despite 99.0 dwarfing 1.0 in the
    // version field.
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"RHSA-t018-rpm-0001",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"pkgfoo"},
        \\    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:1.0-1"}]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const rel: osrelease.OsRelease = .{ .family = "rhel", .version_id = "9", .pretty_name = "", .id_like = "" };
    const packages = [_]types.Package{.{ .name = "pkgfoo", .version = "99.0-1", .ecosystem = .rpm }};
    const findings = try queryBatch(arena, io, &packages, rel, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    try testing.expectEqualStrings("1:1.0-1", findings[0].vulns[0].fixed_version.?);
}

test "queryBatch (spec 006 T018 spot check): apk ECOSYSTEM range treats a pre-release suffix as below the base version" {
    var arena_instance: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();

    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // apk's counter-intuitive rule (db/version/apk.zig's own file doc
    // comment): a pre-release suffix (_alpha/_beta/_pre/_rc) always sorts
    // *below* the plain version it modifies, so "1.1_alpha1" < "1.1" even
    // though it's the lexically longer string. The installed version here
    // is a pre-release build of the very version this advisory fixes at,
    // so it must still be reported vulnerable (contained in [0, 1.1)) —
    // a naive lexical/length-based comparison would get this backwards.
    const body =
        \\{"results":[{"vulns":[{
        \\  "id":"GHSA-t018-apk-0001",
        \\  "modified":"2024-01-01T00:00:00Z",
        \\  "affected":[{
        \\    "package":{"ecosystem":"Alpine:v3.20","name":"libbaz"},
        \\    "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1"}]}]
        \\  }]
        \\}]}]}
    ;
    const responses = [_]TestResponse{.{ .status = .ok, .body = body }};

    var srv = try TestServer.start(arena, io);
    srv.serve(io, &responses);

    const rel: osrelease.OsRelease = .{ .family = "alpine", .version_id = "3.20", .pretty_name = "", .id_like = "" };
    const packages = [_]types.Package{.{ .name = "libbaz", .version = "1.1_alpha1", .ecosystem = .alpine }};
    const findings = try queryBatch(arena, io, &packages, rel, .{ .base_url = srv.base_url });
    try srv.finish(io);

    try testing.expectEqual(@as(usize, 1), findings.len);
    try testing.expectEqual(@as(usize, 1), findings[0].vulns.len);
    try testing.expectEqualStrings("1.1", findings[0].vulns[0].fixed_version.?);
}
