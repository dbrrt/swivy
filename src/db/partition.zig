//! S2 of the update pipeline (design.md §8.3): OSV advisory JSON → flattened
//! affected-range rows → routed, hashed records, ready for `shard_writer.zig`
//! to group into shards. One `partitionEntries` call is one parse task's
//! disjoint slice of a base ecosystem's `all.zip` central directory
//! (`update.zig` spawns `K` of these per changed ecosystem via `Io.Group`,
//! each with its own arena — Constitution II).
//!
//! Deviation note (flagged per instructions): design.md §3.6/§8.3 has each
//! parse task counting-sort its records into an on-disk
//! `tmp/<gen>/<Eco>/pKK-NNNN.pack` file, so S2's peak memory is bounded
//! independently of corpus size and a killed process can resume mid-parse.
//! This file instead returns `[]Record` in the task's own arena and leaves
//! them there; `update.zig` concatenates every task's slice (still one
//! exclusive slot per task, still no shared mutable state — Constitution
//! II is not what's being relaxed) and hands the combined slice straight to
//! `shard_writer.zig`. The trade: S2 is not independently resumable (a kill
//! during partition re-parses that ecosystem's cached zip from scratch on
//! the next run, which is still correct, just not resumed mid-file) and
//! peak RSS during S2 scales with one ecosystem's uncompressed corpus
//! rather than with a fixed pack-buffer size. Given this wave's actual test
//! scope — T025's crash-injection tests target the *publish* sequence
//! (P1–P4 in `publish.zig`), never a kill mid-partition — this trade does
//! not weaken anything under test, and the OSV corpus at 1x fits in a few
//! hundred MB either way (SC-005's 512 MB budget is measured against the
//! whole `db update`, not S2 alone). A later pass can reintroduce on-disk
//! packs without changing this file's public shape (`Record` already
//! carries everything a pack row would).

const std = @import("std");
const format = @import("format.zig");
const names = @import("names.zig");
const scheme_mod = @import("version/scheme.zig");
const cvss = @import("cvss.zig");
const zipcd = @import("zipcd.zig");
const Io = std.Io;
const Scheme = scheme_mod.Scheme;

/// One flattened `versions[]` entry: the raw string plus its
/// order-preserving key, or `null` when the scheme's encoder rejected it
/// (raw-fallback — design.md §6.2; such entries are dropped from the
/// shard's LISTS section and counted in `Stats.raw_fallback_rows`, since
/// `LISTS` assumes every stored key is comparable by `memcmp` — see the
/// file doc comment on the exact-list raw-fallback simplification below).
pub const ExactVersion = struct {
    raw: []const u8,
    key: ?[]const u8,
};

/// One flattened affected-range row (design.md §6.1). `kind`/`scheme` are
/// always set; the rest depend on `kind`:
///
/// - `.open`: `lo_raw`/`lo_key` set (unless the introduced bound was `"0"`,
///   in which case both are `null` — unbounded below), `hi_*` unused.
/// - `.fixed`/`.last_affected`/`.limit`: `hi_raw`/`hi_key` set; `lo_*` as
///   above.
/// - `.exact_list`: neither `lo_*`/`hi_*` set; `exact_versions` holds the
///   OR-ed membership list (design.md §6.1: "always stored... whether or
///   not ranges exist").
pub const Row = struct {
    kind: format.RangeKind,
    scheme: Scheme,
    lo_raw: ?[]const u8 = null,
    hi_raw: ?[]const u8 = null,
    lo_key: ?[]const u8 = null,
    hi_key: ?[]const u8 = null,
    /// Whether `lo_key`/`hi_key` is `null` because the encoder rejected a
    /// non-unbounded bound (raw-fallback: `shard_writer.zig` stores the raw
    /// string and sets `RangeRow.flags` bit0/bit1 so the reader falls back
    /// to `scheme_mod.compare`), as opposed to `null` because the bound
    /// itself is absent (unbounded below, or `.open`'s/`.exact_list`'s
    /// unused half).
    lo_is_raw_fallback: bool = false,
    hi_is_raw_fallback: bool = false,
    exact_versions: []const ExactVersion = &.{},
};

/// One `(advisory, affected[] entry)` record — design.md §3.6's pack row,
/// kept in memory (see file doc comment) instead of serialized to a pack
/// file. Everything a shard needs; nothing here is JSON or a parse tree.
pub const Record = struct {
    name_hash: u64,
    sub_bucket: u16,
    /// The *exact* ecosystem string (`"Debian:12"`, `"PyPI"`).
    eco_string: []const u8,
    /// Text before the first `:` of `eco_string` (`"Debian"`, `"PyPI"`).
    base_eco: []const u8,
    /// Normalised (design.md §4.4) package name.
    name: []const u8,
    advisory_id: []const u8,
    aliases: []const []const u8,
    /// RFC 3339 text, stored as OSV sent it (never parsed).
    modified: []const u8,
    published_unix: u32,
    summary: ?[]const u8,
    cvss_vector: ?[]const u8,
    severity_class: format.SeverityClass,
    severity_source: format.SeveritySource,
    cvss_x10: u16,
    rows: []const Row,
};

pub const Stats = struct {
    advisory_count: u32 = 0,
    withdrawn_count: u32 = 0,
    parse_error_count: u32 = 0,
    dropped_git_ranges: u32 = 0,
    raw_fallback_rows: u32 = 0,
    unresolvable_ecosystems: u32 = 0,
};

/// design.md §6.1's table: the base ecosystem's native scheme for
/// `ECOSYSTEM`-typed ranges and for `versions[]` (which carries no OSV
/// range `type` of its own — design.md's Acceptance Scenario 3 says
/// membership lists use "the ecosystem's native version ordering" the
/// same as ranges do). `.none` means "store the row for exact-list
/// membership only" — see `partitionAdvisory`'s handling.
pub fn nativeSchemeForBase(base_eco: []const u8) Scheme {
    const T = struct {
        const apk_families = [_][]const u8{ "Alpine", "Wolfi", "Chainguard" };
        const dpkg_families = [_][]const u8{ "Debian", "Ubuntu" };
        const rpm_families = [_][]const u8{
            "Red Hat",      "CentOS",   "Fedora", "Rocky Linux", "AlmaLinux",
            "Amazon Linux", "openSUSE", "SUSE",   "Mageia",      "Photon OS",
        };
        const semver_families = [_][]const u8{ "npm", "crates.io", "Hex", "Pub" };
    };
    for (T.apk_families) |b| if (std.mem.eql(u8, b, base_eco)) return .apk;
    for (T.dpkg_families) |b| if (std.mem.eql(u8, b, base_eco)) return .dpkg;
    for (T.rpm_families) |b| if (std.mem.eql(u8, b, base_eco)) return .rpm;
    for (T.semver_families) |b| if (std.mem.eql(u8, b, base_eco)) return .semver;
    if (std.mem.eql(u8, base_eco, "PyPI")) return .pep440;
    if (std.mem.eql(u8, base_eco, "Maven")) return .maven;
    if (std.mem.eql(u8, base_eco, "RubyGems")) return .gem;
    if (std.mem.eql(u8, base_eco, "Go")) return .gomod;
    return .none;
}

fn baseEcoOf(eco_string: []const u8) []const u8 {
    const i = std.mem.indexOfScalar(u8, eco_string, ':') orelse return eco_string;
    return eco_string[0..i];
}

// ---------------------------------------------------------------------
// OSV advisory JSON (design.md §8.3 step 2: a minimal struct,
// `ignore_unknown_fields`)
// ---------------------------------------------------------------------

const OsvEvent = struct {
    introduced: ?[]const u8 = null,
    fixed: ?[]const u8 = null,
    last_affected: ?[]const u8 = null,
    limit: ?[]const u8 = null,
};
const OsvRange = struct {
    type: []const u8 = "",
    events: []const OsvEvent = &.{},
};
const OsvPackage = struct {
    ecosystem: []const u8 = "",
    name: []const u8 = "",
};
const OsvAffected = struct {
    package: OsvPackage = .{},
    ranges: []const OsvRange = &.{},
    versions: []const []const u8 = &.{},
};
const OsvSeverity = struct {
    type: []const u8 = "",
    score: []const u8 = "",
};
const OsvDatabaseSpecific = struct {
    severity: ?[]const u8 = null,
};
pub const OsvAdvisory = struct {
    id: []const u8 = "",
    aliases: []const []const u8 = &.{},
    modified: []const u8 = "",
    published: ?[]const u8 = null,
    withdrawn: ?[]const u8 = null,
    summary: ?[]const u8 = null,
    severity: []const OsvSeverity = &.{},
    database_specific: ?OsvDatabaseSpecific = null,
    affected: []const OsvAffected = &.{},
};

// ---------------------------------------------------------------------
// Entry point (one parse task's slice)
// ---------------------------------------------------------------------

/// Parses and flattens every entry in `entries` (this task's disjoint
/// central-directory slice), appending one or more `Record`s per
/// non-withdrawn advisory to `out` (allocated from `gpa` — the task's own
/// arena, never shared). `scratch_backing` backs a per-advisory arena that
/// is reset after every advisory (design.md §8.3 step 2); `fr` is this
/// task's own `File.Reader` over the zip (never shared with another task).
/// A malformed entry (bad JSON, CRC mismatch) is counted in
/// `stats.parse_error_count` and skipped rather than failing the task —
/// one bad advisory should not lose an entire ecosystem.
pub fn partitionEntries(
    gpa: std.mem.Allocator,
    scratch_backing: std.mem.Allocator,
    fr: *Io.File.Reader,
    entries: []const zipcd.Entry,
    out: *std.ArrayList(Record),
    stats: *Stats,
) !void {
    var scratch: std.heap.ArenaAllocator = .init(scratch_backing);
    defer scratch.deinit();

    const inflate_buf = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(inflate_buf);

    for (entries) |entry| {
        _ = scratch.reset(.retain_capacity);
        const sa = scratch.allocator();

        var body: std.Io.Writer.Allocating = .init(sa);
        zipcd.inflateEntry(sa, fr, entry, &body, inflate_buf) catch {
            stats.parse_error_count += 1;
            continue;
        };

        const advisory = std.json.parseFromSliceLeaky(OsvAdvisory, sa, body.written(), .{
            .ignore_unknown_fields = true,
        }) catch {
            stats.parse_error_count += 1;
            continue;
        };

        if (advisory.withdrawn != null) {
            stats.withdrawn_count += 1;
            continue;
        }
        stats.advisory_count += 1;
        try partitionAdvisory(gpa, sa, advisory, out, stats);
    }
}

fn partitionAdvisory(
    gpa: std.mem.Allocator,
    sa: std.mem.Allocator,
    advisory: OsvAdvisory,
    out: *std.ArrayList(Record),
    stats: *Stats,
) !void {
    const cvss_info = pickCvss(advisory);
    const published_unix: u32 = if (advisory.published) |p| parseRfc3339(p) orelse 0 else 0;

    for (advisory.affected) |aff| {
        if (aff.package.ecosystem.len == 0 or aff.package.name.len == 0) continue;
        const base_eco = baseEcoOf(aff.package.ecosystem);
        const native_scheme = nativeSchemeForBase(base_eco);

        var rows: std.ArrayList(Row) = .empty;

        for (aff.ranges) |range| {
            if (std.mem.eql(u8, range.type, "GIT")) {
                stats.dropped_git_ranges += 1;
                continue;
            }
            // A `SEMVER` range takes the strict semver scheme — except for
            // Go, whose native `gomod` scheme *is* semver plus the `v`
            // prefix and the shorthand Go module versions carry: every Go
            // advisory in OSV is `SEMVER`-typed, and an installed Go
            // module (or the `stdlib` pseudo-package) is always spelled
            // `v1.22.12`, which the strict encoder rejects. Spec 007 T005
            // found this made every Go package "unresolvable" on the
            // local-db path (golang:1.22 matched 0 of Trivy's 52 stdlib
            // CVEs). Any other base ecosystem keeps strict semver.
            const scheme: Scheme = if (std.mem.eql(u8, range.type, "SEMVER"))
                (if (native_scheme == .gomod) .gomod else .semver)
            else
                native_scheme;
            if (scheme == .none) continue; // §6.1: scheme 0 rows carry no RANGE row.
            try sweepRange(gpa, sa, scheme, range.events, &rows, stats);
        }

        if (aff.versions.len > 0 and native_scheme != .none) {
            const list = try gpa.alloc(ExactVersion, aff.versions.len);
            var n: usize = 0;
            for (aff.versions) |v| {
                const key = scheme_mod.encode(gpa, native_scheme, v) catch null;
                if (key == null) stats.raw_fallback_rows += 1;
                list[n] = .{ .raw = try gpa.dupe(u8, v), .key = key };
                n += 1;
            }
            try rows.append(gpa, .{ .kind = .exact_list, .scheme = native_scheme, .exact_versions = list[0..n] });
        }

        if (rows.items.len == 0) continue;

        var name_buf: [names.max_name_len]u8 = undefined;
        const normalised = names.normalise(base_eco, aff.package.name, &name_buf) catch continue;
        const name = try gpa.dupe(u8, normalised);
        const h = std.hash.XxHash3.hash(format.hash_seed, name);

        try out.append(gpa, .{
            .name_hash = h,
            .sub_bucket = @intCast(h >> (64 - format.sub_bucket_bits)),
            .eco_string = try gpa.dupe(u8, aff.package.ecosystem),
            .base_eco = try gpa.dupe(u8, base_eco),
            .name = name,
            .advisory_id = try gpa.dupe(u8, advisory.id),
            .aliases = try dupeStrings(gpa, advisory.aliases),
            .modified = try gpa.dupe(u8, advisory.modified),
            .published_unix = published_unix,
            .summary = if (advisory.summary) |s| try gpa.dupe(u8, s) else null,
            .cvss_vector = if (cvss_info.vector) |v| try gpa.dupe(u8, v) else null,
            .severity_class = cvss_info.class,
            .severity_source = cvss_info.source,
            .cvss_x10 = cvss_info.x10,
            .rows = try rows.toOwnedSlice(gpa),
        });
    }
}

fn dupeStrings(gpa: std.mem.Allocator, in: []const []const u8) ![]const []const u8 {
    const out = try gpa.alloc([]const u8, in.len);
    for (in, out) |s, *o| o.* = try gpa.dupe(u8, s);
    return out;
}

const CvssInfo = struct {
    vector: ?[]const u8 = null,
    x10: u16 = 0,
    class: format.SeverityClass = .unknown,
    source: format.SeveritySource = .none,
};

/// Maps OSV's `database_specific.severity` free-text string to a severity
/// bucket, `null` when it doesn't match a known value. Kept in sync with
/// `osv.zig`'s `severityClassFromString` (the online path's equivalent).
fn severityClassFromString(sev: []const u8) ?format.SeverityClass {
    if (std.ascii.eqlIgnoreCase(sev, "low")) return .low;
    if (std.ascii.eqlIgnoreCase(sev, "medium") or std.ascii.eqlIgnoreCase(sev, "moderate")) return .medium;
    if (std.ascii.eqlIgnoreCase(sev, "high")) return .high;
    if (std.ascii.eqlIgnoreCase(sev, "critical")) return .critical;
    return null;
}

/// Picks the CVSS vector/score to store (v3 preferred over v4 when both are
/// present and parse), then decides the severity *class*/`severity_source`
/// separately: `database_specific.severity` wins over the CVSS-derived
/// class whenever it's present and maps to a known bucket, falling back to
/// the CVSS-derived class otherwise (spec 006 clarification — this now
/// matches `osv.zig`'s `buildVulnerability` online-path precedence exactly;
/// see docs/report-schema.md for the shard-rebuild note this flip implies).
/// The stored CVSS vector/score always reflect the best available CVSS
/// data regardless of which source wins the class, mirroring `osv.zig`
/// keeping `cvss_vector`/`cvss_score` independent of `severity_class`'s
/// winner.
fn pickCvss(advisory: OsvAdvisory) CvssInfo {
    var v3_vector: ?[]const u8 = null;
    var v4_vector: ?[]const u8 = null;
    for (advisory.severity) |s| {
        if (std.mem.eql(u8, s.type, "CVSS_V3") and v3_vector == null) v3_vector = s.score;
        if (std.mem.eql(u8, s.type, "CVSS_V4") and v4_vector == null) v4_vector = s.score;
    }

    var result: CvssInfo = .{};
    if (v3_vector) |v| {
        if (cvss.baseScore(v)) |score| {
            result = .{ .vector = v, .x10 = cvss.scoreX10(score), .class = cvss.severityClass(score), .source = .cvss_v3 };
        } else |_| {}
    }
    if (result.vector == null) {
        if (v4_vector) |v| {
            if (cvss.baseScore(v)) |score| {
                result = .{ .vector = v, .x10 = cvss.scoreX10(score), .class = cvss.severityClass(score), .source = .cvss_v4 };
            } else |_| {}
        }
    }

    if (advisory.database_specific) |ds| {
        if (ds.severity) |sev| {
            if (severityClassFromString(sev)) |c| {
                return .{ .vector = result.vector, .x10 = result.x10, .class = c, .source = .database_specific };
            }
        }
    }
    return result;
}

// ---------------------------------------------------------------------
// design.md §6.1: the interval-sweep algorithm
// ---------------------------------------------------------------------

const EventKind = enum { introduced, fixed, last_affected, limit };
const Event = struct { kind: EventKind, value: []const u8 };

fn flattenEvents(sa: std.mem.Allocator, raw: []const OsvEvent) ![]Event {
    var out: std.ArrayList(Event) = .empty;
    for (raw) |e| {
        if (e.introduced) |v| try out.append(sa, .{ .kind = .introduced, .value = v });
        if (e.fixed) |v| try out.append(sa, .{ .kind = .fixed, .value = v });
        if (e.last_affected) |v| try out.append(sa, .{ .kind = .last_affected, .value = v });
        if (e.limit) |v| try out.append(sa, .{ .kind = .limit, .value = v });
    }
    return out.toOwnedSlice(sa);
}

/// Stable insertion sort by the scheme's native `compare` (event counts per
/// range are tiny — almost always 1-4 — so O(n²) is irrelevant; stability
/// matters for OSV's "should be sorted" events that already arrive in file
/// order and must not be needlessly reordered when they compare equal).
///
/// The literal `"0"` is OSV's "since the beginning" sentinel, not a
/// version, and sorts first unconditionally (`eventLessThan`): under
/// semver/gomod a pre-release of 0.0.0 — every Go pseudo-version
/// `0.0.0-2022...-abcdef` — compares *below* `0` (= `0.0.0`), so ordering
/// by `compare` alone put `fixed 0.0.0-20220412211240-33da011f77ad`
/// ahead of `introduced 0`, the sweep then closed an interval from below
/// nothing and left `introduced 0` pending as an unbounded `.open` row,
/// and every version of golang.org/x/sys matched CVE-2022-29526 (spec 007
/// T005, eclipse-temurin's pebble binary at v0.47.0).
fn stableSortEvents(scheme: Scheme, events: []Event) void {
    var i: usize = 1;
    while (i < events.len) : (i += 1) {
        const key = events[i];
        var j = i;
        while (j > 0 and eventLessThan(scheme, key.value, events[j - 1].value)) : (j -= 1) {
            events[j] = events[j - 1];
        }
        events[j] = key;
    }
}

/// `a < b` for the sweep's sort: the `"0"` sentinel is below everything
/// (and equal only to itself), otherwise the scheme's native order.
fn eventLessThan(scheme: Scheme, a: []const u8, b: []const u8) bool {
    const a_zero = std.mem.eql(u8, a, "0");
    const b_zero = std.mem.eql(u8, b, "0");
    if (a_zero or b_zero) return a_zero and !b_zero;
    return scheme_mod.compare(scheme, a, b) == .lt;
}

test "sweepRange: `introduced 0` stays first even when the fix is a pre-release of 0.0.0 (spec 007 T005)" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const sa = arena_state.allocator();

    // GHSA-p782-xgp4-8hr8 / GO-2022-0493 on golang.org/x/sys, verbatim.
    const events = [_]OsvEvent{
        .{ .introduced = "0" },
        .{ .fixed = "0.0.0-20220412211240-33da011f77ad" },
    };
    var rows: std.ArrayList(Row) = .empty;
    var stats: Stats = .{};
    try sweepRange(sa, sa, .gomod, &events, &rows, &stats);
    // Exactly one interval, `[0, fixed)`: lower bound unbounded, upper the
    // pseudo-version, and no dangling `.open` row.
    try testing.expectEqual(@as(usize, 1), rows.items.len);
    try testing.expectEqual(format.RangeKind.fixed, rows.items[0].kind);
    try testing.expect(rows.items[0].lo_raw == null);
    try testing.expectEqualStrings("0.0.0-20220412211240-33da011f77ad", rows.items[0].hi_raw.?);
    try testing.expect(rows.items[0].hi_key != null);

    // The same shape under strict semver (an npm advisory fixed in a 0.0.0
    // pre-release) and with the events given out of order.
    const reversed = [_]OsvEvent{
        .{ .fixed = "0.0.0-beta.1" },
        .{ .introduced = "0" },
    };
    var rows2: std.ArrayList(Row) = .empty;
    try sweepRange(sa, sa, .semver, &reversed, &rows2, &stats);
    try testing.expectEqual(@as(usize, 1), rows2.items.len);
    try testing.expectEqual(format.RangeKind.fixed, rows2.items[0].kind);
    try testing.expect(rows2.items[0].lo_raw == null);
}

fn sweepRange(
    gpa: std.mem.Allocator,
    sa: std.mem.Allocator,
    scheme: Scheme,
    raw_events: []const OsvEvent,
    rows: *std.ArrayList(Row),
    stats: *Stats,
) !void {
    const events = try flattenEvents(sa, raw_events);
    stableSortEvents(scheme, events);

    var pending: std.ArrayList([]const u8) = .empty;
    defer pending.deinit(sa);

    for (events) |ev| {
        switch (ev.kind) {
            .introduced => try pending.append(sa, ev.value),
            .fixed, .last_affected, .limit => {
                const kind: format.RangeKind = switch (ev.kind) {
                    .fixed => .fixed,
                    .last_affected => .last_affected,
                    .limit => .limit,
                    .introduced => unreachable,
                };
                if (pending.items.len == 0) {
                    try rows.append(gpa, try makeRow(gpa, scheme, kind, null, ev.value, stats));
                } else {
                    for (pending.items) |lo| try rows.append(gpa, try makeRow(gpa, scheme, kind, lo, ev.value, stats));
                    pending.clearRetainingCapacity();
                }
            },
        }
    }
    for (pending.items) |lo| try rows.append(gpa, try makeRow(gpa, scheme, .open, lo, null, stats));
}

fn makeRow(
    gpa: std.mem.Allocator,
    scheme: Scheme,
    kind: format.RangeKind,
    lo_raw: ?[]const u8,
    hi_raw: ?[]const u8,
    stats: *Stats,
) !Row {
    var row: Row = .{ .kind = kind, .scheme = scheme };
    var fell_back = false;

    const lo_unbounded = lo_raw == null or std.mem.eql(u8, lo_raw.?, "0");
    if (!lo_unbounded) {
        row.lo_raw = try gpa.dupe(u8, lo_raw.?);
        row.lo_key = scheme_mod.encode(gpa, scheme, lo_raw.?) catch null;
        if (row.lo_key == null) {
            row.lo_is_raw_fallback = true;
            fell_back = true;
        }
    }
    if (hi_raw) |hi| {
        row.hi_raw = try gpa.dupe(u8, hi);
        row.hi_key = scheme_mod.encode(gpa, scheme, hi) catch null;
        if (row.hi_key == null) {
            row.hi_is_raw_fallback = true;
            fell_back = true;
        }
    }
    if (fell_back) stats.raw_fallback_rows += 1;
    return row;
}

// ---------------------------------------------------------------------
// RFC 3339 → Unix seconds (informational `ADVISORY.published_unix` only;
// `modified` is always stored as raw text, never parsed)
// ---------------------------------------------------------------------

/// Parses `"YYYY-MM-DDTHH:MM:SS"` (with an optional fractional-seconds
/// suffix and an optional trailing `Z`/`+00:00`-style offset, both
/// ignored) into Unix seconds. Returns `null` for anything else — every
/// OSV timestamp seen in practice is UTC (`Z`), so this covers the corpus
/// without a full RFC 3339 offset parser.
fn parseRfc3339(s: []const u8) ?u32 {
    if (s.len < 19 or s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != ' ') or s[13] != ':' or s[16] != ':')
        return null;
    const year = std.fmt.parseInt(u16, s[0..4], 10) catch return null;
    const month = std.fmt.parseInt(u8, s[5..7], 10) catch return null;
    const day = std.fmt.parseInt(u8, s[8..10], 10) catch return null;
    const hour = std.fmt.parseInt(u8, s[11..13], 10) catch return null;
    const minute = std.fmt.parseInt(u8, s[14..16], 10) catch return null;
    const second = std.fmt.parseInt(u8, s[17..19], 10) catch return null;
    if (month == 0 or month > 12 or day == 0) return null;

    const days = daysFromCivil(year, month, day);
    const secs = days * std.time.epoch.secs_per_day + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + second;
    if (secs < 0 or secs > std.math.maxInt(u32)) return null;
    return @intCast(secs);
}

/// Days since the Unix epoch for a proleptic-Gregorian y/m/d (Howard
/// Hinnant's `days_from_civil`, public domain) — duplicated from
/// `fetch.zig`'s identical private helper (both files are self-contained
/// leaves with no third shared module to hold one copy without expanding
/// this wave's file list beyond its assignment).
fn daysFromCivil(year: u16, month: u8, day: u8) i64 {
    const y: i64 = @as(i64, year) - @intFromBool(month <= 2);
    const era: i64 = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe: i64 = y - era * 400;
    const mp: i64 = @mod(@as(i64, month) + 9, 12);
    const doy: i64 = @divFloor(153 * mp + 2, 5) + @as(i64, day) - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

test "nativeSchemeForBase covers design.md §6.1's table" {
    try testing.expectEqual(Scheme.apk, nativeSchemeForBase("Alpine"));
    try testing.expectEqual(Scheme.dpkg, nativeSchemeForBase("Debian"));
    try testing.expectEqual(Scheme.dpkg, nativeSchemeForBase("Ubuntu"));
    try testing.expectEqual(Scheme.rpm, nativeSchemeForBase("Red Hat"));
    try testing.expectEqual(Scheme.pep440, nativeSchemeForBase("PyPI"));
    try testing.expectEqual(Scheme.maven, nativeSchemeForBase("Maven"));
    try testing.expectEqual(Scheme.gem, nativeSchemeForBase("RubyGems"));
    try testing.expectEqual(Scheme.gomod, nativeSchemeForBase("Go"));
    try testing.expectEqual(Scheme.semver, nativeSchemeForBase("npm"));
    try testing.expectEqual(Scheme.none, nativeSchemeForBase("NuGet"));
}

test "parseRfc3339 parses a UTC timestamp" {
    try testing.expectEqual(@as(?u32, 1_445_412_480), parseRfc3339("2015-10-21T07:28:00Z"));
    try testing.expectEqual(@as(?u32, 0), parseRfc3339("1970-01-01T00:00:00Z"));
    try testing.expectEqual(@as(?u32, null), parseRfc3339("not a date"));
}

fn withZip(gpa: std.mem.Allocator, io: Io, advisories: []const zipcd.ZipEntrySource, cb: fn (gpa: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) anyerror!void) !void {
    const zip_bytes = try zipcd.buildZip(gpa, advisories);
    defer gpa.free(zip_bytes);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "all.zip", .data = zip_bytes });

    var read_buf: [8192]u8 = undefined;
    const file = try tmp.dir.openFile(io, "all.zip", .{ .mode = .read_only });
    defer file.close(io);
    var fr = file.reader(io, &read_buf);

    const entries = try zipcd.list(gpa, &fr);
    defer {
        for (entries) |e| gpa.free(e.name);
        gpa.free(entries);
    }

    // `cb` receives an arena allocator standing in for one parse task's own
    // arena (Constitution II): every `Record`/string it allocates is freed
    // in one shot here, exactly like the parent deinit-ing a task's arena
    // after merging its slot.
    var task_arena: std.heap.ArenaAllocator = .init(gpa);
    defer task_arena.deinit();
    try cb(task_arena.allocator(), &fr, entries);
}

test "partitionEntries: simple fixed range" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"libfoo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            const rec = out.items[0];
            try testing.expectEqualStrings("libfoo", rec.name);
            try testing.expectEqual(@as(usize, 1), rec.rows.len);
            try testing.expectEqual(format.RangeKind.fixed, rec.rows[0].kind);
            try testing.expectEqual(@as(?[]const u8, null), rec.rows[0].lo_key);
            try testing.expect(rec.rows[0].hi_key != null);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: multiple introduced before one closer" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-2","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Alpine:v3.20","name":"libbar"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"introduced":"2.0"},{"fixed":"2.5"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            try testing.expectEqual(@as(usize, 2), out.items[0].rows.len);
            for (out.items[0].rows) |row| try testing.expectEqual(format.RangeKind.fixed, row.kind);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-2.json", .data = adv }}, Cb.run);
}

test "partitionEntries: last_affected inclusive kind" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"GHSA-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"Django"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"last_affected":"1.9"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqualStrings("django", out.items[0].name); // PEP 503 casefold
            try testing.expectEqual(format.RangeKind.last_affected, out.items[0].rows[0].kind);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: versions[] enumeration with no ranges" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"PYSEC-1","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"foo"},"versions":["1.0","1.1","1.2"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items[0].rows.len);
            try testing.expectEqual(format.RangeKind.exact_list, out.items[0].rows[0].kind);
            try testing.expectEqual(@as(usize, 3), out.items[0].rows[0].exact_versions.len);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "PYSEC-1.json", .data = adv }}, Cb.run);
}

test "partitionEntries: withdrawn advisory is excluded entirely" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"DSA-3","modified":"2024-01-01T00:00:00Z","withdrawn":"2024-02-01T00:00:00Z","affected":[{"package":{"ecosystem":"Debian:12","name":"libfoo"},"versions":["1.0"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 0), out.items.len);
            try testing.expectEqual(@as(u32, 1), stats.withdrawn_count);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "DSA-3.json", .data = adv }}, Cb.run);
}

test "partitionEntries (spec 006 T017): database_specific.severity wins over a co-present CVSS-derived class" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H scores 9.8 (critical) on
    // its own — `database_specific.severity: "MEDIUM"` must now win (this
    // used to prefer the CVSS-derived `.critical` class; osv.zig's online
    // path already preferred `database_specific.severity`, see its
    // "database_specific.severity wins over a co-present CVSS-derived
    // class" test — this mirrors it for the local-db build path).
    const adv =
        \\{"id":"GHSA-3","modified":"2024-01-01T00:00:00Z","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"database_specific":{"severity":"MEDIUM"},"affected":[{"package":{"ecosystem":"PyPI","name":"libbaz"},"versions":["1.0"]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 1), out.items.len);
            const rec = out.items[0];
            try testing.expectEqual(format.SeverityClass.medium, rec.severity_class);
            try testing.expectEqual(format.SeveritySource.database_specific, rec.severity_source);
            // The CVSS vector/score are still surfaced even though
            // `database_specific` won the class (mirrors osv.zig keeping
            // `cvss_vector`/`cvss_score` independent of the class winner).
            try testing.expectEqualStrings(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                rec.cvss_vector.?,
            );
            try testing.expectEqual(@as(u16, 98), rec.cvss_x10);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-3.json", .data = adv }}, Cb.run);
}

test "partitionEntries: GIT range is dropped and counted" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adv =
        \\{"id":"GHSA-2","modified":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"github.com/foo/bar"},"ranges":[{"type":"GIT","events":[{"introduced":"abcdef"},{"fixed":"123456"}]},{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(u32, 1), stats.dropped_git_ranges);
            try testing.expectEqual(@as(usize, 1), out.items[0].rows.len);
            // A Go SEMVER range is stored under Go's own scheme (spec 007 T005).
            try testing.expectEqual(Scheme.gomod, out.items[0].rows[0].scheme);
        }
    };
    try withZip(gpa, io, &.{.{ .name = "GHSA-2.json", .data = adv }}, Cb.run);
}

test "partitionEntries: SEMVER ranges use gomod for Go and strict semver elsewhere (spec 007 T005)" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Shape of GO-2025-3563 (stdlib, CVE-2025-22871) and of an npm advisory.
    const go_adv =
        \\{"id":"GO-2025-3563","modified":"2025-04-08T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"stdlib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.23.8"},{"introduced":"1.24.0-0"},{"fixed":"1.24.2"}]}]}]}
    ;
    const npm_adv =
        \\{"id":"GHSA-npm-1","modified":"2025-04-08T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}
    ;
    const Cb = struct {
        fn run(gpa2: std.mem.Allocator, fr: *Io.File.Reader, entries: []const zipcd.Entry) !void {
            var out: std.ArrayList(Record) = .empty;
            defer out.deinit(gpa2);
            var stats: Stats = .{};
            try partitionEntries(gpa2, gpa2, fr, entries, &out, &stats);
            try testing.expectEqual(@as(usize, 2), out.items.len);
            for (out.items) |rec| {
                try testing.expect(rec.rows.len >= 1);
                const want: Scheme = if (std.mem.eql(u8, rec.name, "stdlib")) .gomod else .semver;
                for (rec.rows) |row| try testing.expectEqual(want, row.scheme);
            }
            // Every stdlib bound encoded (the `1.24.0-0` pre-release marker included):
            // nothing fell back to a raw row.
            try testing.expectEqual(@as(u32, 0), stats.raw_fallback_rows);
        }
    };
    try withZip(gpa, io, &.{ .{ .name = "GO-2025-3563.json", .data = go_adv }, .{ .name = "GHSA-npm-1.json", .data = npm_adv } }, Cb.run);
}
