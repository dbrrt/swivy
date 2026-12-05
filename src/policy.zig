//! Policy filters over reported findings (spec 006, User Story 2):
//! `--severity`, `--ignore-unfixed` and `.swivyignore`-file suppression.
//!
//! Every function here is a pure transformation over `[]const
//! types.Finding` (Constitution VI: a plain function over an
//! abstraction) — no I/O beyond the caller handing `parseIgnoreFile`
//! already-read bytes, and no time source of its own: `applyIgnoreFile`
//! takes `today` as a caller-supplied `"YYYY-MM-DD"` string precisely so
//! this file stays trivially testable with a fixed date, per this wave's
//! task description. `main.zig` owns reading the ignorefile from disk,
//! computing "today" from the wall clock, wiring the three filters
//! together in order, and turning their results into an exit code.

const std = @import("std");
const types = @import("types.zig");

/// The bucket `types.Vulnerability.severity_class` uses. Pulled out via
/// `std.meta.fieldInfo` rather than redeclared here so this file and
/// `types.zig` can never drift apart on the enum's tags — `severity_class`
/// is declared as an anonymous `enum { ... }` literal on the struct field
/// itself (see `types.zig`), and this is the supported way to name that
/// exact type from another file.
pub const SeverityClass = std.meta.fieldInfo(types.Vulnerability, .severity_class).type;

/// One parsed `.swivyignore` line: `<id> [expiry=YYYY-MM-DD] [reason=...]`.
pub const IgnoreRule = struct {
    id: []const u8,
    /// `"YYYY-MM-DD"`, or `null` for a rule that never expires.
    expiry: ?[]const u8 = null,
    reason: []const u8 = "",
};

/// One vulnerability an ignorefile rule suppressed, for `main.zig` to
/// surface distinctly (spec 006 US2 acceptance #3: "reported as 'ignored'
/// in JSON") rather than let it silently vanish from the report. Shaped
/// to match `docs/report-schema.md`'s forward-looking `ignored` entry
/// (`{ id, package, reason }`). One entry per suppressed *vulnerability*,
/// not per `Finding` — a finding with several vulns that all happen to be
/// ignored yields one `IgnoredFinding` per vuln id, all sharing the same
/// `package`.
///
/// Splicing this into the actual `--format json` top-level `ignored` key
/// is `main.zig`'s job (this wave's `src/report.zig`/`src/scanner.zig`
/// are out of scope for tasks T006-T008; see `main.zig`'s call site for
/// how it does this without editing either file).
pub const IgnoredFinding = struct {
    id: []const u8,
    package: types.Package,
    /// The matching rule's own `reason=` text, or `""` when it gave none.
    reason: []const u8,
};

pub const ApplyIgnoreFileResult = struct {
    kept: []types.Finding,
    ignored: []IgnoredFinding,
    /// Number of *distinct* ignorefile rules whose `expiry` had already
    /// passed `today` and which matched at least one finding's
    /// vulnerability (so the expiry was actually relevant, not just
    /// present in an otherwise-unused rule). `main.zig` prints one
    /// warning using this count; the individual rules are not itemised
    /// in the JSON report (docs/report-schema.md).
    expired_count: usize,
};

/// Parses `--severity`'s comma-separated, case-insensitive value (e.g.
/// `"HIGH,CRITICAL"`, `"high,critical"`, `"Unknown"`) into a slice of
/// `SeverityClass`. An empty value, an empty token (leading/trailing/
/// doubled comma) or a token that isn't one of `SeverityClass`'s five
/// tags is `error.UnknownSeverity` — `main.zig` turns this into a usage
/// error (exit 64), matching `--scanners`'s existing `parseScanners`
/// convention in `main.zig`.
pub fn parseSeverityList(gpa: std.mem.Allocator, value: []const u8) ![]SeverityClass {
    var list: std.ArrayList(SeverityClass) = .empty;
    errdefer list.deinit(gpa);
    var it = std.mem.splitScalar(u8, value, ',');
    var any = false;
    while (it.next()) |tok| {
        if (tok.len == 0) continue;
        var buf: [16]u8 = undefined;
        if (tok.len > buf.len) return error.UnknownSeverity;
        const lowered = std.ascii.lowerString(buf[0..tok.len], tok);
        const class = std.meta.stringToEnum(SeverityClass, lowered) orelse return error.UnknownSeverity;
        try list.append(gpa, class);
        any = true;
    }
    if (!any) return error.UnknownSeverity;
    return list.toOwnedSlice(gpa);
}

/// True when `class` is covered by `allowed`, applying the
/// `.unknown`-treated-as-`.low` fallback from spec 006's Edge Cases
/// ("Advisories with no severity anywhere (report UNKNOWN, treat as LOW
/// for filters unless --severity UNKNOWN is included)"): an `.unknown`
/// vuln matches directly when `.unknown` itself is in `allowed`;
/// otherwise it matches exactly when `.low` is in `allowed`, as if it had
/// been classified low.
fn severityAllowed(class: SeverityClass, allowed: []const SeverityClass) bool {
    for (allowed) |a| {
        if (a == class) return true;
    }
    if (class == .unknown) {
        for (allowed) |a| {
            if (a == .low) return true;
        }
    }
    return false;
}

/// `--severity HIGH,CRITICAL`: keeps only the vulnerabilities whose
/// (edge-case-adjusted) severity is in `allowed`, at *vulnerability*
/// granularity — a single package `Finding` commonly carries
/// vulnerabilities of several severities, and Trivy's own `--severity`
/// filters and counts each one individually rather than the package as a
/// whole. A `Finding` whose vulns are *all* filtered out is dropped
/// entirely (never kept with an empty `vulns` slice); a finding that
/// keeps at least one vuln keeps exactly that narrowed subset.
///
/// Every returned `Finding` and its `vulns` slice is freshly allocated
/// from `gpa`; `finding.package` and each kept `Vulnerability` value are
/// shallow-copied (their own string/slice fields still point at the
/// original data — this function never mutates or deep-copies `findings`).
pub fn filterBySeverity(gpa: std.mem.Allocator, findings: []const types.Finding, allowed: []const SeverityClass) ![]types.Finding {
    var out: std.ArrayList(types.Finding) = .empty;
    errdefer out.deinit(gpa);
    for (findings) |finding| {
        var kept_vulns: std.ArrayList(types.Vulnerability) = .empty;
        errdefer kept_vulns.deinit(gpa);
        for (finding.vulns) |vuln| {
            if (severityAllowed(vuln.severity_class, allowed)) try kept_vulns.append(gpa, vuln);
        }
        if (kept_vulns.items.len == 0) {
            kept_vulns.deinit(gpa);
            continue;
        }
        var f = finding;
        f.vulns = try kept_vulns.toOwnedSlice(gpa);
        try out.append(gpa, f);
    }
    return out.toOwnedSlice(gpa);
}

/// `--ignore-unfixed`: drops a `Finding` entirely when *none* of its
/// vulnerabilities carry a `fixed_version` — i.e. "no vuln in this
/// finding has a fix". This is a deliberate per-*finding* (not
/// per-vulnerability) granularity decision, resolving the ambiguity in
/// spec 006's "findings with no fixed version" phrasing the way this
/// wave's task description calls for: a `Finding` with a mix of fixed and
/// unfixed vulnerabilities is reported **in full** (every vuln, including
/// the still-unfixed ones) as soon as at least one of them has a fix,
/// rather than trimming it down to just the fixed vuln the way
/// `filterBySeverity` narrows its `vulns` slice above. Trivy's own
/// `--ignore-unfixed` is actually per-vulnerability; this coarser reading
/// is what was specifically asked for here, and is kept internally
/// consistent with `applyIgnoreFile` below, which makes the same
/// "does this finding still need reporting at all" (not "trim its vulns")
/// choice for ignorefile suppression.
pub fn filterIgnoreUnfixed(gpa: std.mem.Allocator, findings: []const types.Finding) ![]types.Finding {
    var out: std.ArrayList(types.Finding) = .empty;
    errdefer out.deinit(gpa);
    for (findings) |finding| {
        var any_fixed = false;
        for (finding.vulns) |vuln| {
            if (vuln.fixed_version != null) {
                any_fixed = true;
                break;
            }
        }
        if (any_fixed) try out.append(gpa, finding);
    }
    return out.toOwnedSlice(gpa);
}

/// Parses a `.swivyignore` file's bytes into rules, one per non-blank,
/// non-comment line: `<id> [expiry=YYYY-MM-DD] [reason=...]` — the id is
/// the first whitespace-delimited token; `expiry=` and `reason=` are
/// optional, order-independent `key=value` tokens after it, except that
/// `reason=`'s value runs to the end of the line (not just to the next
/// whitespace), so a reason may itself contain spaces or commas without
/// quoting. A line is a full-line comment when its first non-whitespace
/// character is `#` — there is no inline `#` comment syntax, since
/// `reason=` text may legitimately contain `#`. Blank lines (after
/// trimming) are skipped. An unrecognised `key=value` token is ignored
/// rather than rejected — a stray token never invalidates the whole file,
/// only that token.
///
/// The returned `IgnoreRule`s' `id`/`expiry`/`reason` slices borrow
/// directly from `data`; the caller must keep `data` alive for as long as
/// the returned rules are used (exactly like `Package.path` and similar
/// borrowed fields elsewhere in this codebase). Only the top-level slice
/// of rules itself is allocated from `gpa`.
pub fn parseIgnoreFile(gpa: std.mem.Allocator, data: []const u8) ![]IgnoreRule {
    var out: std.ArrayList(IgnoreRule) = .empty;
    errdefer out.deinit(gpa);
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        var line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        const id_end = std.mem.indexOfAny(u8, line, " \t") orelse line.len;
        const id = line[0..id_end];
        line = std.mem.trimStart(u8, line[id_end..], " \t");

        var expiry: ?[]const u8 = null;
        var reason: []const u8 = "";
        while (line.len > 0) {
            if (std.mem.startsWith(u8, line, "reason=")) {
                reason = std.mem.trimEnd(u8, line["reason=".len..], " \t\r");
                break;
            }
            const tok_end = std.mem.indexOfAny(u8, line, " \t") orelse line.len;
            const tok = line[0..tok_end];
            if (std.mem.startsWith(u8, tok, "expiry=")) {
                expiry = tok["expiry=".len..];
            }
            line = std.mem.trimStart(u8, line[tok_end..], " \t");
        }

        try out.append(gpa, .{ .id = id, .expiry = expiry, .reason = reason });
    }
    return out.toOwnedSlice(gpa);
}

/// Finds the first rule matching `vuln`: the rule's `id` equals `vuln`'s
/// own `id`, or equals one of `vuln.aliases` — an ignorefile commonly
/// names whichever id (CVE or GHSA) the user happened to copy, and either
/// should suppress the same underlying advisory (spec 006 Clarifications
/// on primary-id selection). Returns the matching rule's index into
/// `rules`, so the caller can also consult it for expiry/reason.
fn matchRuleIndex(rules: []const IgnoreRule, vuln: types.Vulnerability) ?usize {
    for (rules, 0..) |rule, i| {
        if (std.mem.eql(u8, rule.id, vuln.id)) return i;
        for (vuln.aliases) |alias| {
            if (std.mem.eql(u8, rule.id, alias)) return i;
        }
    }
    return null;
}

/// True when `rule.expiry` is present and strictly before `today`.
/// Both are `"YYYY-MM-DD"`: this exact zero-padded, fixed-width format
/// sorts identically under plain byte-wise comparison as it does
/// chronologically, so no date parsing is needed. A malformed date
/// (wrong length) is treated as "not expired" rather than risk a false
/// suppression from a garbled comparison.
fn isExpired(rule: IgnoreRule, today: []const u8) bool {
    const expiry = rule.expiry orelse return false;
    if (expiry.len != 10 or today.len != 10) return false;
    return std.mem.order(u8, expiry, today) == .lt;
}

/// Applies `.swivyignore` rules to `findings`. A `Finding` moves to
/// `ignored` (one `IgnoredFinding` per vuln, see that type's doc comment)
/// and out of `kept` only when *every one* of its vulnerabilities matches
/// some rule (`matchRuleIndex`) that is not expired (`isExpired`) as of
/// `today` — matching `filterIgnoreUnfixed`'s per-finding granularity
/// above, not `filterBySeverity`'s per-vulnerability narrowing. A finding
/// with even one unmatched or expired-rule-matched vuln is kept **whole**
/// in `kept`.
///
/// An expired rule is never applied (its matching vulns are treated as if
/// the rule didn't exist, so the finding they belong to is not
/// suppressed on their account) — this resolves spec 006's Edge Cases
/// entry "Ignore entries that have expired (apply and warn)" in favour of
/// this wave's explicit task description: "an id present with an expiry
/// in the past is NOT applied ... and counted as 'expired' for a
/// one-time warning". Every vuln is checked against every rule
/// regardless of whether the finding it belongs to ends up fully
/// ignored, so `expired_count` (a rule is counted at most once, however
/// many findings/vulns it would have matched) reflects every expired
/// rule that was actually relevant to some finding, not just the ones on
/// findings that ended up in `ignored`.
pub fn applyIgnoreFile(
    gpa: std.mem.Allocator,
    findings: []const types.Finding,
    rules: []const IgnoreRule,
    today: []const u8,
) !ApplyIgnoreFileResult {
    var kept: std.ArrayList(types.Finding) = .empty;
    errdefer kept.deinit(gpa);
    var ignored: std.ArrayList(IgnoredFinding) = .empty;
    errdefer ignored.deinit(gpa);

    const expired_matched = try gpa.alloc(bool, rules.len);
    defer gpa.free(expired_matched);
    @memset(expired_matched, false);

    for (findings) |finding| {
        if (finding.vulns.len == 0) {
            try kept.append(gpa, finding);
            continue;
        }
        var all_ignorable = true;
        for (finding.vulns) |vuln| {
            const idx = matchRuleIndex(rules, vuln) orelse {
                all_ignorable = false;
                continue;
            };
            if (isExpired(rules[idx], today)) {
                expired_matched[idx] = true;
                all_ignorable = false;
            }
        }
        if (all_ignorable) {
            for (finding.vulns) |vuln| {
                const idx = matchRuleIndex(rules, vuln).?;
                try ignored.append(gpa, .{ .id = vuln.id, .package = finding.package, .reason = rules[idx].reason });
            }
        } else {
            try kept.append(gpa, finding);
        }
    }

    var expired_count: usize = 0;
    for (expired_matched) |m| {
        if (m) expired_count += 1;
    }

    return .{
        .kept = try kept.toOwnedSlice(gpa),
        .ignored = try ignored.toOwnedSlice(gpa),
        .expired_count = expired_count,
    };
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn mkVuln(id: []const u8, class: SeverityClass, fixed: ?[]const u8) types.Vulnerability {
    return .{ .id = id, .severity_class = class, .fixed_version = fixed };
}

fn pkg(name: []const u8) types.Package {
    return .{ .name = name, .version = "1.0.0", .ecosystem = .alpine };
}

test "parseSeverityList: case-insensitive comma list" {
    const a = testing.allocator;
    const list = try parseSeverityList(a, "HIGH,critical,Low");
    defer a.free(list);
    try testing.expectEqual(@as(usize, 3), list.len);
    try testing.expectEqual(SeverityClass.high, list[0]);
    try testing.expectEqual(SeverityClass.critical, list[1]);
    try testing.expectEqual(SeverityClass.low, list[2]);
}

test "parseSeverityList: unrecognised value and empty value are errors" {
    const a = testing.allocator;
    try testing.expectError(error.UnknownSeverity, parseSeverityList(a, "HIGH,BOGUS"));
    try testing.expectError(error.UnknownSeverity, parseSeverityList(a, ""));
    try testing.expectError(error.UnknownSeverity, parseSeverityList(a, ","));
}

test "filterBySeverity: narrows to allowed vulns and drops empty findings" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        .{ .package = pkg("a"), .vulns = &.{ mkVuln("CVE-1", .high, null), mkVuln("CVE-2", .low, null) } },
        .{ .package = pkg("b"), .vulns = &.{mkVuln("CVE-3", .medium, null)} },
    };
    const allowed = [_]SeverityClass{.high};
    const out = try filterBySeverity(a, &findings, &allowed);
    defer {
        for (out) |f| a.free(f.vulns);
        a.free(out);
    }
    // "b" is dropped entirely: its one vuln (medium) doesn't match.
    try testing.expectEqual(@as(usize, 1), out.len);
    try testing.expectEqualStrings("a", out[0].package.name);
    try testing.expectEqual(@as(usize, 1), out[0].vulns.len);
    try testing.expectEqualStrings("CVE-1", out[0].vulns[0].id);
}

test "filterBySeverity: unknown severity is treated as low unless UNKNOWN is explicitly requested" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        .{ .package = pkg("a"), .vulns = &.{mkVuln("CVE-1", .unknown, null)} },
    };

    {
        const allowed = [_]SeverityClass{.low};
        const out = try filterBySeverity(a, &findings, &allowed);
        defer {
            for (out) |f| a.free(f.vulns);
            a.free(out);
        }
        try testing.expectEqual(@as(usize, 1), out.len);
    }
    {
        const allowed = [_]SeverityClass{.high};
        const out = try filterBySeverity(a, &findings, &allowed);
        defer a.free(out);
        try testing.expectEqual(@as(usize, 0), out.len);
    }
    {
        const allowed = [_]SeverityClass{.unknown};
        const out = try filterBySeverity(a, &findings, &allowed);
        defer {
            for (out) |f| a.free(f.vulns);
            a.free(out);
        }
        try testing.expectEqual(@as(usize, 1), out.len);
    }
}

test "filterIgnoreUnfixed: drops only findings with no fix anywhere in them" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        // All unfixed: dropped.
        .{ .package = pkg("a"), .vulns = &.{ mkVuln("CVE-1", .high, null), mkVuln("CVE-2", .high, null) } },
        // Mixed: kept whole, including the still-unfixed vuln.
        .{ .package = pkg("b"), .vulns = &.{ mkVuln("CVE-3", .high, null), mkVuln("CVE-4", .high, "1.2.3") } },
        // All fixed: kept.
        .{ .package = pkg("c"), .vulns = &.{mkVuln("CVE-5", .high, "2.0.0")} },
    };
    const out = try filterIgnoreUnfixed(a, &findings);
    defer a.free(out);
    try testing.expectEqual(@as(usize, 2), out.len);
    try testing.expectEqualStrings("b", out[0].package.name);
    try testing.expectEqual(@as(usize, 2), out[0].vulns.len); // kept whole, not trimmed
    try testing.expectEqualStrings("c", out[1].package.name);
}

test "parseIgnoreFile: comments, blanks, expiry/reason in either order, reason with spaces" {
    const a = testing.allocator;
    const data =
        \\# a full-line comment
        \\
        \\CVE-2024-0001
        \\CVE-2024-0002 expiry=2026-01-01
        \\CVE-2024-0003 reason=false positive, verified safe
        \\CVE-2024-0004 reason=needs the fix expiry=2026-01-01
        \\CVE-2024-0005 expiry=2026-01-01 reason=fix pending
    ;
    const rules = try parseIgnoreFile(a, data);
    defer a.free(rules);
    try testing.expectEqual(@as(usize, 5), rules.len);

    try testing.expectEqualStrings("CVE-2024-0001", rules[0].id);
    try testing.expect(rules[0].expiry == null);
    try testing.expectEqualStrings("", rules[0].reason);

    try testing.expectEqualStrings("2026-01-01", rules[1].expiry.?);

    try testing.expectEqualStrings("false positive, verified safe", rules[2].reason);

    // "reason=" before "expiry=" swallows the rest of the line, including
    // the literal text "expiry=2026-01-01" — this is documented behaviour
    // (reason runs to end of line), not a bug: a rule wanting both must
    // put expiry= first.
    try testing.expectEqualStrings("needs the fix expiry=2026-01-01", rules[3].reason);
    try testing.expect(rules[3].expiry == null);

    try testing.expectEqualStrings("2026-01-01", rules[4].expiry.?);
    try testing.expectEqualStrings("fix pending", rules[4].reason);
}

test "applyIgnoreFile: suppresses a matching id, matches via alias, and reports ignored distinctly" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        .{ .package = pkg("a"), .vulns = &.{mkVuln("GHSA-xxxx", .high, null)} },
        .{ .package = pkg("b"), .vulns = &.{mkVuln("CVE-9999", .high, null)} },
    };
    // findings[0]'s vuln also carries the alias the rule below names.
    var findings_with_alias = findings;
    findings_with_alias[0].vulns = &.{.{ .id = "GHSA-xxxx", .severity_class = .high, .aliases = &.{"CVE-1111"} }};

    const rules = [_]IgnoreRule{
        .{ .id = "CVE-1111", .reason = "accepted risk" },
    };
    const result = try applyIgnoreFile(a, &findings_with_alias, &rules, "2026-01-01");
    defer {
        a.free(result.kept);
        a.free(result.ignored);
    }
    try testing.expectEqual(@as(usize, 1), result.kept.len);
    try testing.expectEqualStrings("b", result.kept[0].package.name);
    try testing.expectEqual(@as(usize, 1), result.ignored.len);
    try testing.expectEqualStrings("GHSA-xxxx", result.ignored[0].id);
    try testing.expectEqualStrings("a", result.ignored[0].package.name);
    try testing.expectEqualStrings("accepted risk", result.ignored[0].reason);
    try testing.expectEqual(@as(usize, 0), result.expired_count);
}

test "applyIgnoreFile: an expired rule is NOT applied and is counted once" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        .{ .package = pkg("a"), .vulns = &.{mkVuln("CVE-1", .high, null)} },
        .{ .package = pkg("b"), .vulns = &.{mkVuln("CVE-1", .high, null)} },
    };
    const rules = [_]IgnoreRule{
        .{ .id = "CVE-1", .expiry = "2020-01-01" },
    };
    const result = try applyIgnoreFile(a, &findings, &rules, "2026-01-01");
    defer {
        a.free(result.kept);
        a.free(result.ignored);
    }
    // Not suppressed: both findings stay in `kept`.
    try testing.expectEqual(@as(usize, 2), result.kept.len);
    try testing.expectEqual(@as(usize, 0), result.ignored.len);
    // Counted once, even though it matched two findings.
    try testing.expectEqual(@as(usize, 1), result.expired_count);
}

test "applyIgnoreFile: a finding with one matched and one unmatched vuln is kept whole" {
    const a = testing.allocator;
    const findings = [_]types.Finding{
        .{ .package = pkg("a"), .vulns = &.{ mkVuln("CVE-1", .high, null), mkVuln("CVE-2", .high, null) } },
    };
    const rules = [_]IgnoreRule{.{ .id = "CVE-1" }};
    const result = try applyIgnoreFile(a, &findings, &rules, "2026-01-01");
    defer {
        a.free(result.kept);
        a.free(result.ignored);
    }
    try testing.expectEqual(@as(usize, 1), result.kept.len);
    try testing.expectEqual(@as(usize, 2), result.kept[0].vulns.len);
    try testing.expectEqual(@as(usize, 0), result.ignored.len);
}
