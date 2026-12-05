//! CycloneDX 1.6 JSON and SPDX 2.3 JSON readers (spec 009 US3, T008/T009):
//! turns an existing SBOM document straight into `[]types.Package`, and
//! `scan` feeds that inventory directly into the same Stage 3 match/report
//! tail every other scan source (`scanner.scanImageTar`/
//! `scanImageOciLayout`, `fswalk.walkTree`) already uses, via
//! `scanner.mergeAndScan` — no `MetadataSink`, no walk: an SBOM already
//! names its packages, so there is nothing left to classify.
//!
//! ## purl / bom-ref scheme (reverses `report/cyclonedx.zig`'s writer)
//!
//! `report/cyclonedx.zig`'s doc comment records exactly how wave 6's
//! writer builds `pkg:<type>/<name>@<version>` — `bomRef` for *every*
//! package, `Component.purl` (same string) only for the six language
//! ecosystems whose `<type>` is a real, registered PURL type (`npm`,
//! `pypi`, `maven`, `gem`, `golang`, `cargo`); the three OS families
//! (`alpine`, `deb`, `rpm`) get a bom-ref but never a `purl` field, since
//! their PURL types would need a `distro` qualifier this scanner doesn't
//! track. Reversing that exactly (so a round-trip through swivy's own output
//! loses nothing, spec 009 SC-003) means this reader cannot treat `purl`
//! as the only source of a package's identity: for a component with no
//! `purl` (every OS-family package swivy itself ever writes), it falls back
//! to `bom-ref`, parsed with the exact same `pkg:<type>/<name>@<version>`
//! grammar. Only when *neither* field decodes to a `<type>` this file's
//! `ecosystemForPurlType` recognises is a component/package counted
//! `unsupported` (never silently dropped — spec.md's Edge Cases and User
//! Story 3 acceptance scenario 2).
//!
//! `ecosystemForPurlType` is the literal reverse of that file's
//! `purlType`: `alpine`->`.alpine`, `deb`->`.debian`, `rpm`->`.rpm`,
//! `npm`->`.npm`, `pypi`->`.pypi`, `maven`->`.maven`, `gem`->`.rubygems`,
//! `golang`->`.go`, `cargo`->`.crates_io`. Any other `<type>` string
//! (e.g. a third-party document's `pkg:conda/...`, `pkg:nuget/...`) maps
//! to nothing and is counted unsupported.
//!
//! ## Format auto-detection
//!
//! `bomFormat: "CycloneDX"` (CycloneDX) or `spdxVersion` (SPDX) at the
//! document's top level decides the format when `parse`'s `format_hint`
//! is `null`. A document with neither field is genuinely ambiguous: both
//! parsers are tried in turn (CycloneDX's `components` first, then
//! SPDX's `packages`) and, only if *both* fail to find their required
//! top-level array at all, `error.UnrecognizedSbomFormat` is returned
//! naming both underlying failures on `std.log.err` — never a silent
//! guess.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const scanner = @import("scanner.zig");
const report_cyclonedx = @import("report/cyclonedx.zig");

pub const Format = enum { cyclonedx, spdx };

pub const ParseResult = struct {
    packages: []const types.Package,
    /// Components/packages with no usable purl (CycloneDX: no `purl` and
    /// no `pkg:`-shaped `bom-ref`; SPDX: no `PACKAGE-MANAGER`/`purl`
    /// `externalRefs` entry) or a `<type>` this file doesn't map to a swivy
    /// `Ecosystem` — counted here, never included in `packages` (an
    /// unknown ecosystem can't be matched against anything) and never
    /// silently dropped without a trace (spec 009 FR-004, Edge Cases).
    unsupported: usize = 0,
};

/// purl `<type>` (the segment right after `pkg:`) -> swivy `Ecosystem`. The
/// exact reverse of `report/cyclonedx.zig`'s `purlType` — see this file's
/// doc comment and that file's for why each mapping is what it is.
fn ecosystemForPurlType(t: []const u8) ?types.Ecosystem {
    const table = .{
        .{ "alpine", types.Ecosystem.alpine },
        .{ "deb", types.Ecosystem.debian },
        .{ "rpm", types.Ecosystem.rpm },
        .{ "npm", types.Ecosystem.npm },
        .{ "pypi", types.Ecosystem.pypi },
        .{ "maven", types.Ecosystem.maven },
        .{ "gem", types.Ecosystem.rubygems },
        .{ "golang", types.Ecosystem.go },
        .{ "cargo", types.Ecosystem.crates_io },
    };
    inline for (table) |entry| {
        if (std.mem.eql(u8, t, entry[0])) return entry[1];
    }
    return null;
}

const ParsedPurl = struct {
    ecosystem: types.Ecosystem,
    name: []const u8,
    /// Empty when the purl carried no `@<version>` segment at all (spec
    /// 009 Edge Cases: "SBOM components without versions are reported as
    /// unmatched, not dropped" — the caller falls back to a plain
    /// name/version field, if any, before accepting an empty version).
    version: []const u8,
};

/// Parses a `pkg:<type>/<name>@<version>` string — a strict PURL, or
/// `report/cyclonedx.zig`'s non-strict `bom-ref` for an OS family, both
/// the same shape. Any `?`-qualifiers or `#`-subpath suffix is stripped
/// before the version split (this codebase's own writer never emits
/// either, but a hand-built or third-party document might); a namespace
/// segment before the final path component, if present, is kept as part
/// of `name` verbatim, since `types.Package` has no separate namespace
/// field. Returns `null` for anything not shaped like `pkg:<type>/...` or
/// whose `<type>` doesn't map to a swivy `Ecosystem` — the caller counts
/// that `unsupported`.
fn parsePurl(allocator: std.mem.Allocator, purl: []const u8) !?ParsedPurl {
    const prefix = "pkg:";
    if (!std.mem.startsWith(u8, purl, prefix)) return null;
    var rest = purl[prefix.len..];
    if (std.mem.indexOfAny(u8, rest, "?#")) |cut| rest = rest[0..cut];
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return null;
    const eco = ecosystemForPurlType(rest[0..slash]) orelse return null;
    const name_version = rest[slash + 1 ..];
    var name = name_version;
    var version: []const u8 = "";
    if (std.mem.lastIndexOfScalar(u8, name_version, '@')) |at| {
        name = name_version[0..at];
        version = name_version[at + 1 ..];
    }
    return .{
        .ecosystem = eco,
        .name = try allocator.dupe(u8, name),
        .version = try allocator.dupe(u8, version),
    };
}

/// `value.object.get(key)`'s string payload, or `null` when the key is
/// absent, not an object, or not a JSON string. Used throughout instead
/// of a typed struct because CycloneDX/SPDX documents carry many fields
/// this reader never needs, and `purl`/`bom-ref`/external refs are
/// genuinely optional per-entry.
fn jsonString(value: std.json.Value, key: []const u8) ?[]const u8 {
    const obj = switch (value) {
        .object => |o| o,
        else => return null,
    };
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn detectFormat(root: std.json.Value) ?Format {
    const obj = switch (root) {
        .object => |o| o,
        else => return null,
    };
    if (obj.get("bomFormat")) |v| {
        if (v == .string and std.mem.eql(u8, v.string, "CycloneDX")) return .cyclonedx;
    }
    if (obj.get("spdxVersion") != null) return .spdx;
    return null;
}

/// A CycloneDX component's usable identity: `purl` when present and
/// recognised, else `bom-ref` parsed the same way (see file doc comment
/// on why the fallback exists), else `null` (unsupported).
fn resolveComponent(allocator: std.mem.Allocator, comp: std.json.Value) !?ParsedPurl {
    if (jsonString(comp, "purl")) |p| {
        if (try parsePurl(allocator, p)) |parsed| return parsed;
    }
    if (jsonString(comp, "bom-ref")) |r| {
        if (try parsePurl(allocator, r)) |parsed| return parsed;
    }
    return null;
}

fn parseCycloneDx(allocator: std.mem.Allocator, root: std.json.Value) !ParseResult {
    const obj = switch (root) {
        .object => |o| o,
        else => return error.InvalidCycloneDx,
    };
    const components = switch (obj.get("components") orelse return error.MissingComponents) {
        .array => |a| a,
        else => return error.InvalidCycloneDx,
    };

    var packages: std.ArrayList(types.Package) = .empty;
    var unsupported: usize = 0;
    for (components.items) |comp| {
        // Only "library"-typed components are packages at all (spec 009
        // T008); a missing `type` is treated as the CycloneDX default
        // ("library"), matching wave 6's own writer, which always sets
        // it. Anything else (e.g. "application", the BOM's own root
        // component) is a different kind of entity entirely, not a
        // package this scan skipped — it is never counted `unsupported`.
        if (jsonString(comp, "type")) |t| {
            if (!std.mem.eql(u8, t, "library")) continue;
        }
        const resolved = try resolveComponent(allocator, comp) orelse {
            unsupported += 1;
            continue;
        };
        var version = resolved.version;
        if (version.len == 0) {
            if (jsonString(comp, "version")) |v| version = try allocator.dupe(u8, v);
        }
        try packages.append(allocator, .{
            .name = resolved.name,
            .version = version,
            .ecosystem = resolved.ecosystem,
        });
    }
    return .{ .packages = packages.items, .unsupported = unsupported };
}

fn parseSpdx(allocator: std.mem.Allocator, root: std.json.Value) !ParseResult {
    const obj = switch (root) {
        .object => |o| o,
        else => return error.InvalidSpdx,
    };
    const pkgs = switch (obj.get("packages") orelse return error.MissingPackages) {
        .array => |a| a,
        else => return error.InvalidSpdx,
    };

    var packages: std.ArrayList(types.Package) = .empty;
    var unsupported: usize = 0;
    for (pkgs.items) |pkg| {
        var purl: ?[]const u8 = null;
        if (jsonString(pkg, "name") == null) {
            // No `name` at all isn't a valid SPDX package; skip it as
            // unsupported rather than crash on a malformed document.
            unsupported += 1;
            continue;
        }
        const refs = switch (pkg) {
            .object => |o| o.get("externalRefs"),
            else => null,
        };
        if (refs) |r| {
            if (r == .array) {
                for (r.array.items) |ref| {
                    const category = jsonString(ref, "referenceCategory") orelse continue;
                    const ref_type = jsonString(ref, "referenceType") orelse continue;
                    if (std.mem.eql(u8, category, "PACKAGE-MANAGER") and std.mem.eql(u8, ref_type, "purl")) {
                        purl = jsonString(ref, "referenceLocator");
                        break;
                    }
                }
            }
        }
        const resolved = blk: {
            const p = purl orelse break :blk null;
            break :blk try parsePurl(allocator, p);
        } orelse {
            unsupported += 1;
            continue;
        };
        var version = resolved.version;
        if (version.len == 0) {
            if (jsonString(pkg, "versionInfo")) |v| version = try allocator.dupe(u8, v);
        }
        try packages.append(allocator, .{
            .name = resolved.name,
            .version = version,
            .ecosystem = resolved.ecosystem,
        });
    }
    return .{ .packages = packages.items, .unsupported = unsupported };
}

/// Parses a CycloneDX 1.6 JSON or SPDX 2.3 JSON document into `[]types.Package`
/// plus an unsupported-entry count (spec 009 FR-004). `allocator` is
/// expected to be an arena the caller owns (Constitution VI) — every
/// package name/version this returns is duped into it, independent of
/// `data`'s own lifetime. `format_hint`, when given, skips auto-detection
/// entirely (and a document not shaped like that format fails with a
/// named error rather than silently falling back). See the file doc
/// comment for the auto-detection and purl/bom-ref rules.
pub fn parse(allocator: std.mem.Allocator, data: []const u8, format_hint: ?Format) !ParseResult {
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, data, .{});
    defer parsed.deinit();

    if (format_hint) |f| return switch (f) {
        .cyclonedx => parseCycloneDx(allocator, parsed.value),
        .spdx => parseSpdx(allocator, parsed.value),
    };

    if (detectFormat(parsed.value)) |f| return switch (f) {
        .cyclonedx => parseCycloneDx(allocator, parsed.value),
        .spdx => parseSpdx(allocator, parsed.value),
    };

    // Ambiguous: neither `bomFormat` nor `spdxVersion` was present. Try
    // both shapes rather than guessing; only when neither's required
    // top-level array is even present does this give up, naming both
    // failures.
    return parseCycloneDx(allocator, parsed.value) catch |cdx_err| {
        return parseSpdx(allocator, parsed.value) catch |spdx_err| {
            std.log.warn(
                "could not recognise SBOM format: not CycloneDX ({t}) and not SPDX ({t})",
                .{ cdx_err, spdx_err },
            );
            return error.UnrecognizedSbomFormat;
        };
    };
}

/// Feeds an SBOM's already-parsed package inventory into the same Stage 3
/// match/report tail every other scan source shares (spec 009 T009): one
/// synthetic `scanner.LayerSlot`, its `md.lang_packages` holding `packages`
/// verbatim (no whiteouts, no package databases, no os-release — an SBOM
/// has none of those to contribute), handed straight to
/// `scanner.mergeAndScan`. This is deliberately not a new copy of Stage
/// 3's matching logic: `mergeAndScan`'s "concatenate every slot's
/// `lang_packages`" merge rule already does exactly what an SBOM source
/// needs (no walk, no whiteout/"highest layer wins" resolution — an SBOM
/// names installed packages directly, the same way a layer's language
/// analyzers already do), so this function is the "small new
/// orchestration function" the plan allows for, not a fork of
/// `scanImageTar`'s whole pipeline.
pub fn scan(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    packages: []const types.Package,
    options: scanner.Options,
) !scanner.ScanResult {
    var counter: scanner.CountingAllocator = .{ .child = result_arena };
    const arena = if (options.timings) counter.allocator() else result_arena;
    const timings: ?scanner.Timings = if (options.timings) .{} else null;
    const last: Io.Timestamp = if (options.timings) Io.Clock.awake.now(io) else .zero;

    var slot: scanner.LayerSlot = .{ .arena = .init(gpa) };
    defer slot.arena.deinit();
    try slot.md.lang_packages.appendSlice(slot.arena.allocator(), packages);

    const slots = [_]scanner.LayerSlot{slot};
    var result = try scanner.mergeAndScan(arena, gpa, io, &slots, options, timings, last);
    if (result.timings) |*t| t.alloc_bytes = counter.bytes;
    return result;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const db_testutil = @import("db/testutil.zig");

test "parsePurl: strict purl and non-strict bom-ref both decode, qualifiers/subpath stripped" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const npm = (try parsePurl(arena, "pkg:npm/left-pad@1.3.0")).?;
    try testing.expectEqual(types.Ecosystem.npm, npm.ecosystem);
    try testing.expectEqualStrings("left-pad", npm.name);
    try testing.expectEqualStrings("1.3.0", npm.version);

    // OS-family bom-ref (never a `purl` in swivy's own output): same grammar.
    const alpine = (try parsePurl(arena, "pkg:alpine/musl@1.2.5-r0")).?;
    try testing.expectEqual(types.Ecosystem.alpine, alpine.ecosystem);
    try testing.expectEqualStrings("musl", alpine.name);
    try testing.expectEqualStrings("1.2.5-r0", alpine.version);

    // Qualifiers/subpath stripped before the version split.
    const qualified = (try parsePurl(arena, "pkg:cargo/foo@1.0.0?repository_url=https://example.com#sub/path")).?;
    try testing.expectEqual(types.Ecosystem.crates_io, qualified.ecosystem);
    try testing.expectEqualStrings("foo", qualified.name);
    try testing.expectEqualStrings("1.0.0", qualified.version);

    // No version segment at all: empty, not an error.
    const no_version = (try parsePurl(arena, "pkg:golang/example.com/mod@")).?;
    try testing.expectEqualStrings("", no_version.version);

    // Unrecognised type and malformed strings both decode to null.
    try testing.expectEqual(@as(?ParsedPurl, null), try parsePurl(arena, "pkg:conda/foo@1.0.0"));
    try testing.expectEqual(@as(?ParsedPurl, null), try parsePurl(arena, "not-a-purl"));
}

test "parse: CycloneDX fixture - purl preferred, non-library skipped, unrecognised type counted unsupported" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try Io.Dir.cwd().readFileAlloc(io, "testdata/sbom/cyclonedx-basic.json", arena, .unlimited);
    const result = try parse(arena, data, null);

    try testing.expectEqual(@as(usize, 2), result.packages.len);
    try testing.expectEqual(@as(usize, 1), result.unsupported);

    var found_npm = false;
    var found_pypi = false;
    for (result.packages) |p| {
        if (p.ecosystem == .npm) {
            try testing.expectEqualStrings("left-pad", p.name);
            try testing.expectEqualStrings("1.3.0", p.version);
            found_npm = true;
        } else if (p.ecosystem == .pypi) {
            try testing.expectEqualStrings("requests", p.name);
            try testing.expectEqualStrings("2.31.0", p.version);
            found_pypi = true;
        }
    }
    try testing.expect(found_npm);
    try testing.expect(found_pypi);
}

test "parse: SPDX fixture - purl via externalRefs, missing/unrecognised purl counted unsupported" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try Io.Dir.cwd().readFileAlloc(io, "testdata/sbom/spdx-basic.json", arena, .unlimited);
    const result = try parse(arena, data, null);

    try testing.expectEqual(@as(usize, 2), result.packages.len);
    try testing.expectEqual(@as(usize, 2), result.unsupported);

    var found_npm = false;
    var found_pypi = false;
    for (result.packages) |p| {
        if (p.ecosystem == .npm) {
            try testing.expectEqualStrings("left-pad", p.name);
            try testing.expectEqualStrings("1.3.0", p.version);
            found_npm = true;
        } else if (p.ecosystem == .pypi) {
            try testing.expectEqualStrings("requests", p.name);
            try testing.expectEqualStrings("2.31.0", p.version);
            found_pypi = true;
        }
    }
    try testing.expect(found_npm);
    try testing.expect(found_pypi);
}

test "parse: ambiguous document (neither bomFormat nor spdxVersion) tries both, errors clearly when neither shape matches" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectError(error.UnrecognizedSbomFormat, parse(arena, "{\"unrelated\":true}", null));

    // A CycloneDX-shaped document with neither marker field still parses
    // (the try-both fallback), since "components" alone is enough.
    const result = try parse(arena, "{\"components\":[{\"type\":\"library\",\"purl\":\"pkg:npm/foo@1.0.0\"}]}", null);
    try testing.expectEqual(@as(usize, 1), result.packages.len);
}

fn dbTmpDirPath(buf: []u8, tmp: *testing.TmpDir) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
}

test "round-trip: alpine tar scan -> CycloneDX write -> sbom.parse -> sbom.scan reproduces the same findings (SC-003)" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try db_testutil.buildFixtureDb(gpa, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Alpine",
            .default_scheme = .apk,
            .ecos = &.{.{ .name = "Alpine:v3.20", .scheme = .apk }},
            .packages = &.{.{
                .name = "musl",
                .runs = &.{.{ .eco_id = 0, .scheme = .apk, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.2.5-r1" }, .scheme = .apk }} }},
            }},
            .advisories = &.{.{ .id = "CVE-2099-0001" }},
        }},
    });

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_path = try dbTmpDirPath(&path_buf, &tmp);

    // `db_max_age_ns` is maxed out so the fixture's zero `built_unix_ns`
    // (`db_testutil.buildFixtureDb`'s default) never reads as stale — this
    // test only needs a real, matchable local database offline
    // (Constitution IV), not a realistic build timestamp.
    const options: scanner.Options = .{ .db_dir = db_path, .db_max_age_ns = std.math.maxInt(u64) };

    const original = try scanner.scanImageTar(arena, gpa, io, "testdata/alpine/image.tar", options);
    try testing.expectEqual(@as(usize, 2), original.packages.len);
    try testing.expectEqual(@as(usize, 1), original.findings.len);
    try testing.expectEqualStrings("musl", original.findings[0].package.name);

    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try report_cyclonedx.write(arena, &out.writer, original.packages, original.findings, "2026-09-26T00:00:00Z", "0.0.0");

    const parsed = try parse(arena, out.written(), null);
    try testing.expectEqual(@as(usize, 0), parsed.unsupported);
    try testing.expectEqual(original.packages.len, parsed.packages.len);

    const rescanned = try scan(arena, gpa, io, parsed.packages, options);
    try testing.expectEqual(original.findings.len, rescanned.findings.len);
    try testing.expectEqualStrings(original.findings[0].package.name, rescanned.findings[0].package.name);
    try testing.expectEqual(@as(usize, 1), rescanned.findings[0].vulns.len);
    try testing.expectEqualStrings(original.findings[0].vulns[0].id, rescanned.findings[0].vulns[0].id);
}
