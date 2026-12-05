//! CycloneDX 1.6 JSON BOM writer (spec 006 US3, T010).
//!
//! `write` is a pure function over a scan's package inventory and its
//! `[]types.Finding` — no `Io`, no wall clock, no allocation the caller
//! doesn't own (plan.md: "filters and format writers are pure functions
//! over `[]Finding`"). The caller supplies `timestamp` (an ISO-8601 UTC
//! string) and `tool_version` so this file's tests never need a clock and
//! a future `main.zig`/`report.zig` integration (T011) is free to source
//! both however it likes (mirrors `main.zig`'s own `todayDate` helper,
//! which for the same reason keeps `policy.zig` clock-free).
//!
//! ## bom-ref scheme (spec 006 clarification)
//!
//! `pkg:<type>/<name>@<version>` — PURL-shaped, not a strict PURL for
//! ecosystems with no registered PURL type. `<type>` (`purlType` below):
//!
//!   - `npm`, `pypi`, `maven` — the ecosystem's own lowercase name doubles
//!     as its real, registered PURL type.
//!   - `rubygems` → `gem`, `go` → `golang`, `crates_io` → `cargo` — these
//!     three ecosystems' PURL types are spelled differently from this
//!     enum's own Zig identifier, so the real registered type is used
//!     rather than the identifier text.
//!   - `debian` → `deb` — PURL's actual registered type for Debian
//!     packages.
//!   - `alpine` → `alpine`, `rpm` → `rpm` — the three OS families have no
//!     PURL type this codebase can fill in correctly without qualifiers
//!     this scanner doesn't track today (`apk`'s and `rpm`'s registered
//!     PURL types both expect a `distro` qualifier, e.g. `distro=3.20`,
//!     to disambiguate the packaging repo; swivy doesn't thread the detected
//!     OS release into this writer). Kept as reasonable, stable,
//!     non-strict identifiers instead of a technically-registered but
//!     under-qualified PURL that would misrepresent precision the scan
//!     doesn't have.
//!
//! `Component.purl` is set (equal to the bom-ref) only for the six
//! language ecosystems above, whose bom-ref is a real, complete PURL,
//! never for the three OS families' non-strict identifiers.
//!
//! Known simplification: package names are used verbatim, with no PURL
//! percent-encoding (e.g. an npm scoped package's `@scope/name` is not
//! re-encoded as `%40scope/name`). Every fixture and test package name in
//! this wave is encoding-safe; revisit if a real scan surfaces one that
//! isn't.

const std = @import("std");
const Io = std.Io;
const types = @import("../types.zig");

/// Real, registered PURL type for a language ecosystem; a reasonable
/// non-strict identifier for an OS family. See the file doc comment.
fn purlType(eco: types.Ecosystem) []const u8 {
    return switch (eco) {
        .alpine => "alpine",
        .debian => "deb",
        .rpm => "rpm",
        .npm => "npm",
        .pypi => "pypi",
        .maven => "maven",
        .rubygems => "gem",
        .go => "golang",
        .crates_io => "cargo",
    };
}

/// True when `purlType`'s identifier is a real, complete PURL type (so
/// the bom-ref doubles as `Component.purl`), false for the three OS
/// families (see the file doc comment).
fn isRealPurlType(eco: types.Ecosystem) bool {
    return switch (eco) {
        .alpine, .debian, .rpm => false,
        .npm, .pypi, .maven, .rubygems, .go, .crates_io => true,
    };
}

fn bomRef(allocator: std.mem.Allocator, pkg: types.Package) ![]const u8 {
    return std.fmt.allocPrint(allocator, "pkg:{s}/{s}@{s}", .{ purlType(pkg.ecosystem), pkg.name, pkg.version });
}

fn severityString(sc: @FieldType(types.Vulnerability, "severity_class")) []const u8 {
    return switch (sc) {
        .unknown => "unknown",
        .low => "low",
        .medium => "medium",
        .high => "high",
        .critical => "critical",
    };
}

/// CycloneDX `rating.method` from a CVSS vector's `CVSS:x.y` prefix.
/// `null` when there is no vector at all (e.g. a distro-only severity
/// with no CVSS backing it); `"other"` for a vector whose version this
/// writer doesn't recognise, rather than silently dropping the method.
fn methodFor(vector: []const u8) ?[]const u8 {
    if (vector.len == 0) return null;
    if (std.mem.startsWith(u8, vector, "CVSS:3.0")) return "CVSSv3";
    if (std.mem.startsWith(u8, vector, "CVSS:3.1")) return "CVSSv31";
    if (std.mem.startsWith(u8, vector, "CVSS:4.0")) return "CVSSv4";
    return "other";
}

const Tool = struct {
    type: []const u8 = "application",
    name: []const u8 = "swivy",
    version: []const u8,
};

const Metadata = struct {
    timestamp: []const u8,
    tools: struct { components: []const Tool },
};

const Component = struct {
    type: []const u8 = "library",
    @"bom-ref": []const u8,
    name: []const u8,
    version: []const u8,
    /// Equal to `bom-ref` for a real PURL type, `null` otherwise (see the
    /// file doc comment) — never a *different* string from the bom-ref,
    /// so a reader can't observe two different identifiers for one
    /// component.
    purl: ?[]const u8 = null,
};

/// One rating per severity source (spec 006's T010 instructions). Today
/// `types.Vulnerability` carries one collapsed severity (whichever of
/// CVSS-derived or distro-specific won at match time — see
/// `db/match.zig`/`osv.zig`), never a list of per-source values, so
/// `buildRatings` always returns exactly one entry; the array shape is
/// kept (rather than a single optional field) so a future
/// multi-source `Vulnerability` needs no BOM-shape change here.
const Rating = struct {
    score: ?f32 = null,
    severity: []const u8,
    method: ?[]const u8 = null,
    vector: ?[]const u8 = null,
};

const Affect = struct { ref: []const u8 };

const VulnSource = struct { name: []const u8 = "OSV" };

const VulnEntry = struct {
    id: []const u8,
    source: VulnSource = .{},
    ratings: []const Rating,
    description: ?[]const u8 = null,
    affects: []const Affect,
};

const Bom = struct {
    bomFormat: []const u8 = "CycloneDX",
    specVersion: []const u8 = "1.6",
    version: u32 = 1,
    metadata: Metadata,
    components: []const Component,
    vulnerabilities: []const VulnEntry,
};

fn buildRatings(allocator: std.mem.Allocator, vuln: types.Vulnerability) ![]const Rating {
    const rating = Rating{
        .score = vuln.cvss_score,
        .severity = severityString(vuln.severity_class),
        .method = methodFor(vuln.cvss_vector),
        .vector = if (vuln.cvss_vector.len == 0) null else vuln.cvss_vector,
    };
    return allocator.dupe(Rating, &[_]Rating{rating});
}

/// Accumulates one advisory's `affects[]` list (deduped by bom-ref) plus
/// the `Vulnerability` payload (from whichever finding first mentioned
/// this id) used to build its `ratings`/`description`.
const VulnAgg = struct {
    vuln: types.Vulnerability,
    affects: std.ArrayList(Affect) = .empty,
};

/// Writes a CycloneDX 1.6 JSON BOM to `w`: one `components[]` entry per
/// distinct package in `packages`, one `vulnerabilities[]` entry per
/// distinct advisory id referenced from `findings` (not one per finding —
/// an advisory affecting several packages lists them all once, under its
/// own `affects[]`). `allocator` is expected to be an arena; every
/// allocation this function makes is left for the caller to free
/// (Constitution VI).
pub fn write(
    allocator: std.mem.Allocator,
    w: *Io.Writer,
    packages: []const types.Package,
    findings: []const types.Finding,
    timestamp: []const u8,
    tool_version: []const u8,
) !void {
    var components: std.StringArrayHashMapUnmanaged(Component) = .empty;
    for (packages) |pkg| {
        const ref = try bomRef(allocator, pkg);
        const gop = try components.getOrPut(allocator, ref);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{
                .@"bom-ref" = ref,
                .name = pkg.name,
                .version = pkg.version,
                .purl = if (isRealPurlType(pkg.ecosystem)) ref else null,
            };
        }
    }

    var vulns: std.StringArrayHashMapUnmanaged(VulnAgg) = .empty;
    for (findings) |finding| {
        const ref = try bomRef(allocator, finding.package);
        for (finding.vulns) |vuln| {
            const gop = try vulns.getOrPut(allocator, vuln.id);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{ .vuln = vuln };
            }
            var already_affected = false;
            for (gop.value_ptr.affects.items) |a| {
                if (std.mem.eql(u8, a.ref, ref)) {
                    already_affected = true;
                    break;
                }
            }
            if (!already_affected) try gop.value_ptr.affects.append(allocator, .{ .ref = ref });
        }
    }

    const vuln_entries = try allocator.alloc(VulnEntry, vulns.count());
    for (vulns.values(), vuln_entries) |agg, *entry| {
        entry.* = .{
            .id = agg.vuln.id,
            .ratings = try buildRatings(allocator, agg.vuln),
            .description = if (agg.vuln.summary.len > 0) agg.vuln.summary else null,
            .affects = agg.affects.items,
        };
    }

    var s: std.json.Stringify = .{
        .writer = w,
        .options = .{ .whitespace = .indent_2, .emit_null_optional_fields = false },
    };
    try s.write(Bom{
        .metadata = .{
            .timestamp = timestamp,
            .tools = .{ .components = &.{.{ .version = tool_version }} },
        },
        .components = components.values(),
        .vulnerabilities = vuln_entries,
    });
    try w.writeByte('\n');
}

// --- tests -------------------------------------------------------------

const testing = std.testing;

test "write emits the required top-level CycloneDX shape" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = [_]types.Finding{.{
        .package = .{ .name = "openssl", .version = "1.1.1-r0", .ecosystem = .alpine },
        .vulns = &.{.{
            .id = "CVE-2024-0001",
            .severity_class = .high,
            .cvss_score = 7.5,
            .cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            .summary = "example advisory",
        }},
    }};
    const packages = [_]types.Package{findings[0].package};

    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, &packages, &findings, "2026-09-25T00:00:00Z", "0.0.0");

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;

    try testing.expectEqualStrings("CycloneDX", root.get("bomFormat").?.string);
    try testing.expectEqualStrings("1.6", root.get("specVersion").?.string);
    try testing.expectEqual(@as(i64, 1), root.get("version").?.integer);

    const components = root.get("components").?.array;
    try testing.expectEqual(@as(usize, 1), components.items.len);
    const comp = components.items[0].object;
    try testing.expectEqualStrings("library", comp.get("type").?.string);
    try testing.expectEqualStrings("pkg:alpine/openssl@1.1.1-r0", comp.get("bom-ref").?.string);
    try testing.expectEqualStrings("openssl", comp.get("name").?.string);
    try testing.expectEqualStrings("1.1.1-r0", comp.get("version").?.string);
    // alpine is a non-strict identifier (file doc comment): no `purl`.
    try testing.expect(comp.get("purl") == null);

    const vulns = root.get("vulnerabilities").?.array;
    try testing.expectEqual(@as(usize, 1), vulns.items.len);
    const vuln = vulns.items[0].object;
    try testing.expectEqualStrings("CVE-2024-0001", vuln.get("id").?.string);
    try testing.expectEqualStrings("OSV", vuln.get("source").?.object.get("name").?.string);
    try testing.expectEqualStrings("example advisory", vuln.get("description").?.string);
    const ratings = vuln.get("ratings").?.array;
    try testing.expectEqual(@as(usize, 1), ratings.items.len);
    const rating = ratings.items[0].object;
    try testing.expectEqualStrings("high", rating.get("severity").?.string);
    try testing.expectApproxEqAbs(@as(f64, 7.5), rating.get("score").?.float, 0.0001);
    try testing.expectEqualStrings("CVSSv31", rating.get("method").?.string);
    const affects = vuln.get("affects").?.array;
    try testing.expectEqual(@as(usize, 1), affects.items.len);
    try testing.expectEqualStrings("pkg:alpine/openssl@1.1.1-r0", affects.items[0].object.get("ref").?.string);
}

test "one advisory affecting two packages lists both under affects[], and every ref matches a component" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkg_a: types.Package = .{ .name = "libfoo", .version = "1.0.0", .ecosystem = .npm };
    const pkg_b: types.Package = .{ .name = "libfoo-server", .version = "2.0.0", .ecosystem = .npm };
    const shared_vuln = types.Vulnerability{
        .id = "GHSA-shared-0001",
        .severity_class = .critical,
        .cvss_score = 9.8,
    };
    const findings = [_]types.Finding{
        .{ .package = pkg_a, .vulns = &.{shared_vuln} },
        .{ .package = pkg_b, .vulns = &.{shared_vuln} },
    };
    const packages = [_]types.Package{ pkg_a, pkg_b };

    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, &packages, &findings, "2026-09-25T00:00:00Z", "0.0.0");

    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value.object;

    const components = root.get("components").?.array;
    try testing.expectEqual(@as(usize, 2), components.items.len);
    var component_refs: std.StringHashMapUnmanaged(void) = .empty;
    defer component_refs.deinit(gpa);
    for (components.items) |c| {
        try component_refs.put(gpa, c.object.get("bom-ref").?.string, {});
        // npm is a real PURL type: purl equals the bom-ref.
        try testing.expectEqualStrings(c.object.get("bom-ref").?.string, c.object.get("purl").?.string);
    }

    const vulns = root.get("vulnerabilities").?.array;
    // One advisory, not one per finding.
    try testing.expectEqual(@as(usize, 1), vulns.items.len);
    const affects = vulns.items[0].object.get("affects").?.array;
    try testing.expectEqual(@as(usize, 2), affects.items.len);
    for (affects.items) |a| {
        const ref = a.object.get("ref").?.string;
        // No dangling reference: every affects[].ref names a real component.
        try testing.expect(component_refs.contains(ref));
    }
}

test "purlType and isRealPurlType agree on which ecosystems get a purl field" {
    const language_ecosystems = [_]types.Ecosystem{ .npm, .pypi, .maven, .rubygems, .go, .crates_io };
    for (language_ecosystems) |eco| try testing.expect(isRealPurlType(eco));
    const os_families = [_]types.Ecosystem{ .alpine, .debian, .rpm };
    for (os_families) |eco| try testing.expect(!isRealPurlType(eco));

    try testing.expectEqualStrings("gem", purlType(.rubygems));
    try testing.expectEqualStrings("golang", purlType(.go));
    try testing.expectEqualStrings("cargo", purlType(.crates_io));
    try testing.expectEqualStrings("deb", purlType(.debian));
}
