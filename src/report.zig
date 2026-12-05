//! Output formatting for scan results.
//!
//! Spec 006 T011: `Format` gains `.sarif`/`.cyclonedx`, dispatching to
//! `report/sarif.zig`/`report/cyclonedx.zig` (T009/T010, already landed);
//! the JSON report gains a top-level `schema_version` key (FR-002,
//! `docs/report-schema.md`); `main.zig` owns `--output`/`--quiet` (where
//! the bytes below go, and whether a redundant table summary also prints)
//! since this file has no `Io` handle of its own.
//!
//! Spec 006 T013 (US4): the table writer groups findings by target (OS
//! packages first, then each distinct language-ecosystem package path —
//! `types.Package.path`, spec 005 FR-006) and, within a target, sorts by
//! severity (critical > high > medium > low > unknown) then package name.
//! Rows are per-(package, vulnerability) pair, not per-package, because a
//! single package can carry vulnerabilities of differing severity and
//! differing fixed versions (spec's Edge Cases) — a per-package row can't
//! show either column accurately.

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");
const scanner = @import("scanner.zig");
const sarif = @import("report/sarif.zig");
const cyclonedx = @import("report/cyclonedx.zig");

/// JSON report shape version (spec 006 FR-002). The implicit pre-wave-6
/// shape (no `schema_version` key at all) is retroactively "1"; this is
/// the first version that says so explicitly. Every field this wave adds
/// to `types.Vulnerability` carries a zero-value default (additive-only,
/// `docs/report-schema.md`), so a version-1 consumer that ignores unknown
/// keys parses a version-2 report unchanged. A future breaking change
/// bumps this integer and is called out in `CLAUDE.md`.
pub const schema_version = 2;

pub const Format = enum { table, json, sarif, cyclonedx };

/// Which kind of thing a scan targeted (spec 009 FR-005): every source
/// that already existed before this wave (a `docker save` tarball, an OCI
/// layout directory, `--from docker`, a direct registry pull) is `.image`
/// — unchanged in substance, just now named in the output; `.fs` is a
/// `--fs <dir>` directory walk; `.repo` is a `--repo <path|url>` git
/// working tree or shallow clone; `.sbom` is a `--sbom <file>` SBOM
/// document read directly, matching spec.md's `TargetSource` key entity
/// ("image | fs | repo | sbom"). `.sbom` carries no `commit` (an SBOM
/// document has no working tree to resolve one from — see `Target.commit`).
pub const TargetKind = enum { image, fs, repo, sbom };

/// The scan's origin, threaded into `WriteOptions` (`main.zig`'s `runScan`
/// fills this in once it knows which source ran) and — when set — printed/
/// serialized alongside the report (spec 009 FR-005). `null`
/// (`WriteOptions.target`'s default) reproduces the exact pre-wave-9 shape:
/// no target line in the table, no `target` key in the JSON — see
/// `writeJson`'s doc comment for why the key is omitted entirely rather
/// than written `null`, the same convention `timings`/`ignored` already
/// use (`docs/report-schema.md`).
pub const Target = struct {
    kind: TargetKind,
    /// The image reference/tarball path/OCI-layout directory/`--fs`
    /// directory/`--repo` path-or-url, exactly as given on the command
    /// line — for a `--repo <url>` clone, this is the original URL, never
    /// the scratch directory the clone was checked out into (which
    /// `main.zig` deletes once the scan finishes, so recording it here
    /// would name a path that no longer exists by the time a reader sees
    /// the report).
    path: []const u8,
    /// `git rev-parse HEAD` for a `.repo` target, when `main.zig` could
    /// determine one (best-effort — see `scanRepo`'s doc comment). `null`
    /// for every other target kind, and for a `.repo` target that wasn't
    /// actually a git repository or whose HEAD couldn't be resolved.
    commit: ?[]const u8 = null,
};

const SeverityClass = @FieldType(types.Vulnerability, "severity_class");

/// Extra inputs the newer formats need beyond `scanner.ScanResult` itself.
/// One struct rather than growing `write`'s positional parameter list per
/// format: every caller already computes all three once per scan
/// regardless of which format is selected, and `table`/`json` simply
/// ignore the fields that aren't theirs (`color` is `.table`-only;
/// `tool_version`/`timestamp` are `.sarif`/`.cyclonedx`-only).
pub const WriteOptions = struct {
    /// ANSI-colour the table's SEVERITY column (spec 006 T013/US4).
    /// `report.zig` has no `Io` handle and no `--no-progress` flag of its
    /// own, so the caller decides this (TTY check via `Io.File.isTty`,
    /// ANDed with `!no_progress`) and passes the answer down.
    color: bool = false,
    /// SARIF `tool.driver.version` / CycloneDX `metadata.tools[0].version`.
    tool_version: []const u8 = "0.0.0",
    /// CycloneDX `metadata.timestamp` (ISO-8601 UTC). Ignored by every
    /// other format.
    timestamp: []const u8 = "",
    /// The scan's target (spec 009 FR-005): `.table` prints a "target:"
    /// line and `.json` gains a top-level `target` key when set; `null`
    /// (the default) reproduces the exact pre-wave-9 output for both.
    /// `.sarif`/`.cyclonedx` don't read this yet — FR-005 also asks for
    /// those two, left for a follow-up that touches
    /// `report/sarif.zig`/`report/cyclonedx.zig` themselves.
    target: ?Target = null,
};

/// Writes `result` to `w` in `format`. `arena` backs the `.table` writer's
/// grouping/sort scratch state and `.sarif`/`.cyclonedx`'s own scratch
/// allocations (see their doc comments) — nothing returned escapes it;
/// `.json` needs no allocation beyond what `w` itself buffers.
pub fn write(arena: std.mem.Allocator, w: *Io.Writer, result: scanner.ScanResult, format: Format, opts: WriteOptions) !void {
    switch (format) {
        .table => try writeTable(arena, w, result, opts.color, opts.target),
        .json => try writeJson(w, result, opts.target),
        .sarif => try sarif.write(arena, w, result.findings, opts.tool_version),
        .cyclonedx => try cyclonedx.write(arena, w, result.packages, result.findings, opts.timestamp, opts.tool_version),
    }
}

/// SARIF `error`/`warning`/`note` reuses this same critical>high>medium>low
/// bucket ordering (see `report/sarif.zig`'s `levelFor`); this file's own
/// use is purely for table sort order and the printed label, not a level.
fn severityLabel(class: SeverityClass) []const u8 {
    return switch (class) {
        .unknown => "UNKNOWN",
        .low => "LOW",
        .medium => "MEDIUM",
        .high => "HIGH",
        .critical => "CRITICAL",
    };
}

/// ANSI 16-colour code for a severity bucket (spec's Assumptions: ANSI
/// 16-colour only). `.unknown` gets no colour — left at the terminal's
/// default rather than a sixth colour, since "no severity data" isn't a
/// distinct alert level the way low/medium/high/critical are.
fn severityColor(class: SeverityClass) []const u8 {
    return switch (class) {
        .critical => "\x1b[1;31m", // bold red
        .high => "\x1b[31m", // red
        .medium => "\x1b[33m", // yellow
        .low => "\x1b[34m", // blue
        .unknown => "",
    };
}
const ansi_reset = "\x1b[0m";

const Row = struct {
    package: types.Package,
    vuln: types.Vulnerability,
};

/// OS packages (`Package.path == ""`, spec 005 FR-006 — apk/dpkg/rpm never
/// record a per-package source location) sort before every named path;
/// named paths sort lexically among themselves.
fn targetKeyLessThan(_: void, a: []const u8, b: []const u8) bool {
    if (a.len == 0) return b.len != 0;
    if (b.len == 0) return false;
    return std.mem.order(u8, a, b) == .lt;
}

/// Severity (critical>high>medium>low>unknown — `severity_class`'s own
/// declaration order in `types.zig` is ascending, so a plain descending
/// `@intFromEnum` comparison is exactly this ranking) then package name,
/// then vulnerability id as a final tiebreaker so the order is fully
/// deterministic for two vulns on the same package with equal severity.
fn rowLessThan(_: void, a: Row, b: Row) bool {
    const ra = @intFromEnum(a.vuln.severity_class);
    const rb = @intFromEnum(b.vuln.severity_class);
    if (ra != rb) return ra > rb;
    const name_order = std.mem.order(u8, a.package.name, b.package.name);
    if (name_order != .eq) return name_order == .lt;
    return std.mem.order(u8, a.vuln.id, b.vuln.id) == .lt;
}

fn writeTable(arena: std.mem.Allocator, w: *Io.Writer, result: scanner.ScanResult, color: bool, target: ?Target) !void {
    if (target) |t| {
        if (t.commit) |commit| {
            try w.print("target: {s} {s} ({s})\n", .{ @tagName(t.kind), t.path, commit });
        } else {
            try w.print("target: {s} {s}\n", .{ @tagName(t.kind), t.path });
        }
    }
    try w.print("scanned {d} layer(s), {d} package(s)\n\n", .{
        result.layers_scanned,
        result.packages.len,
    });
    if (result.findings.len == 0) {
        try w.writeAll("no known vulnerabilities found\n");
        return;
    }
    try w.print("{d} vulnerable package(s):\n\n", .{result.findings.len});

    // Flatten to one row per (package, vulnerability) pair.
    var rows: std.ArrayList(Row) = .empty;
    for (result.findings) |finding| {
        for (finding.vulns) |vuln| {
            try rows.append(arena, .{ .package = finding.package, .vuln = vuln });
        }
    }

    // Distinct target keys, OS (`""`) first, then each language path
    // lexically (spec 006 T013).
    var seen_keys: std.StringArrayHashMapUnmanaged(void) = .empty;
    for (rows.items) |row| try seen_keys.put(arena, row.package.path, {});
    const keys = seen_keys.keys();
    std.mem.sort([]const u8, keys, {}, targetKeyLessThan);

    for (keys) |key| {
        var bucket: std.ArrayList(Row) = .empty;
        for (rows.items) |row| {
            if (std.mem.eql(u8, row.package.path, key)) try bucket.append(arena, row);
        }
        std.mem.sort(Row, bucket.items, {}, rowLessThan);

        if (key.len == 0) {
            try w.writeAll("== OS packages ==\n");
        } else {
            try w.print("== {s} ==\n", .{key});
        }
        try w.print("{s:<24} {s:<16} {s:<10} {s:<16} {s}\n", .{ "PACKAGE", "VERSION", "SEVERITY", "FIXED VERSION", "VULNERABILITY" });
        for (bucket.items) |row| {
            const fixed: []const u8 = row.vuln.fixed_version orelse "not fixed";
            // Pad the label to a fixed width *before* wrapping it in ANSI
            // colour codes, so the escape bytes never count toward
            // `{s:<10}`'s width and columns stay aligned whether or not
            // `color` is on.
            var label_buf: [10]u8 = undefined;
            const padded_label = std.fmt.bufPrint(&label_buf, "{s:<10}", .{severityLabel(row.vuln.severity_class)}) catch severityLabel(row.vuln.severity_class);
            if (color) {
                try w.print("{s:<24} {s:<16} {s}{s}{s} {s:<16} {s}\n", .{
                    row.package.name, row.package.version, severityColor(row.vuln.severity_class), padded_label, ansi_reset, fixed, row.vuln.id,
                });
            } else {
                try w.print("{s:<24} {s:<16} {s} {s:<16} {s}\n", .{
                    row.package.name, row.package.version, padded_label, fixed, row.vuln.id,
                });
            }
        }
        try w.writeByte('\n');
    }
}

/// JSON report. `schema_version` (spec 006 FR-002) is always present now;
/// the optional `timings` object (`scanner.Timings`) is emitted only when
/// the scan ran with `Options.timings` — the key is absent otherwise, so
/// an ordinary scan's report shape is unchanged from before this field
/// existed, save for the new `schema_version` key itself.
fn writeJson(w: *Io.Writer, result: scanner.ScanResult, target: ?Target) !void {
    const OsInfo = struct { family: []const u8, version: []const u8 };
    const os_info: ?OsInfo = if (result.os_release) |rel|
        .{ .family = rel.family, .version = rel.version_id }
    else
        null;
    var s: std.json.Stringify = .{ .writer = w, .options = .{ .whitespace = .indent_2 } };
    try s.beginObject();
    try s.objectField("schema_version");
    try s.write(schema_version);
    // spec 009 FR-005: present only when the caller set one (`main.zig`'s
    // `runScan`, for every scan since this wave) — omitted entirely, not
    // written `null`, when absent, matching `timings`/`ignored`'s existing
    // "absent means not applicable" convention below.
    if (target) |t| {
        try s.objectField("target");
        try s.write(t);
    }
    try s.objectField("layers_scanned");
    try s.write(result.layers_scanned);
    try s.objectField("package_count");
    try s.write(result.packages.len);
    // Spec 007 T005 (additive, `docs/report-schema.md`): the whole
    // inventory, one `Package` per entry in the same shape as
    // `findings[].package`, so a consumer can diff what swivy *saw* — not
    // just what it flagged — against another scanner's package list.
    // Trivy's parity harness (`bench/parity`) needs exactly this to
    // classify `missing_package`; `package_count` stays for version-1
    // readers and always equals `packages.length`.
    try s.objectField("packages");
    try s.write(result.packages);
    try s.objectField("findings");
    try s.write(result.findings);
    try s.objectField("os");
    try s.write(os_info);
    if (result.timings) |timings| {
        try s.objectField("timings");
        try s.write(timings);
    }
    try s.endObject();
    try w.writeByte('\n');
}

test "writeJson emits schema_version, and timings only when present" {
    const gpa = std.testing.allocator;

    var without: Io.Writer.Allocating = .init(gpa);
    defer without.deinit();
    try writeJson(&without.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"schema_version\": 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"timings\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"target\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"os\": null") != null);
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"packages\": []") != null);

    var with: Io.Writer.Allocating = .init(gpa);
    defer with.deinit();
    try writeJson(&with.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
        .timings = .{
            .manifest_ns = 10,
            .layers_ns = 20,
            .inventory_ns = 30,
            .match_ns = 40,
            .layer_tasks = 1,
            .osv_tasks = 2,
            .bytes_extracted = 300,
            .alloc_bytes = 400,
        },
    }, null);
    const out = with.written();
    try std.testing.expect(std.mem.indexOf(u8, out, "\"timings\": null") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"manifest_ns\": 10") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"layers_ns\": 20") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"inventory_ns\": 30") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"match_ns\": 40") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"layer_tasks\": 1") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"osv_tasks\": 2") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"bytes_extracted\": 300") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"alloc_bytes\": 400") != null);

    // Round-trip through the parser to make sure the shape is stable.
    const Parsed = struct {
        schema_version: u32,
        findings: []const types.Finding,
        timings: ?scanner.Timings,
    };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, out, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqual(@as(u32, 2), parsed.value.schema_version);
    try std.testing.expectEqual(@as(usize, 0), parsed.value.findings.len);
    try std.testing.expectEqual(@as(u64, 300), parsed.value.timings.?.bytes_extracted);
}

test "writeTable groups OS packages before language paths, sorted by severity then name" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = [_]types.Finding{
        .{
            .package = .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine },
            .vulns = &.{.{ .id = "CVE-2024-0001", .severity_class = .medium }},
        },
        .{
            .package = .{ .name = "openssl", .version = "3.0.0", .ecosystem = .alpine },
            .vulns = &.{.{ .id = "CVE-2024-0002", .severity_class = .critical }},
        },
        .{
            .package = .{ .name = "leftpad", .version = "1.0.0", .ecosystem = .npm, .path = "app/package-lock.json" },
            .vulns = &.{.{ .id = "GHSA-aaaa-bbbb-cccc", .severity_class = .high, .fixed_version = "1.0.1" }},
        },
        .{
            .package = .{ .name = "requests", .version = "2.0.0", .ecosystem = .pypi, .path = "app/requirements.txt" },
            .vulns = &.{.{ .id = "PYSEC-2024-1", .severity_class = .low }},
        },
    };

    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try write(arena, &out.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .table, .{});

    const text = out.written();

    // Group headers: OS packages first, then paths in lexical order.
    const os_hdr = std.mem.indexOf(u8, text, "== OS packages ==").?;
    const pkg_lock_hdr = std.mem.indexOf(u8, text, "== app/package-lock.json ==").?;
    const req_hdr = std.mem.indexOf(u8, text, "== app/requirements.txt ==").?;
    try std.testing.expect(os_hdr < pkg_lock_hdr);
    try std.testing.expect(pkg_lock_hdr < req_hdr);

    // Within the OS bucket, openssl (critical) sorts before musl (medium).
    const openssl_pos = std.mem.indexOf(u8, text, "openssl").?;
    const musl_pos = std.mem.indexOf(u8, text, "musl").?;
    try std.testing.expect(openssl_pos < musl_pos);
    try std.testing.expect(musl_pos < pkg_lock_hdr);

    // Fixed version and severity columns are present.
    try std.testing.expect(std.mem.indexOf(u8, text, "1.0.1") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "not fixed") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "CRITICAL") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "HIGH") != null);

    // No ANSI escape bytes without `color = true` (default `WriteOptions{}`).
    try std.testing.expect(std.mem.indexOf(u8, text, "\x1b") == null);
}

test "writeTable emits ANSI colour codes only when color = true" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const findings = [_]types.Finding{
        .{
            .package = .{ .name = "musl", .version = "1.2.5-r0", .ecosystem = .alpine },
            .vulns = &.{.{ .id = "CVE-2024-0001", .severity_class = .critical }},
        },
    };

    var colored: Io.Writer.Allocating = .init(gpa);
    defer colored.deinit();
    try write(arena, &colored.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .table, .{ .color = true });
    try std.testing.expect(std.mem.indexOf(u8, colored.written(), "\x1b[") != null);

    var plain: Io.Writer.Allocating = .init(gpa);
    defer plain.deinit();
    try write(arena, &plain.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .table, .{ .color = false });
    try std.testing.expect(std.mem.indexOf(u8, plain.written(), "\x1b") == null);
}

test "writeJson lists the whole inventory as packages[] in the findings[].package shape (spec 007)" {
    const gpa = std.testing.allocator;
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    const packages = [_]types.Package{
        .{ .name = "bash", .version = "5.1.8-9.el9", .ecosystem = .rpm, .epoch = 0, .arch = "x86_64" },
        .{ .name = "libssl3", .version = "3.0.2-0ubuntu1.18", .ecosystem = .debian, .source_name = "openssl" },
        .{ .name = "requests", .version = "2.31.0", .ecosystem = .pypi, .path = "usr/lib/python3/dist-packages/requests-2.31.0.dist-info/METADATA" },
    };
    const findings = [_]types.Finding{
        .{ .package = packages[1], .vulns = &.{.{ .id = "CVE-2024-0001" }} },
    };
    try writeJson(&out.writer, .{
        .packages = &packages,
        .findings = &findings,
        .layers_scanned = 2,
    }, null);
    const text = out.written();

    // `packages[]` sits between `package_count` and `findings` and has one
    // entry per inventoried package, vulnerable or not.
    const count_pos = std.mem.indexOf(u8, text, "\"package_count\": 3").?;
    const packages_pos = std.mem.indexOf(u8, text, "\"packages\": [").?;
    const findings_pos = std.mem.indexOf(u8, text, "\"findings\": [").?;
    try std.testing.expect(count_pos < packages_pos and packages_pos < findings_pos);

    const Parsed = struct {
        package_count: usize,
        packages: []const types.Package,
        findings: []const types.Finding,
    };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, text, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqual(parsed.value.package_count, parsed.value.packages.len);
    try std.testing.expectEqual(@as(usize, 3), parsed.value.packages.len);
    try std.testing.expectEqualStrings("bash", parsed.value.packages[0].name);
    try std.testing.expectEqual(types.Ecosystem.rpm, parsed.value.packages[0].ecosystem);
    try std.testing.expectEqual(@as(?u32, 0), parsed.value.packages[0].epoch);
    try std.testing.expectEqualStrings("x86_64", parsed.value.packages[0].arch);
    try std.testing.expectEqualStrings("openssl", parsed.value.packages[1].source_name.?);
    try std.testing.expectEqualStrings(packages[2].path, parsed.value.packages[2].path);
    // Same shape as findings[].package: the vulnerable package round-trips
    // identically through both keys.
    try std.testing.expectEqualStrings(parsed.value.findings[0].package.name, parsed.value.packages[1].name);
    try std.testing.expectEqualStrings(parsed.value.findings[0].package.version, parsed.value.packages[1].version);
}

test "writeJson includes each finding's package.path (FR-006)" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    const findings = [_]types.Finding{
        .{
            .package = .{ .name = "leftpad", .version = "1.0.0", .ecosystem = .npm, .path = "app/package-lock.json" },
            .vulns = &.{.{ .id = "GHSA-aaaa-bbbb-cccc" }},
        },
    };
    try write(arena, &out.writer, .{
        .packages = &.{},
        .findings = &findings,
        .layers_scanned = 1,
    }, .json, .{});

    const text = out.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "\"path\": \"app/package-lock.json\"") != null);

    const Parsed = struct { findings: []const types.Finding };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, text, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expectEqualStrings("app/package-lock.json", parsed.value.findings[0].package.path);
}

// --- spec 009 FR-005: target kind/path/commit in the report -------------

test "writeJson includes a 'target' key only when WriteOptions.target is set" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Without a target: no key at all (same "absent, not null" convention
    // as `timings`/`ignored`), matching the pre-wave-9 shape exactly.
    var without: Io.Writer.Allocating = .init(gpa);
    defer without.deinit();
    try write(arena, &without.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .json, .{});
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "\"target\"") == null);

    // `.fs`, no commit.
    var fs_out: Io.Writer.Allocating = .init(gpa);
    defer fs_out.deinit();
    try write(arena, &fs_out.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .json, .{ .target = .{ .kind = .fs, .path = "/srv/app" } });
    const fs_text = fs_out.written();
    try std.testing.expect(std.mem.indexOf(u8, fs_text, "\"target\": {") != null);
    try std.testing.expect(std.mem.indexOf(u8, fs_text, "\"kind\": \"fs\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, fs_text, "\"path\": \"/srv/app\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, fs_text, "\"commit\": null") != null);

    // `.repo`, with a commit — round-trips through the parser.
    var repo_out: Io.Writer.Allocating = .init(gpa);
    defer repo_out.deinit();
    try write(arena, &repo_out.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .json, .{ .target = .{ .kind = .repo, .path = "https://example.com/repo.git", .commit = "deadbeef" } });
    const repo_text = repo_out.written();

    const Parsed = struct { target: ?Target };
    const parsed = try std.json.parseFromSlice(Parsed, gpa, repo_text, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try std.testing.expect(parsed.value.target != null);
    try std.testing.expectEqual(TargetKind.repo, parsed.value.target.?.kind);
    try std.testing.expectEqualStrings("https://example.com/repo.git", parsed.value.target.?.path);
    try std.testing.expectEqualStrings("deadbeef", parsed.value.target.?.commit.?);

    // `.sbom` (adversarial review fix: `main.zig`'s `--sbom` branch used
    // to leave `WriteOptions.target` unset entirely, and `TargetKind` had
    // no `.sbom` variant at all, despite spec.md's `TargetSource` key
    // entity naming `image | fs | repo | sbom`).
    var sbom_out: Io.Writer.Allocating = .init(gpa);
    defer sbom_out.deinit();
    try write(arena, &sbom_out.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .json, .{ .target = .{ .kind = .sbom, .path = "bom.json" } });
    const sbom_text = sbom_out.written();
    try std.testing.expect(std.mem.indexOf(u8, sbom_text, "\"kind\": \"sbom\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, sbom_text, "\"path\": \"bom.json\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, sbom_text, "\"commit\": null") != null);
}

test "writeTable prints a 'target:' line only when WriteOptions.target is set" {
    const gpa = std.testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var without: Io.Writer.Allocating = .init(gpa);
    defer without.deinit();
    try write(arena, &without.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .table, .{});
    try std.testing.expect(std.mem.indexOf(u8, without.written(), "target:") == null);

    var with_commit: Io.Writer.Allocating = .init(gpa);
    defer with_commit.deinit();
    try write(arena, &with_commit.writer, .{
        .packages = &.{},
        .findings = &.{},
        .layers_scanned = 1,
    }, .table, .{ .target = .{ .kind = .repo, .path = "/srv/app", .commit = "abc123" } });
    const text = with_commit.written();
    try std.testing.expect(std.mem.indexOf(u8, text, "target: repo /srv/app (abc123)\n") != null);
}
