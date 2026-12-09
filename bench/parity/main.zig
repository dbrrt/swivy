//! parity — Trivy-parity harness for swivy on pinned real images (spec 007
//! US1, tasks T002–T004; Constitution III made executable).
//!
//! Usage:
//!   parity [--images bench/parity/images.json] [--explained bench/parity/explained.json]
//!          [--cache bench/cache] [--swivy zig-out/bin/swivy] [--trivy trivy]
//!          [--db-dir <dir>] [--json bench/parity/latest.json] [--parallel 4]
//!          [--only <name>]... [--mirror <registry>] [--refresh] [--check]
//!
//! For every image in `images.json` (name, ref, digest, platform) the tool,
//! in parallel across images (one `Io.Group` worker per `--parallel` slot,
//! each image owning exactly one result slot and one arena):
//!
//!   1. `docker pull --platform <platform> <repo>@<digest>` and
//!      `docker save -o <cache>/<name>.tar <repo>@<digest>` — skipped when
//!      the tarball already exists (`--refresh` forces a re-pull);
//!   2. `trivy image --input <tar> --format json --offline-scan
//!      --skip-db-update --list-all-pkgs --quiet` (`--list-all-pkgs` is what
//!      makes Trivy emit `Results[].Packages[]`; without it only
//!      vulnerable packages appear);
//!   3. `<swivy> scan --tar <tar> --format json --no-cache` plus either
//!      `--db-only --db-dir <dir>` (when `--db-dir` is given: the strict
//!      local-database path, no network) or `--online` (live OSV.dev);
//!      `--no-cache` so a fixed analyzer is never masked by wave 3's layer
//!      metadata cache;
//!   4. parses both JSON documents, normalises names/versions/ids (see
//!      `normaliseName`, `normaliseVersion`, `canonicalId`), diffs the
//!      package inventories and the finding sets, and classifies every
//!      difference as one of `missing_package`, `extra_package`,
//!      `version_mismatch`, `missing_finding`, `extra_finding`,
//!      `id_spelling` (`Class`);
//!   5. matches each difference against `explained.json` (image glob,
//!      package glob, optional id and path globs, class) — a match is
//!      "explained".
//!
//! Both tools' raw JSON is kept next to the tarball
//! (`<cache>/<name>.trivy.json`, `<cache>/<name>.swivy.json`) for inspection.
//! The report (`--json`) records tool versions, database snapshot dates,
//! image digests, the host, and a per-image list of differences. `--check`
//! exits 1 when any difference is unexplained or any image failed, naming
//! image, class, package and id.
//!
//! Like `bench/main.zig`, this tool never imports the `swivy` module: it drives
//! the installed binary through its CLI and JSON output only, so a change
//! in swivy internals cannot skew the comparison.
//!
//! Known swivy JSON gap (spec 007 T002): schema-2 reports carry
//! `package_count` and `findings[].package`, but no `packages[]` list. When
//! `packages[]` is absent the swivy inventory is reconstructed from
//! `findings[].package` only and marked incomplete: `missing_package` is
//! then not classified (it would fire for every clean package) and the
//! table flags the swivy package column with `*`. Once swivy emits `packages[]`
//! (same shape as `findings[].package`) this tool uses it unchanged.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const usage =
    \\usage: parity [options]
    \\
    \\  --images <path>      pinned image list (default: bench/parity/images.json)
    \\  --explained <path>   accepted divergences (default: bench/parity/explained.json)
    \\  --cache <dir>        tarball and raw-output cache (default: bench/cache)
    \\  --swivy <path>       swivy binary (default: zig-out/bin/swivy)
    \\  --trivy <path>       trivy binary (default: trivy, from PATH)
    \\  --db-dir <dir>       scan with `--db-only --db-dir <dir>` against a local
    \\                       swivy database; without it swivy runs `--online`
    \\  --json <path>        report file (default: bench/parity/latest.json)
    \\  --parallel <n>       images processed concurrently (default: 4)
    \\  --only <name>        run only this image (repeatable)
    \\  --mirror <registry>  pull docker.io/ images through this registry
    \\                       instead (e.g. mirror.gcr.io) to dodge Hub rate
    \\                       limits; digests are content-addressed so the
    \\                       image is identical
    \\  --refresh            re-pull and re-save even when the tarball exists
    \\  --check              exit 1 when any difference is unexplained or any
    \\                       image failed
    \\  --help               this text
    \\
;

const default_images = "bench/parity/images.json";
const default_explained = "bench/parity/explained.json";
const default_cache = "bench/cache";
const default_swivy = "zig-out/bin/swivy";
const default_trivy = "trivy";
const default_json = "bench/parity/latest.json";

// ---------------------------------------------------------------------------
// Input schemas (std.json)
// ---------------------------------------------------------------------------

const ImageSpec = struct {
    name: []const u8,
    ref: []const u8,
    digest: []const u8,
    platform: []const u8 = "linux/amd64",
};

const ImagesFile = struct {
    images: []ImageSpec,
};

/// One accepted divergence. Globs support `*` and `?`, case-insensitively;
/// `id` matches the finding id (canonical spelling) and is only meaningful
/// for the finding classes — for package classes it matches the empty
/// string, so leave it at `*`. `path` matches the file the differing side
/// found the package in (`Difference.path`): the lockfile, gemspec, jar or
/// binary for a language package, empty for an OS package — so an entry
/// can be scoped to, say, `*/Gemfile.lock` instead of a whole image. When
/// the difference lists several locations the glob must match all of them
/// (`pathsMatch`).
const Explained = struct {
    image: []const u8 = "*",
    package: []const u8 = "*",
    id: []const u8 = "*",
    path: []const u8 = "*",
    class: []const u8,
    reason: []const u8,
};

const Options = struct {
    images: []const u8 = default_images,
    explained: []const u8 = default_explained,
    cache: []const u8 = default_cache,
    swivy: []const u8 = default_swivy,
    trivy: []const u8 = default_trivy,
    db_dir: ?[]const u8 = null,
    json_out: []const u8 = default_json,
    parallel: usize = 4,
    only: []const []const u8 = &.{},
    mirror: ?[]const u8 = null,
    refresh: bool = false,
    check: bool = false,
};

// ---------------------------------------------------------------------------
// Normalised model shared by both tools
// ---------------------------------------------------------------------------

/// Coarse ecosystem kind: it decides the normalisation rules
/// (`normaliseName`/`normaliseVersion`) and the inventory group (`os` vs
/// everything else), which is part of every package/finding key so an OS
/// package and a language package of the same name never collide.
const Kind = enum {
    os,
    go,
    pypi,
    lang,

    fn group(self: Kind) []const u8 {
        return if (self == .os) "os" else "lang";
    }
};

const Package = struct {
    /// `<group>:<normalised name>`; the inventory diff key.
    key: []const u8,
    name: []const u8,
    version: []const u8,
    kind: Kind,
    /// Where the tool found this (name, version): swivy's `package.path`,
    /// Trivy's `Packages[].FilePath` (else the result `Target`); empty for
    /// OS packages. Several locations of the same version are joined with
    /// `", "`.
    path: []const u8,
};

const Finding = struct {
    /// `<group>:<normalised name>`, same as `Package.key`.
    key: []const u8,
    name: []const u8,
    /// Canonical id (`canonicalId`): what both sides are compared on.
    id: []const u8,
    /// The id as the tool printed it; differs from `id` for `id_spelling`.
    raw_id: []const u8,
    /// The vulnerable package's location, as for `Package.path`.
    path: []const u8,
};

/// One tool's normalised view of an image. `packages` and `findings` are
/// deduplicated (a language package present in several targets/paths, or a
/// vulnerability Trivy repeats per target, counts once).
const Side = struct {
    packages: []const Package,
    findings: []const Finding,
    /// False when the tool's JSON carried no package list and `packages`
    /// was reconstructed from findings only (see the module doc comment).
    complete: bool,
    /// The tool's own package count when it states one (swivy's
    /// `package_count`), otherwise `packages.len`.
    package_total: usize,
};

const Class = enum {
    missing_package,
    extra_package,
    version_mismatch,
    missing_finding,
    extra_finding,
    id_spelling,
};

const Difference = struct {
    class: Class,
    package: []const u8,
    /// Canonical finding id for the finding classes; null for package ones.
    id: ?[]const u8 = null,
    /// Trivy's side of the difference: version(s) or raw id.
    trivy: ?[]const u8 = null,
    /// swivy's side of the difference: version(s) or raw id.
    swivy: ?[]const u8 = null,
    /// Where the differing package lives (`Package.path`/`Finding.path`):
    /// the side that has the package or finding for `missing_*`/`extra_*`,
    /// swivy's for `id_spelling`, and for `version_mismatch` the locations of
    /// every version only one side reports. Null when neither side records
    /// one (OS packages); what an explained entry's `path` glob matches.
    path: ?[]const u8 = null,
    explained: bool = false,
    reason: ?[]const u8 = null,
};

// ---------------------------------------------------------------------------
// Report schema
// ---------------------------------------------------------------------------

const SideStats = struct {
    packages: usize,
    findings: usize,
    inventory_complete: bool,
};

const ImageReport = struct {
    name: []const u8,
    ref: []const u8,
    digest: []const u8,
    platform: []const u8,
    tar: []const u8,
    /// "ok" or "failed".
    status: []const u8,
    @"error": ?[]const u8 = null,
    trivy: ?SideStats = null,
    swivy: ?SideStats = null,
    differences: []const Difference = &.{},
    explained: usize = 0,
    unexplained: usize = 0,
};

const ToolInfo = struct {
    path: []const u8,
    version: []const u8,
    /// Trivy: the vulnerability DB's `UpdatedAt`; swivy: `db status`'s
    /// generation and age, or "online" when scanning against live OSV.dev.
    db_snapshot: []const u8,
};

const Host = struct {
    os: []const u8,
    arch: []const u8,
    cpu_count: usize,
    git_sha: []const u8,
};

const Summary = struct {
    images: usize,
    ok: usize,
    failed: usize,
    differences: usize,
    explained: usize,
    unexplained: usize,
};

const Report = struct {
    schema: u32 = 1,
    generated_at_unix: i64,
    /// "db-only" (local database via --db-dir) or "online".
    mode: []const u8,
    host: Host,
    tools: struct { swivy: ToolInfo, trivy: ToolInfo },
    images: []const ImageReport,
    summary: Summary,
};

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout = &stdout_writer.interface;

    const args = try init.minimal.args.toSlice(arena);
    const opts = parseArgs(arena, args) catch |err| switch (err) {
        error.Help => {
            try stdout.writeAll(usage);
            try stdout.flush();
            return;
        },
        else => return err,
    };

    const images_bytes = Io.Dir.cwd().readFileAlloc(io, opts.images, arena, .limited(1 << 20)) catch |err|
        return fail("cannot read image list {s}: {s}\n", .{ opts.images, @errorName(err) });
    const images_file = std.json.parseFromSliceLeaky(ImagesFile, arena, images_bytes, .{
        .ignore_unknown_fields = true,
    }) catch |err| return fail("invalid image list {s}: {s}\n", .{ opts.images, @errorName(err) });

    const explained_bytes = Io.Dir.cwd().readFileAlloc(io, opts.explained, arena, .limited(1 << 20)) catch |err|
        return fail("cannot read explained list {s}: {s}\n", .{ opts.explained, @errorName(err) });
    const explained = std.json.parseFromSliceLeaky([]Explained, arena, explained_bytes, .{
        .ignore_unknown_fields = true,
    }) catch |err| return fail("invalid explained list {s}: {s}\n", .{ opts.explained, @errorName(err) });
    for (explained) |entry| {
        _ = classFromName(entry.class) orelse
            return fail("{s}: unknown class {s} (image {s}, package {s})\n", .{ opts.explained, entry.class, entry.image, entry.package });
    }

    const selected = try selectImages(arena, images_file.images, opts.only);
    if (selected.len == 0) return fail("no image selected (check --only against {s})\n", .{opts.images});

    // Tool discovery. swivy is required; Trivy is required too — this tool
    // exists to compare against it.
    const swivy_version = toolVersion(arena, gpa, io, &.{ opts.swivy, "--version" }) catch |err| switch (err) {
        error.FileNotFound => return fail("swivy binary not found: {s} (build it first or pass --swivy)\n", .{opts.swivy}),
        else => return err,
    };
    const trivy_out = runCapture(arena, io, &.{ opts.trivy, "--version" }) catch |err| switch (err) {
        error.FileNotFound => return fail("trivy not found: {s} (install it or pass --trivy)\n", .{opts.trivy}),
        else => return err,
    };
    const trivy_info = trivyVersionInfo(trivy_out.stdout);
    const swivy_db = try swivyDbSnapshot(arena, io, opts);

    const host: Host = .{
        .os = @tagName(builtin.os.tag),
        .arch = @tagName(builtin.cpu.arch),
        .cpu_count = std.Thread.getCpuCount() catch 0,
        .git_sha = toolVersion(arena, gpa, io, &.{ "git", "rev-parse", "--short", "HEAD" }) catch "unknown",
    };
    const mode: []const u8 = if (opts.db_dir != null) "db-only" else "online";

    std.log.info("images={d} mode={s} parallel={d} swivy={s} ({s}; db: {s}) trivy={s} ({s}; db: {s}) cpus={d} sha={s}", .{
        selected.len, mode,               opts.parallel,            opts.swivy,     swivy_version, swivy_db,
        opts.trivy,   trivy_info.version, trivy_info.db_updated_at, host.cpu_count, host.git_sha,
    });

    try Io.Dir.cwd().createDirPath(io, opts.cache);

    // One slot per image, each with its own arena; workers claim images
    // through an atomic counter so no two tasks ever touch the same slot,
    // and the parent merges only after `await`.
    const slots = try arena.alloc(Slot, selected.len);
    for (slots, selected) |*slot, spec| slot.* = .{ .spec = spec, .arena = .init(gpa) };
    defer for (slots) |*slot| slot.arena.deinit();

    const ctx: Ctx = .{ .opts = opts };
    var next: std.atomic.Value(usize) = .init(0);
    const workers = @min(opts.parallel, slots.len);
    var group: Io.Group = .init;
    for (0..workers) |_| {
        group.concurrent(io, worker, .{ io, &ctx, &next, slots }) catch group.async(io, worker, .{ io, &ctx, &next, slots });
    }
    try group.await(io);

    // Merge: classify against the explained list, count.
    var image_reports: std.ArrayList(ImageReport) = .empty;
    var summary: Summary = .{ .images = slots.len, .ok = 0, .failed = 0, .differences = 0, .explained = 0, .unexplained = 0 };
    for (slots) |*slot| {
        const spec = slot.spec;
        const tar = try tarPath(arena, opts.cache, spec.name);
        if (slot.err) |msg| {
            summary.failed += 1;
            try image_reports.append(arena, .{
                .name = spec.name,
                .ref = spec.ref,
                .digest = spec.digest,
                .platform = spec.platform,
                .tar = tar,
                .status = "failed",
                .@"error" = msg,
            });
            continue;
        }
        const result = slot.result.?;
        const counts = explain(result.differences, explained, spec.name);
        summary.ok += 1;
        summary.differences += result.differences.len;
        summary.explained += counts.explained;
        summary.unexplained += counts.unexplained;
        try image_reports.append(arena, .{
            .name = spec.name,
            .ref = spec.ref,
            .digest = spec.digest,
            .platform = spec.platform,
            .tar = tar,
            .status = "ok",
            .trivy = .{ .packages = result.trivy.package_total, .findings = result.trivy.findings.len, .inventory_complete = result.trivy.complete },
            .swivy = .{ .packages = result.swivy.package_total, .findings = result.swivy.findings.len, .inventory_complete = result.swivy.complete },
            .differences = result.differences,
            .explained = counts.explained,
            .unexplained = counts.unexplained,
        });
    }

    const report: Report = .{
        .generated_at_unix = @intCast(@divTrunc(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)),
        .mode = mode,
        .host = host,
        .tools = .{
            .swivy = .{ .path = opts.swivy, .version = swivy_version, .db_snapshot = swivy_db },
            .trivy = .{ .path = opts.trivy, .version = trivy_info.version, .db_snapshot = trivy_info.db_updated_at },
        },
        .images = image_reports.items,
        .summary = summary,
    };

    try writeTable(stdout, report);
    try stdout.flush();

    try writeJsonFile(arena, io, opts.json_out, report);
    std.log.info("report written to {s}", .{opts.json_out});

    if (opts.check and (summary.unexplained > 0 or summary.failed > 0)) {
        try stdout.print("parity check FAILED: {d} unexplained difference(s), {d} failed image(s)\n", .{ summary.unexplained, summary.failed });
        try stdout.flush();
        std.process.exit(1);
    }
    if (opts.check) {
        try stdout.print("parity check passed: {d} difference(s), all explained\n", .{summary.differences});
        try stdout.flush();
    }
}

fn parseArgs(arena: std.mem.Allocator, args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var only: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--images")) {
            opts.images = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--explained")) {
            opts.explained = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--cache")) {
            opts.cache = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--swivy")) {
            opts.swivy = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--trivy")) {
            opts.trivy = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-dir")) {
            opts.db_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--json")) {
            opts.json_out = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--parallel")) {
            const value = try nextArg(args, &i);
            opts.parallel = std.fmt.parseInt(usize, value, 10) catch
                return fail("invalid --parallel: {s}\n", .{value});
            if (opts.parallel == 0) return fail("--parallel must be at least 1\n", .{});
        } else if (std.mem.eql(u8, arg, "--only")) {
            try only.append(arena, try nextArg(args, &i));
        } else if (std.mem.eql(u8, arg, "--mirror")) {
            opts.mirror = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--refresh")) {
            opts.refresh = true;
        } else if (std.mem.eql(u8, arg, "--check")) {
            opts.check = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            return error.Help;
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }
    opts.only = only.items;
    return opts;
}

fn nextArg(args: []const [:0]const u8, i: *usize) ![]const u8 {
    i.* += 1;
    if (i.* >= args.len) return fail("missing value for {s}\n", .{args[i.* - 1]});
    return args[i.*];
}

fn fail(comptime fmt: []const u8, args: anytype) error{Usage} {
    std.debug.print(fmt, args);
    return error.Usage;
}

/// `--only` filter; every requested name must exist in the list.
fn selectImages(arena: std.mem.Allocator, all: []const ImageSpec, only: []const []const u8) ![]const ImageSpec {
    if (only.len == 0) return all;
    var out: std.ArrayList(ImageSpec) = .empty;
    for (only) |name| {
        const spec = for (all) |spec| {
            if (std.mem.eql(u8, spec.name, name)) break spec;
        } else return fail("--only {s}: no such image in the list\n", .{name});
        try out.append(arena, spec);
    }
    return out.items;
}

fn tarPath(arena: std.mem.Allocator, cache: []const u8, name: []const u8) ![]const u8 {
    return std.fmt.allocPrint(arena, "{s}/{s}.tar", .{ cache, name });
}

// ---------------------------------------------------------------------------
// Child processes
// ---------------------------------------------------------------------------

const RunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    fn exitCode(self: RunOutcome) ?u8 {
        return switch (self.term) {
            .exited => |code| code,
            else => null,
        };
    }
};

/// Spawns `argv`, collects stdout and stderr (allocated from `allocator`),
/// waits. Same shape as `bench/main.zig`'s `runMeasured` minus the
/// rusage/wall-time bookkeeping this tool has no use for.
fn runCapture(allocator: std.mem.Allocator, io: Io, argv: []const []const u8) !RunOutcome {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var multi_reader_buffer: Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: Io.File.MultiReader = undefined;
    multi_reader.init(allocator, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();

    try multi_reader.fillRemaining(.none);
    try multi_reader.checkAnyError();

    const term = try child.wait(io);

    const stdout_slice = try multi_reader.toOwnedSlice(0);
    errdefer allocator.free(stdout_slice);
    const stderr_slice = try multi_reader.toOwnedSlice(1);
    errdefer allocator.free(stderr_slice);

    return .{ .term = term, .stdout = stdout_slice, .stderr = stderr_slice };
}

/// First stdout line of `argv` when it exits 0, otherwise "unknown".
/// `error.FileNotFound` propagates so callers can tell "absent" from
/// "present but has no --version" (swivy gains `--version` in spec 007 T008;
/// until then it reads "unknown").
fn toolVersion(arena: std.mem.Allocator, gpa: std.mem.Allocator, io: Io, argv: []const []const u8) ![]const u8 {
    const out = try runCapture(gpa, io, argv);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    if (out.exitCode() != 0) return "unknown";
    const line = firstLine(out.stdout);
    if (line.len == 0) return "unknown";
    return try arena.dupe(u8, line);
}

fn firstLine(bytes: []const u8) []const u8 {
    const end = std.mem.indexOfScalar(u8, bytes, '\n') orelse bytes.len;
    return std.mem.trim(u8, bytes[0..end], " \t\r");
}

/// At most the last `max` bytes of a child's stderr, for error messages.
fn tail(bytes: []const u8, max: usize) []const u8 {
    const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
    return if (trimmed.len > max) trimmed[trimmed.len - max ..] else trimmed;
}

const TrivyVersionInfo = struct {
    version: []const u8,
    db_updated_at: []const u8,
};

/// Parses `trivy --version` output:
///
///   Version: 0.67.0
///   Vulnerability DB:
///     Version: 2
///     UpdatedAt: 2026-09-25 06:36:11.019457553 +0000 UTC
///     ...
///
/// into the tool version and the vulnerability DB's `UpdatedAt` (the
/// snapshot date the parity report pins). Missing pieces read "unknown".
fn trivyVersionInfo(stdout: []const u8) TrivyVersionInfo {
    var info: TrivyVersionInfo = .{ .version = "unknown", .db_updated_at = "unknown" };
    var in_vuln_db = false;
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.startsWith(u8, line, "Version:") and std.mem.eql(u8, info.version, "unknown") and !in_vuln_db) {
            info.version = std.mem.trim(u8, line["Version:".len..], " \t");
        } else if (std.mem.eql(u8, line, "Vulnerability DB:")) {
            in_vuln_db = true;
        } else if (in_vuln_db and std.mem.startsWith(u8, line, "UpdatedAt:")) {
            info.db_updated_at = std.mem.trim(u8, line["UpdatedAt:".len..], " \t");
            in_vuln_db = false;
        } else if (in_vuln_db and line.len > 0 and !std.ascii.isWhitespace(raw[0])) {
            // Next top-level section (e.g. "Java DB:") without an UpdatedAt.
            in_vuln_db = false;
        }
    }
    return info;
}

/// swivy's database snapshot for the report: with `--db-dir`, the
/// `generation:`/`age:` lines of `swivy db status --db-dir <dir>` (swivy prints
/// no absolute build date today; the age is relative to this run); without
/// it, "online".
fn swivyDbSnapshot(arena: std.mem.Allocator, io: Io, opts: Options) ![]const u8 {
    const db_dir = opts.db_dir orelse return "online (live OSV.dev at run time)";
    const out = try runCapture(arena, io, &.{ opts.swivy, "db", "status", "--db-dir", db_dir });
    if (out.exitCode() != 0) {
        // Every image would fail the same way under `--db-only`; say so
        // once, up front, with the command that fixes it.
        return fail("swivy database at {s} is unusable ({s}); build it with `moon run parity-db`\n", .{
            db_dir, firstLine(if (out.stdout.len > 0) out.stdout else out.stderr),
        });
    }
    return summariseDbStatus(arena, out.stdout);
}

/// `generation N built <ISO-8601>, age X ago` from `swivy db status`'s
/// `generation:`/`built:`/`age:` lines; `built` is omitted when the swivy
/// binary predates the `built:` line (spec 007 T005).
fn summariseDbStatus(arena: std.mem.Allocator, stdout: []const u8) ![]const u8 {
    var generation: []const u8 = "?";
    var built: ?[]const u8 = null;
    var age: []const u8 = "?";
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (std.mem.startsWith(u8, line, "generation:")) {
            generation = std.mem.trim(u8, line["generation:".len..], " \t");
        } else if (std.mem.startsWith(u8, line, "built:")) {
            built = std.mem.trim(u8, line["built:".len..], " \t");
        } else if (std.mem.startsWith(u8, line, "age:")) {
            age = std.mem.trim(u8, line["age:".len..], " \t");
        }
    }
    if (built) |b| return std.fmt.allocPrint(arena, "generation {s} built {s}, age {s}", .{ generation, b, age });
    return std.fmt.allocPrint(arena, "generation {s}, age {s}", .{ generation, age });
}

// ---------------------------------------------------------------------------
// Per-image pipeline (one task per slot)
// ---------------------------------------------------------------------------

const Ctx = struct {
    opts: Options,
};

/// Trivy keeps its vulnerability database in a bbolt file that a second
/// `trivy image` process cannot open while the first holds it ("vulnerability
/// database may be in use by another process: timeout" after a few seconds),
/// so with `--parallel` workers only one Trivy scan runs at a time; swivy scans,
/// pulls and saves stay concurrent.
var trivy_lock: Io.Mutex = .init;

const ImageResult = struct {
    trivy: Side,
    swivy: Side,
    differences: []const Difference,
};

const Slot = struct {
    spec: ImageSpec,
    arena: std.heap.ArenaAllocator,
    result: ?ImageResult = null,
    err: ?[]const u8 = null,
};

/// Worker task: claims image indices from `next` until none is left. Each
/// claimed slot is written only by this task (Constitution II).
fn worker(io: Io, ctx: *const Ctx, next: *std.atomic.Value(usize), slots: []Slot) void {
    while (true) {
        const index = next.fetchAdd(1, .monotonic);
        if (index >= slots.len) return;
        const slot = &slots[index];
        slot.result = runImage(io, ctx, slot) catch |err| {
            if (slot.err == null) {
                slot.err = std.fmt.allocPrint(slot.arena.allocator(), "{s}", .{@errorName(err)}) catch @errorName(err);
            }
            std.log.err("{s}: {s}", .{ slot.spec.name, slot.err.? });
            continue;
        };
    }
}

fn runImage(io: Io, ctx: *const Ctx, slot: *Slot) !ImageResult {
    const arena = slot.arena.allocator();
    const opts = ctx.opts;
    const spec = slot.spec;
    const tar = try tarPath(arena, opts.cache, spec.name);

    try ensureTarball(io, arena, opts, spec, tar, slot);

    // Trivy (serialised, see `trivy_lock`).
    std.log.info("{s}: trivy", .{spec.name});
    trivy_lock.lockUncancelable(io);
    const trivy_out = runCapture(arena, io, &.{
        opts.trivy,       "image",            "--input",         tar,       "--format", "json",
        "--offline-scan", "--skip-db-update", "--list-all-pkgs", "--quiet",
    }) catch |err| {
        trivy_lock.unlock(io);
        return err;
    };
    trivy_lock.unlock(io);
    if (trivy_out.exitCode() != 0) return failSlot(slot, "trivy exited with {?d}: {s}", .{ trivy_out.exitCode(), tail(trivy_out.stderr, 600) });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(arena, "{s}/{s}.trivy.json", .{ opts.cache, spec.name }), .data = trivy_out.stdout });

    // swivy.
    std.log.info("{s}: swivy", .{spec.name});
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ opts.swivy, "scan", "--tar", tar, "--format", "json", "--no-cache" });
    if (opts.db_dir) |dir| {
        try argv.appendSlice(arena, &.{ "--db-only", "--db-dir", dir });
    } else {
        try argv.append(arena, "--online");
    }
    const swivy_out = try runCapture(arena, io, argv.items);
    // swivy exits 1 when findings exist; that is a successful scan.
    const swivy_code = swivy_out.exitCode();
    if (swivy_code != 0 and swivy_code != 1) return failSlot(slot, "swivy exited with {?d}: {s}", .{ swivy_code, tail(swivy_out.stderr, 600) });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(arena, "{s}/{s}.swivy.json", .{ opts.cache, spec.name }), .data = swivy_out.stdout });

    const trivy_side = parseTrivy(arena, trivy_out.stdout) catch |err|
        return failSlot(slot, "cannot parse trivy JSON: {s}", .{@errorName(err)});
    const swivy_side = parseSwivy(arena, swivy_out.stdout) catch |err|
        return failSlot(slot, "cannot parse swivy JSON: {s} ({s})", .{ @errorName(err), tail(swivy_out.stderr, 300) });

    const differences = try diff(arena, trivy_side, swivy_side);
    std.log.info("{s}: trivy {d} pkgs / {d} findings, swivy {d}{s} pkgs / {d} findings, {d} difference(s)", .{
        spec.name,                            trivy_side.package_total, trivy_side.findings.len, swivy_side.package_total,
        if (swivy_side.complete) "" else "*", swivy_side.findings.len,  differences.len,
    });
    return .{ .trivy = trivy_side, .swivy = swivy_side, .differences = differences };
}

fn failSlot(slot: *Slot, comptime fmt: []const u8, args: anytype) error{ImageFailed} {
    slot.err = std.fmt.allocPrint(slot.arena.allocator(), fmt, args) catch "out of memory while formatting error";
    return error.ImageFailed;
}

/// `docker pull` + `docker save` into `tar` unless it already exists (or
/// `--refresh`). The save goes to `<tar>.part` first and is renamed on
/// success so an interrupted run never leaves a truncated tarball that the
/// next run would trust.
fn ensureTarball(io: Io, arena: std.mem.Allocator, opts: Options, spec: ImageSpec, tar: []const u8, slot: *Slot) !void {
    if (!opts.refresh) {
        if (Io.Dir.cwd().access(io, tar, .{})) |_| {
            std.log.info("{s}: using cached {s}", .{ spec.name, tar });
            return;
        } else |_| {}
    }
    const pull_ref = try pullReference(arena, spec, opts.mirror);
    std.log.info("{s}: docker pull {s}", .{ spec.name, pull_ref });
    const pull = try runCapture(arena, io, &.{ "docker", "pull", "--platform", spec.platform, pull_ref });
    if (pull.exitCode() != 0) return failSlot(slot, "docker pull {s} exited with {?d}: {s}", .{ pull_ref, pull.exitCode(), tail(pull.stderr, 600) });

    const part = try std.fmt.allocPrint(arena, "{s}.part", .{tar});
    std.log.info("{s}: docker save -o {s}", .{ spec.name, tar });
    const save = try runCapture(arena, io, &.{ "docker", "save", "-o", part, pull_ref });
    if (save.exitCode() != 0) {
        Io.Dir.cwd().deleteFile(io, part) catch {};
        return failSlot(slot, "docker save {s} exited with {?d}: {s}", .{ pull_ref, save.exitCode(), tail(save.stderr, 600) });
    }
    try Io.Dir.cwd().rename(part, Io.Dir.cwd(), tar, io);
}

/// `<repository>@<digest>` for `docker pull`/`docker save`: the tag is
/// dropped (a digest pins the content, the tag would only mislead) and,
/// with `--mirror`, a `docker.io/` repository is rewritten to the mirror.
fn pullReference(arena: std.mem.Allocator, spec: ImageSpec, mirror: ?[]const u8) ![]const u8 {
    var repo = spec.ref;
    // Strip a tag: a ':' after the last '/'.
    const last_slash = std.mem.lastIndexOfScalar(u8, repo, '/') orelse 0;
    if (std.mem.indexOfScalarPos(u8, repo, last_slash, ':')) |colon| repo = repo[0..colon];
    // Strip an already-present digest.
    if (std.mem.indexOfScalar(u8, repo, '@')) |at| repo = repo[0..at];
    if (mirror) |m| {
        if (std.mem.startsWith(u8, repo, "docker.io/")) {
            return std.fmt.allocPrint(arena, "{s}/{s}@{s}", .{ m, repo["docker.io/".len..], spec.digest });
        }
    }
    return std.fmt.allocPrint(arena, "{s}@{s}", .{ repo, spec.digest });
}

// ---------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------

/// Lowercases the name; for PyPI additionally applies PEP 503 (`_` and
/// `.` become `-`, runs collapsed) because Trivy prints the METADATA
/// spelling (`Jinja2`, `typing_extensions`) while OSV.dev/swivy use the
/// normalised one.
fn normaliseName(arena: std.mem.Allocator, kind: Kind, raw: []const u8) ![]const u8 {
    var out = try arena.alloc(u8, raw.len);
    var n: usize = 0;
    var prev_dash = false;
    for (raw) |c| {
        var ch = std.ascii.toLower(c);
        if (kind == .pypi and (ch == '_' or ch == '.')) ch = '-';
        if (kind == .pypi and ch == '-') {
            if (prev_dash) continue;
            prev_dash = true;
        } else prev_dash = false;
        out[n] = ch;
        n += 1;
    }
    return out[0..n];
}

/// Canonical version string for comparison:
///
/// - epoch: Trivy splits `Epoch`/`Version`/`Release` into separate fields
///   (`Packages[].Version` alone has no epoch), swivy folds rpm epochs into
///   `version` as `epoch:version-release` and keeps dpkg's `Version:` line
///   verbatim (epoch included). Both sides are therefore rebuilt as
///   `[epoch:]version[-release]`; nothing is stripped, except a `0:` epoch,
///   which rpm/dpkg treat as "no epoch" and Trivy omits;
/// - Go: Trivy prints module versions without the `v` (`1.2.3`, from the
///   PURL) but `stdlib` with it; swivy prints them as found in the binary
///   (`v1.2.3`). A leading `v` before a digit is dropped for `go` only.
fn normaliseVersion(arena: std.mem.Allocator, kind: Kind, raw: []const u8, epoch: ?i64) ![]const u8 {
    var v = raw;
    if (epoch) |e| {
        if (e > 0 and std.mem.indexOfScalar(u8, v, ':') == null) {
            v = try std.fmt.allocPrint(arena, "{d}:{s}", .{ e, v });
        }
    }
    if (std.mem.startsWith(u8, v, "0:")) v = v[2..];
    if (kind == .go and v.len >= 2 and v[0] == 'v' and std.ascii.isDigit(v[1])) v = v[1..];
    return v;
}

/// The id both sides are compared on. Preference: a `CVE-` id (the id
/// itself, an alias, or the tail of a distro-prefixed `<X>-CVE-YYYY-N`
/// primary id such as OSV's `UBUNTU-CVE-…`/`DEBIAN-CVE-…`), else a `GHSA-`
/// id (itself or alias), else the id unchanged. Trivy prints the CVE when
/// one exists and the GHSA otherwise, so this folds swivy's OSV primary ids
/// (`GO-…`, `PYSEC-…`, `RUSTSEC-…`, …) onto Trivy's spelling whenever the
/// alias list allows; a remaining spelling difference is `id_spelling`.
fn canonicalId(id: []const u8, aliases: []const []const u8) []const u8 {
    if (std.mem.startsWith(u8, id, "CVE-")) return id;
    for (aliases) |alias| if (std.mem.startsWith(u8, alias, "CVE-")) return alias;
    if (std.mem.indexOf(u8, id, "-CVE-")) |at| {
        const cve = id[at + 1 ..];
        if (cve.len > "CVE-".len and std.ascii.isDigit(cve["CVE-".len])) return cve;
    }
    if (std.mem.startsWith(u8, id, "GHSA-")) return id;
    for (aliases) |alias| if (std.mem.startsWith(u8, alias, "GHSA-")) return alias;
    return id;
}

fn kindFromTrivy(class: []const u8, typ: []const u8) ?Kind {
    if (std.mem.eql(u8, class, "os-pkgs")) return .os;
    if (!std.mem.eql(u8, class, "lang-pkgs")) return null;
    if (std.mem.eql(u8, typ, "gobinary") or std.mem.eql(u8, typ, "gomod")) return .go;
    if (std.mem.eql(u8, typ, "python-pkg") or std.mem.eql(u8, typ, "pip") or
        std.mem.eql(u8, typ, "pipenv") or std.mem.eql(u8, typ, "poetry") or std.mem.eql(u8, typ, "uv"))
        return .pypi;
    return .lang;
}

fn kindFromSwivy(ecosystem: []const u8) Kind {
    if (std.mem.eql(u8, ecosystem, "alpine") or std.mem.eql(u8, ecosystem, "debian") or std.mem.eql(u8, ecosystem, "rpm")) return .os;
    if (std.mem.eql(u8, ecosystem, "go")) return .go;
    if (std.mem.eql(u8, ecosystem, "pypi")) return .pypi;
    return .lang;
}

/// Accumulates one tool's packages and findings with deduplication.
const SideBuilder = struct {
    arena: std.mem.Allocator,
    packages: std.ArrayList(Package) = .empty,
    findings: std.ArrayList(Finding) = .empty,
    /// Dedupe key -> index into `packages`, so a second location of the
    /// same (package, version) extends that entry's `path`.
    seen_packages: std.StringArrayHashMapUnmanaged(usize) = .empty,
    seen_findings: std.StringArrayHashMapUnmanaged(void) = .empty,

    fn addPackage(self: *SideBuilder, kind: Kind, raw_name: []const u8, raw_version: []const u8, epoch: ?i64, path: []const u8) !void {
        const name = try normaliseName(self.arena, kind, raw_name);
        const version = try normaliseVersion(self.arena, kind, raw_version, epoch);
        const key = try std.fmt.allocPrint(self.arena, "{s}:{s}", .{ kind.group(), name });
        const dedupe = try std.fmt.allocPrint(self.arena, "{s}\x00{s}", .{ key, version });
        const gop = try self.seen_packages.getOrPut(self.arena, dedupe);
        if (gop.found_existing) {
            const existing = &self.packages.items[gop.value_ptr.*];
            if (path.len > 0 and !containsPath(existing.path, path)) {
                existing.path = if (existing.path.len == 0) path else try std.fmt.allocPrint(self.arena, "{s}, {s}", .{ existing.path, path });
            }
            return;
        }
        gop.value_ptr.* = self.packages.items.len;
        try self.packages.append(self.arena, .{ .key = key, .name = name, .version = version, .kind = kind, .path = path });
    }

    fn addFinding(self: *SideBuilder, kind: Kind, raw_name: []const u8, raw_id: []const u8, aliases: []const []const u8, path: []const u8) !void {
        const name = try normaliseName(self.arena, kind, raw_name);
        const key = try std.fmt.allocPrint(self.arena, "{s}:{s}", .{ kind.group(), name });
        const id = canonicalId(raw_id, aliases);
        const dedupe = try std.fmt.allocPrint(self.arena, "{s}\x00{s}", .{ key, id });
        const gop = try self.seen_findings.getOrPut(self.arena, dedupe);
        if (gop.found_existing) return;
        try self.findings.append(self.arena, .{ .key = key, .name = name, .id = id, .raw_id = raw_id, .path = path });
    }

    /// True when `joined` (a `", "`-separated path list) already lists `path`.
    fn containsPath(joined: []const u8, path: []const u8) bool {
        var it = std.mem.splitSequence(u8, joined, ", ");
        while (it.next()) |p| if (std.mem.eql(u8, p, path)) return true;
        return false;
    }

    fn finish(self: *SideBuilder, complete: bool, package_total: ?usize) Side {
        return .{
            .packages = self.packages.items,
            .findings = self.findings.items,
            .complete = complete,
            .package_total = package_total orelse self.packages.items.len,
        };
    }
};

// ---------------------------------------------------------------------------
// Parsing tool output
// ---------------------------------------------------------------------------

fn getString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

fn getInt(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const v = obj.get(key) orelse return null;
    return if (v == .integer) v.integer else null;
}

fn getArray(obj: std.json.ObjectMap, key: []const u8) ?[]const std.json.Value {
    const v = obj.get(key) orelse return null;
    return if (v == .array) v.array.items else null;
}

/// Trivy JSON (schema 2): `Results[]` of class `os-pkgs`/`lang-pkgs`, each
/// with `Packages[]` (`--list-all-pkgs`; `Name`, `Version`, `Release`,
/// `Epoch`, `FilePath`) and `Vulnerabilities[]` (`VulnerabilityID`,
/// `PkgName`, `PkgPath`). A language package's path is its `FilePath`
/// (`PkgPath` for a vulnerability), else the result's `Target` (the
/// binary for `gobinary`); OS packages have none. Other result classes
/// (secrets, licenses, misconfigurations) are ignored.
fn parseTrivy(arena: std.mem.Allocator, bytes: []const u8) !Side {
    const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
    const root = try std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{});
    if (root != .object) return error.UnexpectedJson;
    var b: SideBuilder = .{ .arena = arena };
    const results = getArray(root.object, "Results") orelse &.{};
    for (results) |result| {
        if (result != .object) continue;
        const class = getString(result.object, "Class") orelse continue;
        const typ = getString(result.object, "Type") orelse "";
        const kind = kindFromTrivy(class, typ) orelse continue;
        const target: []const u8 = if (kind == .os) "" else getString(result.object, "Target") orelse "";
        for (getArray(result.object, "Packages") orelse &.{}) |pkg| {
            if (pkg != .object) continue;
            const name = getString(pkg.object, "Name") orelse continue;
            const version = getString(pkg.object, "Version") orelse "";
            const release = getString(pkg.object, "Release") orelse "";
            const full = if (release.len > 0) try std.fmt.allocPrint(arena, "{s}-{s}", .{ version, release }) else version;
            const path: []const u8 = if (kind == .os) "" else getString(pkg.object, "FilePath") orelse target;
            try b.addPackage(kind, name, full, getInt(pkg.object, "Epoch"), path);
        }
        for (getArray(result.object, "Vulnerabilities") orelse &.{}) |vuln| {
            if (vuln != .object) continue;
            const id = getString(vuln.object, "VulnerabilityID") orelse continue;
            const name = getString(vuln.object, "PkgName") orelse continue;
            const path: []const u8 = if (kind == .os) "" else getString(vuln.object, "PkgPath") orelse target;
            try b.addFinding(kind, name, id, &.{}, path);
        }
    }
    return b.finish(true, null);
}

/// swivy JSON (schema 2): `findings[]` of `{package, vulns[]}` and, when the
/// binary emits it, a top-level `packages[]` in the same shape as
/// `findings[].package` (`name`, `version`, `ecosystem`, `epoch`). Without
/// `packages[]` the inventory is reconstructed from the findings and the
/// side is marked incomplete (see the module doc comment).
fn parseSwivy(arena: std.mem.Allocator, bytes: []const u8) !Side {
    const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
    const root = try std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{});
    if (root != .object) return error.UnexpectedJson;
    const findings = getArray(root.object, "findings") orelse return error.NoFindings;
    var b: SideBuilder = .{ .arena = arena };

    const packages = getArray(root.object, "packages");
    if (packages) |list| {
        for (list) |pkg| {
            if (pkg != .object) continue;
            try addSwivyPackage(&b, pkg.object);
        }
    }
    for (findings) |finding| {
        if (finding != .object) continue;
        const pkg_value = finding.object.get("package") orelse continue;
        if (pkg_value != .object) continue;
        const pkg = pkg_value.object;
        if (packages == null) try addSwivyPackage(&b, pkg);
        const name = getString(pkg, "name") orelse continue;
        const kind = kindFromSwivy(getString(pkg, "ecosystem") orelse "");
        const path = getString(pkg, "path") orelse "";
        for (getArray(finding.object, "vulns") orelse &.{}) |vuln| {
            if (vuln != .object) continue;
            const id = getString(vuln.object, "id") orelse continue;
            var aliases: std.ArrayList([]const u8) = .empty;
            for (getArray(vuln.object, "aliases") orelse &.{}) |alias| {
                if (alias == .string) try aliases.append(arena, alias.string);
            }
            try b.addFinding(kind, name, id, aliases.items, path);
        }
    }
    const declared: ?usize = if (getInt(root.object, "package_count")) |n| (if (n >= 0) @intCast(n) else null) else null;
    const complete = packages != null;
    return b.finish(complete, if (complete) null else declared);
}

fn addSwivyPackage(b: *SideBuilder, pkg: std.json.ObjectMap) !void {
    const name = getString(pkg, "name") orelse return;
    const version = getString(pkg, "version") orelse "";
    const kind = kindFromSwivy(getString(pkg, "ecosystem") orelse "");
    try b.addPackage(kind, name, version, getInt(pkg, "epoch"), getString(pkg, "path") orelse "");
}

// ---------------------------------------------------------------------------
// Diff and classification
// ---------------------------------------------------------------------------

/// One reported version of a package and where the tool found it.
const Located = struct {
    version: []const u8,
    path: []const u8,
};

const VersionsByKey = std.StringArrayHashMapUnmanaged(std.ArrayList(Located));

fn versionsByKey(arena: std.mem.Allocator, packages: []const Package) !VersionsByKey {
    var map: VersionsByKey = .empty;
    for (packages) |pkg| {
        const gop = try map.getOrPut(arena, pkg.key);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(arena, .{ .version = pkg.version, .path = pkg.path });
    }
    for (map.values()) |*versions| std.mem.sort(Located, versions.items, {}, lessThanLocated);
    return map;
}

fn lessThanLocated(_: void, a: Located, b: Located) bool {
    return std.mem.order(u8, a.version, b.version) == .lt;
}

fn joinVersions(arena: std.mem.Allocator, versions: []const Located) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (versions, 0..) |v, i| {
        if (i > 0) try out.appendSlice(arena, ", ");
        try out.appendSlice(arena, v.version);
    }
    return out.items;
}

/// The `", "`-joined, deduplicated non-empty paths of `versions`, or null
/// when none of them records one (OS packages).
fn joinPaths(arena: std.mem.Allocator, versions: []const Located) !?[]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (versions) |v| {
        if (v.path.len == 0) continue;
        if (SideBuilder.containsPath(out.items, v.path)) continue;
        if (out.items.len > 0) try out.appendSlice(arena, ", ");
        try out.appendSlice(arena, v.path);
    }
    return if (out.items.len == 0) null else out.items;
}

fn sameVersions(a: []const Located, b: []const Located) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| if (!std.mem.eql(u8, x.version, y.version)) return false;
    return true;
}

fn hasVersion(list: []const Located, version: []const u8) bool {
    for (list) |v| if (std.mem.eql(u8, v.version, version)) return true;
    return false;
}

/// For a `version_mismatch`: where the versions only one side reports came
/// from — Trivy's one-sided versions first, then swivy's — so an explained
/// entry can be scoped to, e.g., the lockfile that contributed a second
/// version swivy alone lists.
fn mismatchPaths(arena: std.mem.Allocator, trivy: []const Located, swivy: []const Located) !?[]const u8 {
    var only: std.ArrayList(Located) = .empty;
    for (trivy) |v| if (!hasVersion(swivy, v.version)) try only.append(arena, v);
    for (swivy) |v| if (!hasVersion(trivy, v.version)) try only.append(arena, v);
    return joinPaths(arena, only.items);
}

/// Name for a key (`<group>:<name>`), i.e. what the reports print.
fn nameOfKey(key: []const u8) []const u8 {
    const colon = std.mem.indexOfScalar(u8, key, ':') orelse return key;
    return key[colon + 1 ..];
}

/// Inventory and finding diff, Trivy as the reference (Constitution III):
///
/// - `missing_package`: Trivy lists it, swivy does not (only when swivy's
///   inventory is complete, see `Side.complete`);
/// - `extra_package`: swivy lists it, Trivy does not;
/// - `version_mismatch`: both list it, the (sorted, deduplicated) version
///   sets differ;
/// - `missing_finding` / `extra_finding`: a (package, canonical id) pair
///   only one side reports;
/// - `id_spelling`: both report the pair but print the id differently
///   (e.g. `UBUNTU-CVE-2016-2781` vs `CVE-2016-2781`).
///
/// Sorted by class, package, id so reports are stable.
fn diff(arena: std.mem.Allocator, trivy: Side, swivy: Side) ![]const Difference {
    var out: std.ArrayList(Difference) = .empty;

    var trivy_versions = try versionsByKey(arena, trivy.packages);
    var swivy_versions = try versionsByKey(arena, swivy.packages);
    for (trivy_versions.keys(), trivy_versions.values()) |key, tv| {
        if (swivy_versions.get(key)) |zv| {
            if (!sameVersions(tv.items, zv.items)) {
                try out.append(arena, .{
                    .class = .version_mismatch,
                    .package = nameOfKey(key),
                    .trivy = try joinVersions(arena, tv.items),
                    .swivy = try joinVersions(arena, zv.items),
                    .path = try mismatchPaths(arena, tv.items, zv.items),
                });
            }
        } else if (swivy.complete) {
            try out.append(arena, .{
                .class = .missing_package,
                .package = nameOfKey(key),
                .trivy = try joinVersions(arena, tv.items),
                .path = try joinPaths(arena, tv.items),
            });
        }
    }
    for (swivy_versions.keys(), swivy_versions.values()) |key, zv| {
        if (trivy_versions.get(key) == null) {
            try out.append(arena, .{
                .class = .extra_package,
                .package = nameOfKey(key),
                .swivy = try joinVersions(arena, zv.items),
                .path = try joinPaths(arena, zv.items),
            });
        }
    }

    var trivy_findings: std.StringArrayHashMapUnmanaged(Finding) = .empty;
    for (trivy.findings) |f| try trivy_findings.put(arena, try findingKey(arena, f), f);
    var swivy_findings: std.StringArrayHashMapUnmanaged(Finding) = .empty;
    for (swivy.findings) |f| try swivy_findings.put(arena, try findingKey(arena, f), f);

    for (trivy_findings.keys(), trivy_findings.values()) |key, tf| {
        if (swivy_findings.get(key)) |zf| {
            if (!std.mem.eql(u8, tf.raw_id, zf.raw_id)) {
                try out.append(arena, .{ .class = .id_spelling, .package = tf.name, .id = tf.id, .trivy = tf.raw_id, .swivy = zf.raw_id, .path = optionalPath(zf.path) });
            }
        } else {
            try out.append(arena, .{ .class = .missing_finding, .package = tf.name, .id = tf.id, .trivy = tf.raw_id, .path = optionalPath(tf.path) });
        }
    }
    for (swivy_findings.keys(), swivy_findings.values()) |key, zf| {
        if (trivy_findings.get(key) == null) {
            try out.append(arena, .{ .class = .extra_finding, .package = zf.name, .id = zf.id, .swivy = zf.raw_id, .path = optionalPath(zf.path) });
        }
    }

    std.mem.sort(Difference, out.items, {}, lessThanDifference);
    return out.items;
}

fn findingKey(arena: std.mem.Allocator, f: Finding) ![]const u8 {
    return std.fmt.allocPrint(arena, "{s}\x00{s}", .{ f.key, f.id });
}

fn optionalPath(path: []const u8) ?[]const u8 {
    return if (path.len == 0) null else path;
}

fn lessThanDifference(_: void, a: Difference, b: Difference) bool {
    if (a.class != b.class) return @intFromEnum(a.class) < @intFromEnum(b.class);
    switch (std.mem.order(u8, a.package, b.package)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    return std.mem.order(u8, a.id orelse "", b.id orelse "") == .lt;
}

// ---------------------------------------------------------------------------
// Explained differences
// ---------------------------------------------------------------------------

fn classFromName(name: []const u8) ?Class {
    inline for (@typeInfo(Class).@"enum".fields) |field| {
        if (std.mem.eql(u8, name, field.name)) return @enumFromInt(field.value);
    }
    return null;
}

/// Case-insensitive glob: `*` matches any run (including empty), `?` one
/// character, anything else itself.
fn globMatch(pattern: []const u8, text: []const u8) bool {
    var p: usize = 0;
    var t: usize = 0;
    var star_p: ?usize = null;
    var star_t: usize = 0;
    while (t < text.len) {
        if (p < pattern.len and pattern[p] == '*') {
            star_p = p;
            star_t = t;
            p += 1;
        } else if (p < pattern.len and (pattern[p] == '?' or std.ascii.toLower(pattern[p]) == std.ascii.toLower(text[t]))) {
            p += 1;
            t += 1;
        } else if (star_p) |sp| {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else return false;
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

const ExplainCounts = struct { explained: usize, unexplained: usize };

/// An entry's `path` glob against a difference's path list. `Difference.
/// path` joins several locations with `", "`, and the entry applies only
/// when the glob matches **every** one of them: a package swivy found both in
/// an installed `package.json` and in a lockfile is not "lockfile only", so
/// a `*/package-lock.json` entry must not cover it — a glob over the joined
/// string would, whenever the list happened to end with the lockfile (the
/// same goes for a `version_mismatch` whose one-sided versions come from a
/// gemspec *and* a `Gemfile.lock`). A null or empty path is matched as the
/// empty string, so a path-scoped entry never matches an OS package.
fn pathsMatch(pattern: []const u8, joined: ?[]const u8) bool {
    const list = joined orelse "";
    if (list.len == 0) return globMatch(pattern, "");
    var it = std.mem.splitSequence(u8, list, ", ");
    while (it.next()) |p| if (!globMatch(pattern, p)) return false;
    return true;
}

/// Marks each difference explained by the first matching entry (image
/// glob, package glob, id glob, path glob over every location, exact
/// class) and returns the counts.
fn explain(differences: []const Difference, entries: []const Explained, image: []const u8) ExplainCounts {
    var counts: ExplainCounts = .{ .explained = 0, .unexplained = 0 };
    for (differences) |*d| {
        const mutable: *Difference = @constCast(d);
        mutable.explained = false;
        mutable.reason = null;
        for (entries) |entry| {
            const class = classFromName(entry.class) orelse continue;
            if (class != d.class) continue;
            if (!globMatch(entry.image, image)) continue;
            if (!globMatch(entry.package, d.package)) continue;
            if (!globMatch(entry.id, d.id orelse "")) continue;
            if (!pathsMatch(entry.path, d.path)) continue;
            mutable.explained = true;
            mutable.reason = entry.reason;
            break;
        }
        if (d.explained) counts.explained += 1 else counts.unexplained += 1;
    }
    return counts;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn writeTable(w: *Io.Writer, report: Report) !void {
    try w.print("\nparity: images={d} mode={s} cpus={d} sha={s}\n", .{ report.images.len, report.mode, report.host.cpu_count, report.host.git_sha });
    try w.print("  swivy:    {s} ({s}) db: {s}\n", .{ report.tools.swivy.path, report.tools.swivy.version, report.tools.swivy.db_snapshot });
    try w.print("  trivy: {s} ({s}) db: {s}\n\n", .{ report.tools.trivy.path, report.tools.trivy.version, report.tools.trivy.db_snapshot });
    try w.print("{s:<18} {s:<7} {s:>14} {s:>16} {s:>6} {s:>10} {s:>12}\n", .{
        "IMAGE", "STATUS", "PKGS trivy/swivy", "FINDINGS trivy/swivy", "DIFFS", "EXPLAINED", "UNEXPLAINED",
    });
    var partial = false;
    for (report.images) |image| {
        try w.print("{s:<18} {s:<7} ", .{ image.name, image.status });
        if (image.trivy == null or image.swivy == null) {
            try w.print("{s}\n", .{image.@"error" orelse "failed"});
            continue;
        }
        const t = image.trivy.?;
        const z = image.swivy.?;
        var pkgs_buf: [48]u8 = undefined;
        var findings_buf: [48]u8 = undefined;
        const star: []const u8 = if (z.inventory_complete) "" else "*";
        if (!z.inventory_complete) partial = true;
        const pkgs = try std.fmt.bufPrint(&pkgs_buf, "{d}/{d}{s}", .{ t.packages, z.packages, star });
        const findings = try std.fmt.bufPrint(&findings_buf, "{d}/{d}", .{ t.findings, z.findings });
        try w.print("{s:>14} {s:>16} {d:>6} {d:>10} {d:>12}\n", .{ pkgs, findings, image.differences.len, image.explained, image.unexplained });
    }
    if (partial) try w.writeAll("  * swivy JSON lists no packages[]: swivy inventory derived from findings only; missing_package not classified\n");
    try w.print("\ntotal: {d} image(s), {d} ok, {d} failed, {d} difference(s), {d} explained, {d} unexplained\n", .{
        report.summary.images, report.summary.ok, report.summary.failed, report.summary.differences, report.summary.explained, report.summary.unexplained,
    });
    if (report.summary.unexplained > 0) {
        try w.writeAll("\nunexplained differences:\n");
        for (report.images) |image| {
            for (image.differences) |d| {
                if (d.explained) continue;
                try w.print("  {s:<18} {s:<17} {s:<40} {s:<22} trivy={s} swivy={s}", .{
                    image.name, @tagName(d.class), d.package, d.id orelse "-", d.trivy orelse "-", d.swivy orelse "-",
                });
                if (d.path) |path| try w.print(" path={s}", .{path});
                try w.writeByte('\n');
            }
        }
    }
    try w.writeByte('\n');
}

fn writeJsonFile(arena: std.mem.Allocator, io: Io, path: []const u8, report: Report) !void {
    if (std.fs.path.dirname(path)) |dir| try Io.Dir.cwd().createDirPath(io, dir);
    const bytes = try std.json.Stringify.valueAlloc(arena, report, .{ .whitespace = .indent_2 });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes });
}

// ---------------------------------------------------------------------------
// Tests (offline, no child processes; fixtures under testdata/)
// ---------------------------------------------------------------------------

const testing = std.testing;

const trivy_ubuntu_fixture = @embedFile("testdata/trivy_ubuntu.json");
const swivy_ubuntu_fixture = @embedFile("testdata/swivy_ubuntu.json");
const swivy_ubuntu_full_fixture = @embedFile("testdata/swivy_ubuntu_full.json");
const trivy_gobinary_fixture = @embedFile("testdata/trivy_gobinary.json");
const swivy_gobinary_fixture = @embedFile("testdata/swivy_gobinary.json");
const explained_fixture = @embedFile("testdata/explained.json");

fn countClass(differences: []const Difference, class: Class) usize {
    var n: usize = 0;
    for (differences) |d| if (d.class == class) {
        n += 1;
    };
    return n;
}

fn findDifference(differences: []const Difference, class: Class, package: []const u8) ?Difference {
    for (differences) |d| if (d.class == class and std.mem.eql(u8, d.package, package)) return d;
    return null;
}

test "globMatch: star, question mark, case-insensitive, anchored" {
    try testing.expect(globMatch("*", ""));
    try testing.expect(globMatch("*", "anything"));
    try testing.expect(globMatch("ubu*", "ubuntu"));
    try testing.expect(globMatch("*pam*", "libpam0g"));
    try testing.expect(globMatch("lib?am0g", "libpam0g"));
    try testing.expect(globMatch("CVE-2026-*", "cve-2026-13595"));
    try testing.expect(globMatch("github.com/*/crypto", "github.com/x/crypto"));
    try testing.expect(!globMatch("ubuntu", "ubuntu-old"));
    try testing.expect(!globMatch("lib?am0g", "libam0g"));
    try testing.expect(!globMatch("", "x"));
    try testing.expect(globMatch("", ""));
}

test "canonicalId: CVE preferred, distro prefix stripped, GHSA next, else unchanged" {
    try testing.expectEqualStrings("CVE-2016-2781", canonicalId("CVE-2016-2781", &.{}));
    try testing.expectEqualStrings("CVE-2016-2781", canonicalId("UBUNTU-CVE-2016-2781", &.{}));
    try testing.expectEqualStrings("CVE-2024-2236", canonicalId("DEBIAN-CVE-2024-2236", &.{}));
    try testing.expectEqualStrings("CVE-2024-45337", canonicalId("GO-2024-3321", &.{ "GHSA-v778-237x-gjrc", "CVE-2024-45337" }));
    try testing.expectEqualStrings("GHSA-xxxx-yyyy-zzzz", canonicalId("GO-2024-9999", &.{"GHSA-xxxx-yyyy-zzzz"}));
    try testing.expectEqualStrings("GHSA-xxxx-yyyy-zzzz", canonicalId("GHSA-xxxx-yyyy-zzzz", &.{}));
    try testing.expectEqualStrings("RUSTSEC-2024-0001", canonicalId("RUSTSEC-2024-0001", &.{}));
    try testing.expectEqualStrings("DLA-CVE-", canonicalId("DLA-CVE-", &.{}));
}

test "normaliseVersion: epoch composition, zero epoch, go v prefix" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("1:2.39.3-9ubuntu6.5", try normaliseVersion(arena, .os, "2.39.3-9ubuntu6.5", 1));
    try testing.expectEqualStrings("1:2.39.3-9ubuntu6.5", try normaliseVersion(arena, .os, "1:2.39.3-9ubuntu6.5", null));
    try testing.expectEqualStrings("1:2.39.3-9ubuntu6.5", try normaliseVersion(arena, .os, "1:2.39.3-9ubuntu6.5", 1));
    try testing.expectEqualStrings("4.4.20-6.el9", try normaliseVersion(arena, .os, "0:4.4.20-6.el9", 0));
    try testing.expectEqualStrings("4.4.20-6.el9", try normaliseVersion(arena, .os, "4.4.20-6.el9", 0));
    try testing.expectEqualStrings("1.2.3", try normaliseVersion(arena, .go, "v1.2.3", null));
    try testing.expectEqualStrings("1.2.3", try normaliseVersion(arena, .go, "1.2.3", null));
    try testing.expectEqualStrings("v1.2.3", try normaliseVersion(arena, .lang, "v1.2.3", null));
    try testing.expectEqualStrings("vendored", try normaliseVersion(arena, .go, "vendored", null));
}

test "normaliseName: lowercase everywhere, PEP 503 for pypi only" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqualStrings("libpam0g", try normaliseName(arena, .os, "LibPAM0g"));
    try testing.expectEqualStrings("typing-extensions", try normaliseName(arena, .pypi, "typing_extensions"));
    try testing.expectEqualStrings("zope-interface", try normaliseName(arena, .pypi, "zope.interface"));
    try testing.expectEqualStrings("a-b", try normaliseName(arena, .pypi, "A__.-b"));
    try testing.expectEqualStrings("typing_extensions", try normaliseName(arena, .lang, "typing_extensions"));
}

test "parseTrivy: os packages with epoch/release composed, findings by PkgName" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const side = try parseTrivy(arena, trivy_ubuntu_fixture);
    try testing.expect(side.complete);
    try testing.expectEqual(@as(usize, 4), side.packages.len);
    try testing.expectEqual(@as(usize, 4), side.package_total);
    try testing.expectEqual(@as(usize, 4), side.findings.len);
    try testing.expectEqualStrings("os:bsdutils", side.packages[0].key);
    try testing.expectEqualStrings("1:2.39.3-9ubuntu6.5", side.packages[0].version);
    try testing.expectEqualStrings("9.4-3ubuntu6.2", side.packages[1].version);
    try testing.expectEqualStrings("CVE-2026-13595", side.findings[0].id);
    try testing.expectEqualStrings("os:bsdutils", side.findings[0].key);
}

test "parseTrivy: lang results deduplicated across targets, non-package classes ignored" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const side = try parseTrivy(arena, trivy_gobinary_fixture);
    // 2 debian + github.com/example/lib + golang.org/x/crypto + stdlib (each once).
    try testing.expectEqual(@as(usize, 5), side.packages.len);
    // CVE-2024-2236, GHSA-xxxx (example/lib), CVE-2024-45337 (once, not per target).
    try testing.expectEqual(@as(usize, 3), side.findings.len);
    const crypto = for (side.packages) |p| {
        if (std.mem.eql(u8, p.name, "golang.org/x/crypto")) break p;
    } else unreachable;
    try testing.expectEqualStrings("lang:golang.org/x/crypto", crypto.key);
    try testing.expectEqualStrings("0.21.0", crypto.version);
    try testing.expectEqual(Kind.go, crypto.kind);
    const stdlib = for (side.packages) |p| {
        if (std.mem.eql(u8, p.name, "stdlib")) break p;
    } else unreachable;
    try testing.expectEqualStrings("1.22.5", stdlib.version);
}

test "parseSwivy: without packages[] the inventory comes from findings and is incomplete" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const side = try parseSwivy(arena, swivy_ubuntu_fixture);
    try testing.expect(!side.complete);
    try testing.expectEqual(@as(usize, 3), side.packages.len);
    try testing.expectEqual(@as(usize, 4), side.package_total); // declared package_count
    try testing.expectEqual(@as(usize, 4), side.findings.len);
    try testing.expectEqualStrings("CVE-2016-2781", side.findings[0].id);
    try testing.expectEqualStrings("UBUNTU-CVE-2016-2781", side.findings[0].raw_id);
}

test "parseSwivy: with packages[] the inventory is complete and aliases fold ids" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ubuntu = try parseSwivy(arena, swivy_ubuntu_full_fixture);
    try testing.expect(ubuntu.complete);
    try testing.expectEqual(@as(usize, 4), ubuntu.packages.len);
    try testing.expectEqual(@as(usize, 4), ubuntu.package_total);
    try testing.expectEqualStrings("1:2.39.3-9ubuntu6.5", ubuntu.packages[0].version);

    const go = try parseSwivy(arena, swivy_gobinary_fixture);
    try testing.expect(go.complete);
    // crypto appears under two paths but counts once.
    try testing.expectEqual(@as(usize, 4), go.packages.len);
    try testing.expectEqual(@as(usize, 3), go.findings.len);
    const crypto_finding = for (go.findings) |f| {
        if (std.mem.eql(u8, f.name, "golang.org/x/crypto")) break f;
    } else unreachable;
    try testing.expectEqualStrings("CVE-2024-45337", crypto_finding.id);
    try testing.expectEqualStrings("GO-2024-3321", crypto_finding.raw_id);
}

test "parseSwivy: a report without findings[] is rejected" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    try testing.expectError(error.NoFindings, parseSwivy(arena_state.allocator(), "{\"schema_version\": 2}"));
}

test "diff: partial swivy inventory classifies everything but missing_package" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const trivy = try parseTrivy(arena, trivy_ubuntu_fixture);
    const swivy = try parseSwivy(arena, swivy_ubuntu_fixture);
    const differences = try diff(arena, trivy, swivy);

    try testing.expectEqual(@as(usize, 0), countClass(differences, .missing_package));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .extra_package));
    try testing.expectEqual(@as(usize, 1), countClass(differences, .version_mismatch));
    try testing.expectEqual(@as(usize, 1), countClass(differences, .missing_finding));
    try testing.expectEqual(@as(usize, 1), countClass(differences, .extra_finding));
    try testing.expectEqual(@as(usize, 3), countClass(differences, .id_spelling));
    try testing.expectEqual(@as(usize, 6), differences.len);

    const vm = findDifference(differences, .version_mismatch, "libpam0g").?;
    try testing.expectEqualStrings("1.5.3-5ubuntu5.6", vm.trivy.?);
    try testing.expectEqualStrings("1.5.3-5ubuntu5.5", vm.swivy.?);

    const missing = findDifference(differences, .missing_finding, "bsdutils").?;
    try testing.expectEqualStrings("CVE-2026-13595", missing.id.?);

    const extra = findDifference(differences, .extra_finding, "libpam0g").?;
    try testing.expectEqualStrings("CVE-2026-99999", extra.id.?);
    try testing.expectEqualStrings("UBUNTU-CVE-2026-99999", extra.swivy.?);

    const spelling = findDifference(differences, .id_spelling, "dash").?;
    try testing.expectEqualStrings("CVE-2026-91187", spelling.id.?);
    try testing.expectEqualStrings("CVE-2026-91187", spelling.trivy.?);
    try testing.expectEqualStrings("UBUNTU-CVE-2026-91187", spelling.swivy.?);

    // Sorted by class then package.
    try testing.expectEqual(Class.version_mismatch, differences[0].class);
    try testing.expectEqual(Class.id_spelling, differences[differences.len - 1].class);
}

test "diff: complete swivy inventory classifies missing and extra packages" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const trivy = try parseTrivy(arena, trivy_ubuntu_fixture);
    const swivy = try parseSwivy(arena, swivy_ubuntu_full_fixture);
    const differences = try diff(arena, trivy, swivy);

    try testing.expectEqual(@as(usize, 1), countClass(differences, .missing_package));
    try testing.expectEqual(@as(usize, 1), countClass(differences, .extra_package));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .version_mismatch));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .missing_finding));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .extra_finding));
    try testing.expectEqual(@as(usize, 4), countClass(differences, .id_spelling));
    try testing.expect(findDifference(differences, .missing_package, "libpam0g") != null);
    const extra = findDifference(differences, .extra_package, "zlib1g").?;
    try testing.expectEqualStrings("1:1.3.dfsg-3.1ubuntu2.1", extra.swivy.?);
}

test "diff: go versions and aliases line up; stdlib is a missing package" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const trivy = try parseTrivy(arena, trivy_gobinary_fixture);
    const swivy = try parseSwivy(arena, swivy_gobinary_fixture);
    const differences = try diff(arena, trivy, swivy);

    try testing.expectEqual(@as(usize, 1), countClass(differences, .missing_package));
    const stdlib = findDifference(differences, .missing_package, "stdlib").?;
    // Trivy lists stdlib under both binaries; the path names each once.
    try testing.expectEqualStrings("usr/local/bin/app, usr/local/bin/tool", stdlib.path.?);
    try testing.expectEqual(@as(usize, 0), countClass(differences, .extra_package));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .version_mismatch));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .missing_finding));
    try testing.expectEqual(@as(usize, 0), countClass(differences, .extra_finding));
    try testing.expectEqual(@as(usize, 3), countClass(differences, .id_spelling));
    const lib = findDifference(differences, .id_spelling, "github.com/example/lib").?;
    try testing.expectEqualStrings("GHSA-xxxx-yyyy-zzzz", lib.trivy.?);
    try testing.expectEqualStrings("GO-2024-9999", lib.swivy.?);
    try testing.expectEqualStrings("usr/local/bin/app", lib.path.?);
}

test "diff and explain: paths follow the differing side and a path glob scopes an entry" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Trivy: json 2.7.2 from a gemspec. swivy: the same plus 2.7.1 from a
    // Gemfile.lock, and rubocop only from that lockfile; libc6 is an OS
    // package on both sides with no path anywhere.
    var tb: SideBuilder = .{ .arena = arena };
    try tb.addPackage(.lang, "json", "2.7.2", null, "specifications/default/json-2.7.2.gemspec");
    try tb.addPackage(.os, "libc6", "2.36-9", null, "");
    try tb.addPackage(.os, "libssl3", "3.0.2", null, "");
    try tb.addFinding(.os, "libssl3", "CVE-2026-1", &.{}, "");
    const trivy = tb.finish(true, null);

    var zb: SideBuilder = .{ .arena = arena };
    try zb.addPackage(.lang, "json", "2.7.2", null, "specifications/default/json-2.7.2.gemspec");
    try zb.addPackage(.lang, "json", "2.7.1", null, "gems/rbs-3.4.0/Gemfile.lock");
    try zb.addPackage(.lang, "rubocop", "1.59.0", null, "gems/rbs-3.4.0/Gemfile.lock");
    try zb.addPackage(.lang, "rubocop", "1.59.0", null, "gems/typeprof-0.21.9/Gemfile.lock");
    try zb.addPackage(.os, "libc6", "2.36-8", null, "");
    try zb.addFinding(.lang, "rubocop", "GHSA-aaaa-bbbb-cccc", &.{}, "gems/rbs-3.4.0/Gemfile.lock");
    const swivy = zb.finish(true, null);

    const differences = try diff(arena, trivy, swivy);
    // json + libc6 mismatches, libssl3 missing (package and finding),
    // rubocop extra (package and finding).
    try testing.expectEqual(@as(usize, 6), differences.len);

    const json = findDifference(differences, .version_mismatch, "json").?;
    try testing.expectEqualStrings("2.7.2", json.trivy.?);
    try testing.expectEqualStrings("2.7.1, 2.7.2", json.swivy.?);
    // Only the version one side lacks contributes its path.
    try testing.expectEqualStrings("gems/rbs-3.4.0/Gemfile.lock", json.path.?);

    const libc = findDifference(differences, .version_mismatch, "libc6").?;
    try testing.expect(libc.path == null);

    const rubocop = findDifference(differences, .extra_package, "rubocop").?;
    // Two lockfiles listed the same version: both paths, deduplicated.
    try testing.expectEqualStrings("gems/rbs-3.4.0/Gemfile.lock, gems/typeprof-0.21.9/Gemfile.lock", rubocop.path.?);

    const missing = findDifference(differences, .missing_package, "libssl3").?;
    try testing.expect(missing.path == null);
    const finding = findDifference(differences, .extra_finding, "rubocop").?;
    try testing.expectEqualStrings("gems/rbs-3.4.0/Gemfile.lock", finding.path.?);

    const entries = [_]Explained{
        .{ .class = "version_mismatch", .path = "*/Gemfile.lock", .reason = "lockfile versions" },
        .{ .class = "extra_package", .path = "*/Gemfile.lock", .reason = "lockfile packages" },
        .{ .class = "extra_finding", .path = "*/Gemfile.lock", .reason = "lockfile findings" },
    };
    const counts = explain(differences, &entries, "ruby");
    try testing.expectEqual(@as(usize, 3), counts.explained);
    try testing.expectEqual(@as(usize, 3), counts.unexplained);
    // `findDifference` copies, so re-read each entry after `explain` ran.
    try testing.expect(findDifference(differences, .version_mismatch, "json").?.explained);
    try testing.expect(findDifference(differences, .extra_package, "rubocop").?.explained);
    try testing.expect(findDifference(differences, .extra_finding, "rubocop").?.explained);
    // No path on either side: a path-scoped entry never matches.
    try testing.expect(!findDifference(differences, .version_mismatch, "libc6").?.explained);
    try testing.expect(!findDifference(differences, .missing_package, "libssl3").?.explained);
    try testing.expect(!findDifference(differences, .missing_finding, "libssl3").?.explained);
}

test "explain: a path glob must match every location a difference lists" {
    var differences = [_]Difference{
        // The version only swivy reports came from a lockfile: explained.
        .{ .class = .version_mismatch, .package = "json", .trivy = "2.7.2", .swivy = "2.7.1, 2.7.2", .path = "gems/rbs-3.4.0/Gemfile.lock" },
        // The installed gemspec version differs too: a lockfile entry must
        // not hide that, even though the joined list ends with the lockfile.
        .{ .class = .version_mismatch, .package = "rake", .trivy = "13.1.0", .swivy = "13.0.1, 13.2.0", .path = "specifications/rake-13.2.0.gemspec, gems/typeprof-0.21.9/Gemfile.lock" },
        // Two lockfiles: explained.
        .{ .class = .extra_package, .package = "rubocop", .swivy = "1.59.0", .path = "gems/rbs-3.4.0/Gemfile.lock, gems/typeprof-0.21.9/Gemfile.lock" },
        // An installed package.json next to the lockfile: Trivy should have
        // listed it too, so it stays unexplained.
        .{ .class = .extra_package, .package = "d3-color", .swivy = "1.4.1", .path = "node_modules/d3-color/package.json, third_party/package-lock.json" },
        // OS package, no path anywhere: a path-scoped entry never matches.
        .{ .class = .extra_package, .package = "libc6", .swivy = "2.36-9", .path = null },
    };
    const entries = [_]Explained{
        .{ .class = "version_mismatch", .path = "*/Gemfile.lock", .reason = "lockfile versions" },
        .{ .class = "extra_package", .path = "*/Gemfile.lock", .reason = "lockfile packages" },
        .{ .class = "extra_package", .path = "*/package-lock.json", .reason = "lockfile packages" },
    };
    const counts = explain(&differences, &entries, "ruby");
    try testing.expectEqual(@as(usize, 2), counts.explained);
    try testing.expectEqual(@as(usize, 3), counts.unexplained);
    try testing.expect(differences[0].explained);
    try testing.expect(!differences[1].explained);
    try testing.expect(differences[2].explained);
    try testing.expect(!differences[3].explained);
    try testing.expect(!differences[4].explained);

    try testing.expect(pathsMatch("*", null));
    try testing.expect(pathsMatch("*", ""));
    try testing.expect(pathsMatch("*", "a, b"));
    try testing.expect(pathsMatch("*.lock", "a/Gemfile.lock, b/Gemfile.lock"));
    try testing.expect(!pathsMatch("*.lock", "a/Gemfile.lock, b/x.gemspec"));
    try testing.expect(!pathsMatch("*/x", ""));
    try testing.expect(!pathsMatch("*/x", null));
}

test "explain: image/package/id globs and class must all match; --check counts the rest" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const entries = try std.json.parseFromSliceLeaky([]Explained, arena, explained_fixture, .{ .ignore_unknown_fields = true });
    try testing.expectEqual(@as(usize, 3), entries.len);
    try testing.expectEqualStrings("*", entries[0].id);

    const trivy = try parseTrivy(arena, trivy_ubuntu_fixture);
    const swivy = try parseSwivy(arena, swivy_ubuntu_fixture);
    const differences = try diff(arena, trivy, swivy);

    const counts = explain(differences, entries, "ubuntu");
    try testing.expectEqual(@as(usize, 5), counts.explained);
    try testing.expectEqual(@as(usize, 1), counts.unexplained);
    const extra = findDifference(differences, .extra_finding, "libpam0g").?;
    try testing.expect(!extra.explained);
    try testing.expect(extra.reason == null);
    const vm = findDifference(differences, .version_mismatch, "libpam0g").?;
    try testing.expect(vm.explained);
    try testing.expectEqualStrings("synthetic fixture: swivy reports the version from an older layer", vm.reason.?);
    const missing = findDifference(differences, .missing_finding, "bsdutils").?;
    try testing.expect(missing.explained);

    // Same differences, another image: only the wildcard id_spelling entry applies.
    const other = explain(differences, entries, "debian");
    try testing.expectEqual(@as(usize, 3), other.explained);
    try testing.expectEqual(@as(usize, 3), other.unexplained);

    try testing.expectEqual(Class.id_spelling, classFromName("id_spelling").?);
    try testing.expect(classFromName("bogus") == null);
}

test "trivyVersionInfo: version and vulnerability DB UpdatedAt" {
    const info = trivyVersionInfo(
        \\Version: 0.67.0
        \\Vulnerability DB:
        \\  Version: 2
        \\  UpdatedAt: 2026-09-25 06:36:11.019457553 +0000 UTC
        \\  NextUpdate: 2026-09-26 06:36:11.019457213 +0000 UTC
        \\  DownloadedAt: 2026-09-25 11:01:18.534049218 +0000 UTC
        \\Java DB:
        \\  Version: 1
        \\  UpdatedAt: 2026-09-19 01:01:52.688391724 +0000 UTC
        \\
    );
    try testing.expectEqualStrings("0.67.0", info.version);
    try testing.expectEqualStrings("2026-09-25 06:36:11.019457553 +0000 UTC", info.db_updated_at);

    const bare = trivyVersionInfo("Version: 0.67.0\n");
    try testing.expectEqualStrings("0.67.0", bare.version);
    try testing.expectEqualStrings("unknown", bare.db_updated_at);
}

test "summariseDbStatus: generation, built and age lines" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const text =
        \\generation:  3
        \\previous:    2
        \\built:       2026-09-25T11:27:01Z
        \\age:         2h15m ago
        \\ecosystems:
        \\  Alpine         status=fresh
        \\
    ;
    try testing.expectEqualStrings("generation 3 built 2026-09-25T11:27:01Z, age 2h15m ago", try summariseDbStatus(arena_state.allocator(), text));
    const old =
        \\generation:  3
        \\previous:    2
        \\age:         2h15m ago
        \\
    ;
    try testing.expectEqualStrings("generation 3, age 2h15m ago", try summariseDbStatus(arena_state.allocator(), old));
}

test "pullReference: tag dropped, digest appended, mirror rewrites docker.io" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const spec: ImageSpec = .{ .name = "alpine", .ref = "docker.io/library/alpine:3.20", .digest = "sha256:abc" };
    try testing.expectEqualStrings("docker.io/library/alpine@sha256:abc", try pullReference(arena, spec, null));
    try testing.expectEqualStrings("mirror.gcr.io/library/alpine@sha256:abc", try pullReference(arena, spec, "mirror.gcr.io"));
    const gcr: ImageSpec = .{ .name = "d", .ref = "gcr.io/distroless/base-debian12:latest", .digest = "sha256:def" };
    try testing.expectEqualStrings("gcr.io/distroless/base-debian12@sha256:def", try pullReference(arena, gcr, "mirror.gcr.io"));
    const port: ImageSpec = .{ .name = "p", .ref = "localhost:5000/repo/img:1.0", .digest = "sha256:0" };
    try testing.expectEqualStrings("localhost:5000/repo/img@sha256:0", try pullReference(arena, port, null));
}

test "parseArgs: defaults, overrides, repeated --only" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const defaults = try parseArgs(arena, &.{"parity"});
    try testing.expectEqualStrings(default_images, defaults.images);
    try testing.expectEqualStrings(default_json, defaults.json_out);
    try testing.expectEqual(@as(usize, 4), defaults.parallel);
    try testing.expect(defaults.db_dir == null);
    try testing.expect(!defaults.check);

    const argv = [_][:0]const u8{ "parity", "--db-dir", "bench/fixturedb", "--parallel", "2", "--only", "alpine", "--only", "debian", "--check", "--mirror", "mirror.gcr.io" };
    const opts = try parseArgs(arena, &argv);
    try testing.expectEqualStrings("bench/fixturedb", opts.db_dir.?);
    try testing.expectEqual(@as(usize, 2), opts.parallel);
    try testing.expectEqual(@as(usize, 2), opts.only.len);
    try testing.expectEqualStrings("debian", opts.only[1]);
    try testing.expect(opts.check);
    try testing.expectEqualStrings("mirror.gcr.io", opts.mirror.?);
}

test "selectImages: --only keeps requested order and rejects unknown names" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const all = [_]ImageSpec{
        .{ .name = "alpine", .ref = "a", .digest = "sha256:1" },
        .{ .name = "debian", .ref = "b", .digest = "sha256:2" },
    };
    const picked = try selectImages(arena, &all, &.{ "debian", "alpine" });
    try testing.expectEqual(@as(usize, 2), picked.len);
    try testing.expectEqualStrings("debian", picked[0].name);
    try testing.expectError(error.Usage, selectImages(arena, &all, &.{"nope"}));
}
