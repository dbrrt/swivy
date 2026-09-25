//! bench — reproducible benchmark harness for z2 (and Trivy when installed).
//!
//! Usage:
//!   bench [--manifest bench/images.json] [--iterations 5] [--set ci|local|live]
//!         [--z2 <path>] [--offline|--online] [--timings]
//!         [--json <out path>] [--check bench/budget.json]
//!
//! For every image in the chosen set the tool runs z2 N times as a child
//! process (`<z2> scan --tar <path> --format json [--offline] [--timings]`),
//! measures wall time on the monotonic `Io.Clock`, user/sys CPU time and peak
//! RSS from the child's rusage, and counts findings from the JSON on stdout.
//! If `trivy` is on PATH it is measured the same way; otherwise its columns
//! read "n/a". Medians are the gated statistic; min/max are reported for
//! context. `--check` compares z2 medians against `bench/budget.json`.
//!
//! Live set (spec 007 T006): a manifest entry with a `ref` and a pinned
//! `digest` (and no `path`) is a registry image. It is measured with four
//! tool variants instead of the tarball pair: `z2-registry-cold` (`z2 scan
//! <repo>@<digest> --offline --no-cache --timings` with `XDG_CACHE_HOME`,
//! `XDG_DATA_HOME` and `ZOCKER_ROOT` pointed at a directory that is wiped
//! before every iteration, so z2's layer cache and zocker's blob/token/
//! manifest caches are cold), `z2-registry-warm` (the same command without
//! `--no-cache`, in a cache directory primed by one untimed run),
//! `z2-docker` (`z2 scan <repo>@<digest> --from docker`) and `trivy` on the
//! image `docker pull`ed once, untimed, before the docker-side variants.
//! Registry images need the network, so they only run when `--set` names
//! their set explicitly and never under `--check`: `bench-check`/CI use the
//! `ci` set and can never reach them.
//!
//! The bench tool is deliberately independent of the `z2` module: it only
//! talks to the z2 binary through its CLI and JSON output, so a change in z2
//! internals can never skew the harness.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

const usage =
    \\usage: bench [options]
    \\
    \\  --manifest <path>    image manifest (default: bench/images.json)
    \\  --set <name>         set from the manifest to run (default: ci);
    \\                       registry images (`live`) need the network and
    \\                       run only when --set names them explicitly
    \\  --iterations <n>     runs per image and tool (default: 5)
    \\  --z2 <path>          z2 binary to measure (default: zig-out/bin/z2)
    \\  --offline            z2 --offline, trivy --offline-scan (default)
    \\  --online             let both tools reach their vulnerability sources
    \\  --timings            pass --timings to z2 and record its stage timings
    \\  --json <path>        results file (default: bench/results/latest.json)
    \\  --check <budget>     compare z2 medians to bench/budget.json ceilings;
    \\                       exit 1 on any violation
    \\  --db-dir <dir>       measure z2 against this local vulnerability
    \\                       database instead: `--db-only --db-dir <dir>`
    \\                       replaces `--offline` (spec 004 T032); trivy is
    \\                       unaffected
    \\  --help               this text
    \\
;

const default_manifest = "bench/images.json";
const default_z2 = "zig-out/bin/z2";
const default_json = "bench/results/latest.json";

// ---------------------------------------------------------------------------
// Manifest and budget schemas (parsed with std.json)
// ---------------------------------------------------------------------------

const Image = struct {
    name: []const u8,
    /// `docker save` tarball to scan; absent for a registry image.
    path: ?[]const u8 = null,
    /// Registry reference: the pull source for `bench/fetch.sh` (`local`
    /// set) or, with `digest`, the image the live variants scan.
    ref: ?[]const u8 = null,
    /// Pinned manifest (index) digest, `sha256:<hex>`. Its presence makes
    /// the entry a registry image (spec 007 T006).
    digest: ?[]const u8 = null,

    fn isRegistry(image: Image) bool {
        return image.digest != null;
    }

    /// `<repository>@<digest>`: the tag is dropped because a digest pins
    /// the image on its own, and `docker save`/`trivy image` resolve a
    /// digest-pulled image by `repo@digest` (a pull by digest tags
    /// nothing). Requires `isRegistry()`.
    fn pinnedRef(image: Image, arena: std.mem.Allocator) ![]const u8 {
        const ref = image.ref orelse return error.MissingRef;
        const digest = image.digest orelse return error.MissingDigest;
        const repo = repository(ref);
        return std.fmt.allocPrint(arena, "{s}@{s}", .{ repo, digest });
    }
};

/// `ref` without its `:tag` or `@digest` suffix. A `:` after the last `/`
/// is a tag separator; before it, it is a registry port.
fn repository(ref: []const u8) []const u8 {
    const end_at = std.mem.indexOfScalar(u8, ref, '@') orelse ref.len;
    const name = ref[0..end_at];
    const last_slash = std.mem.lastIndexOfScalar(u8, name, '/') orelse 0;
    const colon = std.mem.indexOfScalarPos(u8, name, last_slash, ':') orelse return name;
    return name[0..colon];
}

const Manifest = struct {
    sets: std.json.ArrayHashMap([]Image),
};

const ImageBudget = struct {
    wall_ms: ?f64 = null,
    max_rss_kb: ?f64 = null,
};

const Budget = struct {
    /// Fraction above a ceiling that is still tolerated (noise band).
    tolerance: f64 = 0.15,
    /// Optional per-metric tolerance overrides.
    tolerances: struct {
        wall_ms: ?f64 = null,
        max_rss_kb: ?f64 = null,
    } = .{},
    images: std.json.ArrayHashMap(ImageBudget),
};

// ---------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------

/// Stage timings as emitted by `z2 scan --format json --timings`.
const Timings = struct {
    manifest_ns: u64 = 0,
    layers_ns: u64 = 0,
    inventory_ns: u64 = 0,
    match_ns: u64 = 0,
    layer_tasks: u64 = 0,
    osv_tasks: u64 = 0,
    bytes_extracted: u64 = 0,
    /// Compressed bytes pulled from the registry (spec 007 T006); only a
    /// registry scan can report it, and only once z2 emits the key. `null`
    /// when the JSON has no `bytes_downloaded`.
    bytes_downloaded: ?u64 = null,
};

/// One iteration of one tool on one image.
const Sample = struct {
    wall_ns: u64,
    user_ns: ?u64,
    sys_ns: ?u64,
    max_rss_kb: ?u64,
    findings: ?u64,
    exit_code: u8,
    timings: ?Timings = null,
};

const Stat = struct {
    median: f64,
    min: f64,
    max: f64,
};

const TimingStats = struct {
    manifest_ms: Stat,
    layers_ms: Stat,
    inventory_ms: Stat,
    match_ms: Stat,
    layer_tasks: Stat,
    osv_tasks: Stat,
    bytes_extracted: Stat,
    bytes_downloaded: ?Stat,
};

const ToolStats = struct {
    wall_ms: Stat,
    user_ms: ?Stat,
    sys_ms: ?Stat,
    max_rss_kb: ?Stat,
    findings: ?Stat,
    timings: ?TimingStats,
};

const ToolReport = struct {
    tool: []const u8,
    available: bool,
    samples: []const Sample,
    stats: ?ToolStats,
};

const ImageReport = struct {
    name: []const u8,
    /// Tarball scanned, null for a registry image.
    path: ?[]const u8,
    /// `<repo>@<digest>` every live variant scanned, null for a tarball.
    ref: ?[]const u8 = null,
    tools: []const ToolReport,
};

const ToolInfo = struct {
    name: []const u8,
    path: []const u8,
    available: bool,
    version: []const u8,
};

const Host = struct {
    os: []const u8,
    arch: []const u8,
    cpu_count: usize,
    git_sha: []const u8,
};

const Report = struct {
    /// 2: `images[].path` may be null and `images[].ref` exists (registry
    /// images); `timings.bytes_downloaded` may be present.
    schema: u32 = 2,
    set: []const u8,
    iterations: usize,
    offline: bool,
    host: Host,
    tools: []const ToolInfo,
    images: []const ImageReport,
};

const Options = struct {
    manifest: []const u8 = default_manifest,
    set: []const u8 = "ci",
    /// `--set` was given on the command line: the only way a set with
    /// registry images may run.
    set_explicit: bool = false,
    iterations: usize = 5,
    z2: []const u8 = default_z2,
    offline: bool = true,
    timings: bool = false,
    json_out: []const u8 = default_json,
    check: ?[]const u8 = null,
    /// spec 004 T032: when set, z2 is measured against a local vulnerability
    /// database instead of `--offline` (which skips Stage 3 — both the
    /// local-db and online paths — entirely, `scanner.zig`'s `mergeAndScan`
    /// gates it on `!options.offline`). `--db-only` makes this a strict,
    /// no-network local-db-or-fail run (never a silent online fallback),
    /// matching design.md §10.4's "the existing `ci` image set runs with
    /// `--db-only` against the miniature database so the end-to-end budget
    /// includes the local match stage".
    db_dir: ?[]const u8 = null,
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout = &stdout_writer.interface;

    const args = try init.minimal.args.toSlice(arena);
    const opts = parseArgs(args) catch |err| switch (err) {
        error.Help => {
            try stdout.writeAll(usage);
            try stdout.flush();
            return;
        },
        else => return err,
    };

    const manifest_bytes = Io.Dir.cwd().readFileAlloc(io, opts.manifest, arena, .limited(1 << 20)) catch |err|
        return fail("cannot read manifest {s}: {s}\n", .{ opts.manifest, @errorName(err) });
    const manifest = std.json.parseFromSliceLeaky(Manifest, arena, manifest_bytes, .{
        .ignore_unknown_fields = true,
    }) catch |err| return fail("invalid manifest {s}: {s}\n", .{ opts.manifest, @errorName(err) });
    const images = manifest.sets.map.get(opts.set) orelse
        return fail("manifest {s} has no set named {s}\n", .{ opts.manifest, opts.set });

    // Tool discovery: z2 is required, trivy is optional.
    const z2_version = toolVersion(arena, gpa, io, &.{ opts.z2, "--version" }) catch |err| switch (err) {
        error.FileNotFound => return fail("z2 binary not found: {s} (build it first or pass --z2)\n", .{opts.z2}),
        else => return err,
    };
    const trivy_version: ?[]const u8 = toolVersion(arena, gpa, io, &.{ "trivy", "--version" }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    const tools = [_]ToolInfo{
        .{ .name = "z2", .path = opts.z2, .available = true, .version = z2_version },
        .{ .name = "trivy", .path = "trivy", .available = trivy_version != null, .version = trivy_version orelse "n/a" },
    };

    const host: Host = .{
        .os = @tagName(builtin.os.tag),
        .arch = @tagName(builtin.cpu.arch),
        .cpu_count = std.Thread.getCpuCount() catch 0,
        .git_sha = gitSha(arena, gpa, io),
    };

    std.log.info("set={s} iterations={d} z2={s} ({s}) trivy={s} cpus={d} sha={s}", .{
        opts.set,                   opts.iterations, opts.z2,      z2_version,
        trivy_version orelse "n/a", host.cpu_count,  host.git_sha,
    });

    if (liveRefusal(opts, images)) |reason| return fail("{s}\n", .{reason});

    var image_reports: std.ArrayList(ImageReport) = .empty;
    for (images) |image| {
        if (image.isRegistry()) {
            try image_reports.append(arena, try benchRegistryImage(arena, gpa, io, init.environ_map, opts, image, trivy_version != null));
            continue;
        }
        const path = image.path orelse
            return fail("manifest {s}: image {s} has neither a path nor a digest\n", .{ opts.manifest, image.name });
        Io.Dir.cwd().access(io, path, .{}) catch {
            std.log.warn("skipping {s}: {s} not present (run bench/fetch.sh for the local set)", .{ image.name, path });
            continue;
        };
        var tool_reports: std.ArrayList(ToolReport) = .empty;
        try tool_reports.append(arena, try benchTool(arena, gpa, io, .z2, opts, image, null));
        if (trivy_version != null) {
            try tool_reports.append(arena, try benchTool(arena, gpa, io, .trivy, opts, image, null));
        } else {
            try tool_reports.append(arena, unavailable(.trivy));
        }
        try image_reports.append(arena, .{
            .name = image.name,
            .path = path,
            .tools = tool_reports.items,
        });
    }

    const report: Report = .{
        .set = opts.set,
        .iterations = opts.iterations,
        .offline = opts.offline,
        .host = host,
        .tools = &tools,
        .images = image_reports.items,
    };

    try writeTable(stdout, report);
    try stdout.flush();

    try writeJsonFile(arena, io, opts.json_out, report);
    std.log.info("results written to {s}", .{opts.json_out});

    if (opts.check) |budget_path| {
        const budget_bytes = Io.Dir.cwd().readFileAlloc(io, budget_path, arena, .limited(1 << 20)) catch |err|
            return fail("cannot read budget {s}: {s}\n", .{ budget_path, @errorName(err) });
        const budget = std.json.parseFromSliceLeaky(Budget, arena, budget_bytes, .{
            .ignore_unknown_fields = true,
        }) catch |err| return fail("invalid budget {s}: {s}\n", .{ budget_path, @errorName(err) });
        const outcome = try checkBudget(arena, budget, report.images);
        try printCheck(stdout, budget_path, outcome);
        try stdout.flush();
        if (outcome.violations.len > 0) std.process.exit(1);
    }
}

fn parseArgs(args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--manifest")) {
            opts.manifest = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--set")) {
            opts.set = try nextArg(args, &i);
            opts.set_explicit = true;
        } else if (std.mem.eql(u8, arg, "--iterations")) {
            const value = try nextArg(args, &i);
            opts.iterations = std.fmt.parseInt(usize, value, 10) catch
                return fail("invalid --iterations: {s}\n", .{value});
            if (opts.iterations == 0) return fail("--iterations must be at least 1\n", .{});
        } else if (std.mem.eql(u8, arg, "--z2")) {
            opts.z2 = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--offline")) {
            opts.offline = true;
        } else if (std.mem.eql(u8, arg, "--online")) {
            opts.offline = false;
        } else if (std.mem.eql(u8, arg, "--timings")) {
            opts.timings = true;
        } else if (std.mem.eql(u8, arg, "--json")) {
            opts.json_out = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--check")) {
            opts.check = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-dir")) {
            opts.db_dir = try nextArg(args, &i);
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

fn fail(comptime fmt: []const u8, args: anytype) error{Usage} {
    std.debug.print(fmt, args);
    return error.Usage;
}

/// Why the chosen set may not run, or null when it may. A set with a
/// registry image needs the network, so it runs only when `--set` named it
/// explicitly and never under `--check`: `bench-check`/CI run the default
/// `ci` set with a budget and can never reach the live images.
fn liveRefusal(opts: Options, images: []const Image) ?[]const u8 {
    var any_registry = false;
    for (images) |image| any_registry = any_registry or image.isRegistry();
    if (!any_registry) return null;
    if (!opts.set_explicit) return "the default set contains registry images; pass --set explicitly to run them (they need the network)";
    if (opts.check != null) return "--check cannot gate a set with registry images: the live set needs the network and has no budget";
    return null;
}

fn unavailable(tool: Tool) ToolReport {
    return .{ .tool = tool.name(), .available = false, .samples = &.{}, .stats = null };
}

/// Spec 007 T006: one registry image through every live variant. Cold and
/// warm registry runs come first (they need nothing but the network), then
/// the image is `docker pull`ed once, untimed, so `z2 --from docker` and
/// `trivy image` measure the scan of an image the daemon already holds.
fn benchRegistryImage(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    parent_env: *const std.process.Environ.Map,
    opts: Options,
    image: Image,
    have_trivy: bool,
) !ImageReport {
    const pinned = try image.pinnedRef(arena);
    const cwd = try std.process.currentPathAlloc(io, arena);
    const cache_root_rel = try std.fs.path.join(arena, &.{ "bench", "cache", "live-cache", image.name });
    const cache_root_abs = try std.fs.path.join(arena, &.{ cwd, cache_root_rel });
    defer Io.Dir.cwd().deleteTree(io, cache_root_rel) catch |err| {
        std.log.warn("cannot remove {s}: {t}", .{ cache_root_rel, err });
    };

    var tool_reports: std.ArrayList(ToolReport) = .empty;
    for ([_]Tool{ .z2_registry_cold, .z2_registry_warm }) |tool| {
        const sub = try std.fs.path.join(arena, &.{ cache_root_rel, tool.name() });
        var env = try parent_env.clone(gpa);
        defer env.deinit();
        const dir_abs = try std.fs.path.join(arena, &.{ cache_root_abs, tool.name() });
        // z2's layer-metadata cache lives under $XDG_CACHE_HOME/z2/layers;
        // zocker's blob/token/manifest caches under $ZOCKER_ROOT, else
        // $XDG_DATA_HOME/zocker. Pointing all three at the same scratch
        // directory makes "cold" mean cold for every cache a scan can hit.
        try env.put("XDG_CACHE_HOME", dir_abs);
        try env.put("XDG_DATA_HOME", dir_abs);
        try env.put("ZOCKER_ROOT", dir_abs);
        try tool_reports.append(arena, try benchTool(arena, gpa, io, tool, opts, image, .{ .env = &env, .cache_dir = sub, .pinned = pinned }));
    }

    std.log.info("docker pull {s} (untimed)", .{pinned});
    const pull = try runMeasured(gpa, io, &.{ "docker", "pull", pinned }, null);
    defer gpa.free(pull.stdout);
    defer gpa.free(pull.stderr);
    const pulled = switch (pull.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!pulled) {
        std.debug.print("docker pull {s} failed\n{s}", .{ pinned, pull.stderr });
        return error.ChildFailed;
    }

    try tool_reports.append(arena, try benchTool(arena, gpa, io, .z2_docker, opts, image, .{ .pinned = pinned }));
    if (have_trivy) {
        try tool_reports.append(arena, try benchTool(arena, gpa, io, .trivy, opts, image, .{ .pinned = pinned }));
    } else {
        try tool_reports.append(arena, unavailable(.trivy));
    }
    return .{ .name = image.name, .path = null, .ref = pinned, .tools = tool_reports.items };
}

// ---------------------------------------------------------------------------
// Running child processes
// ---------------------------------------------------------------------------

const Tool = enum {
    z2,
    trivy,
    z2_registry_cold,
    z2_registry_warm,
    z2_docker,

    /// Report/table name: the tag with hyphens.
    fn name(tool: Tool) []const u8 {
        return switch (tool) {
            .z2 => "z2",
            .trivy => "trivy",
            .z2_registry_cold => "z2-registry-cold",
            .z2_registry_warm => "z2-registry-warm",
            .z2_docker => "z2-docker",
        };
    }

    fn isZ2(tool: Tool) bool {
        return tool != .trivy;
    }
};

/// How a live variant runs (spec 007 T006); null for a tarball image.
const LiveRun = struct {
    /// `<repo>@<digest>` handed to the tool.
    pinned: []const u8,
    /// Child environment (cache locations); null inherits the parent's.
    env: ?*const std.process.Environ.Map = null,
    /// Scratch cache directory: wiped before every cold iteration, primed
    /// by one untimed run before the warm iterations.
    cache_dir: ?[]const u8 = null,
};

const RunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,
    wall_ns: u64,
    rusage: ?std.posix.rusage,
};

/// Spawns `argv`, collects stdout/stderr and returns wall time (monotonic
/// clock around spawn..wait) plus the child's rusage when the platform
/// provides it. Like `std.process.run` but with resource statistics.
fn runMeasured(gpa: std.mem.Allocator, io: Io, argv: []const []const u8, environ_map: ?*const std.process.Environ.Map) !RunOutcome {
    const start = Io.Clock.awake.now(io);
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .environ_map = environ_map,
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

/// `resource_usage_statistics.rusage` is `?rusage` on POSIX and something
/// else elsewhere; normalise to an optional so the rest is platform-neutral.
fn rusageOf(child: *const std.process.Child) ?std.posix.rusage {
    const R = @TypeOf(child.resource_usage_statistics.rusage);
    if (R == ?std.posix.rusage) return child.resource_usage_statistics.rusage;
    return null;
}

fn timevalNs(tv: anytype) u64 {
    const sec: i64 = @intCast(tv.sec);
    const usec: i64 = @intCast(tv.usec);
    const ns = sec * std.time.ns_per_s + usec * std.time.ns_per_us;
    return if (ns > 0) @intCast(ns) else 0;
}

/// First line of `argv`'s stdout when it exits 0, otherwise "unknown".
/// `error.FileNotFound` propagates so callers can tell "absent" from
/// "present but has no --version".
fn toolVersion(arena: std.mem.Allocator, gpa: std.mem.Allocator, io: Io, argv: []const []const u8) ![]const u8 {
    const out = try runMeasured(gpa, io, argv, null);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    switch (out.term) {
        .exited => |code| if (code != 0) return "unknown",
        else => return "unknown",
    }
    const line = firstLine(out.stdout);
    if (line.len == 0) return "unknown";
    return try arena.dupe(u8, line);
}

fn firstLine(bytes: []const u8) []const u8 {
    const end = std.mem.indexOfScalar(u8, bytes, '\n') orelse bytes.len;
    return std.mem.trim(u8, bytes[0..end], " \t\r");
}

fn gitSha(arena: std.mem.Allocator, gpa: std.mem.Allocator, io: Io) []const u8 {
    return toolVersion(arena, gpa, io, &.{ "git", "rev-parse", "--short", "HEAD" }) catch "unknown";
}

fn benchTool(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    tool: Tool,
    opts: Options,
    image: Image,
    live: ?LiveRun,
) !ToolReport {
    var argv: std.ArrayList([]const u8) = .empty;
    switch (tool) {
        .z2 => {
            // --no-cache: without it, the second and later iterations (and
            // every later `bench-check` invocation on a persistent machine)
            // hit the layer-metadata cache (wave 3) and skip decompress+
            // tar-walk+classify entirely, so the "layers" stage this
            // benchmark exists to guard would silently stop being measured.
            try argv.appendSlice(arena, &.{ opts.z2, "scan", "--tar", image.path.?, "--format", "json", "--no-cache" });
            try appendZ2Options(arena, &argv, opts);
        },
        .z2_registry_cold => {
            try argv.appendSlice(arena, &.{ opts.z2, "scan", live.?.pinned, "--format", "json", "--no-cache", "--timings" });
            try appendZ2Options(arena, &argv, opts);
        },
        .z2_registry_warm => {
            try argv.appendSlice(arena, &.{ opts.z2, "scan", live.?.pinned, "--format", "json", "--timings" });
            try appendZ2Options(arena, &argv, opts);
        },
        .z2_docker => {
            try argv.appendSlice(arena, &.{ opts.z2, "scan", live.?.pinned, "--from", "docker", "--format", "json", "--no-cache", "--timings" });
            try appendZ2Options(arena, &argv, opts);
        },
        .trivy => {
            try argv.appendSlice(arena, &.{ "trivy", "image" });
            if (live) |l| {
                try argv.append(arena, l.pinned);
            } else {
                try argv.appendSlice(arena, &.{ "--input", image.path.? });
            }
            try argv.appendSlice(arena, &.{ "--skip-db-update", "--format", "json" });
            if (opts.offline) try argv.append(arena, "--offline-scan");
        },
    }
    const env: ?*const std.process.Environ.Map = if (live) |l| l.env else null;

    if (tool == .z2_registry_warm) {
        // Prime the cache with one untimed run: the cold variant ran with
        // --no-cache and wrote nothing, so the first cached run is a miss.
        const dir = live.?.cache_dir.?;
        try Io.Dir.cwd().createDirPath(io, dir);
        std.log.info("{s} {s}: priming {s} (untimed)", .{ tool.name(), image.name, dir });
        const primed = try runMeasured(gpa, io, argv.items, env);
        defer gpa.free(primed.stdout);
        defer gpa.free(primed.stderr);
        _ = try expectExit(tool, image, 0, primed);
    }

    const samples = try arena.alloc(Sample, opts.iterations);
    for (samples, 0..) |*sample, iteration| {
        if (tool == .z2_registry_cold) {
            const dir = live.?.cache_dir.?;
            // deleteTree tolerates a missing path.
            try Io.Dir.cwd().deleteTree(io, dir);
            try Io.Dir.cwd().createDirPath(io, dir);
        }
        const out = try runMeasured(gpa, io, argv.items, env);
        defer gpa.free(out.stdout);
        defer gpa.free(out.stderr);
        const code = try expectExit(tool, image, iteration + 1, out);

        const parsed = parseToolOutput(arena, tool, out.stdout) catch |err| {
            std.debug.print("{s} on {s}: cannot parse JSON output: {s}\n", .{ tool.name(), image.name, @errorName(err) });
            return error.ChildFailed;
        };
        // z2 also exits 1 on a usage error, which prints no JSON: a scan that
        // produced no `findings` array did not happen.
        if (tool.isZ2() and parsed.findings == null) {
            std.debug.print("{s} on {s} (iteration {d}) produced no JSON report\n{s}", .{ tool.name(), image.name, iteration + 1, out.stderr });
            return error.ChildFailed;
        }
        sample.* = .{
            .wall_ns = out.wall_ns,
            .user_ns = if (out.rusage) |ru| timevalNs(ru.utime) else null,
            .sys_ns = if (out.rusage) |ru| timevalNs(ru.stime) else null,
            .max_rss_kb = if (out.rusage != null) maxRssKb(&out) else null,
            .findings = parsed.findings,
            .exit_code = code,
            .timings = parsed.timings,
        };
        std.log.debug("{s} {s} #{d}: {d:.1} ms, findings={?d}", .{ tool.name(), image.name, iteration + 1, nsToMs(out.wall_ns), parsed.findings });
    }

    return .{
        .tool = tool.name(),
        .available = true,
        .samples = samples,
        .stats = try computeStats(arena, samples),
    };
}

/// The scan options every z2 variant shares: the vulnerability source
/// (`--db-only --db-dir`, `--offline` or online) and `--timings`.
fn appendZ2Options(arena: std.mem.Allocator, argv: *std.ArrayList([]const u8), opts: Options) !void {
    if (opts.db_dir) |dir| {
        try argv.appendSlice(arena, &.{ "--db-only", "--db-dir", dir });
    } else if (opts.offline) {
        try argv.append(arena, "--offline");
    }
    // Live variants already carry --timings (bytes downloaded); avoid a
    // duplicate flag when --timings was also given.
    if (opts.timings and !hasArg(argv.items, "--timings")) {
        try argv.append(arena, "--timings");
    }
}

fn hasArg(argv: []const []const u8, arg: []const u8) bool {
    for (argv) |a| if (std.mem.eql(u8, a, arg)) return true;
    return false;
}

/// Exit code of a run that counts as a successful scan, or
/// `error.ChildFailed` after printing the child's stderr. z2 exits 1 when
/// findings exist; that is a successful scan. `iteration` 0 is the untimed
/// priming run.
fn expectExit(tool: Tool, image: Image, iteration: usize, out: RunOutcome) !u8 {
    const code: u8 = switch (out.term) {
        .exited => |c| c,
        else => {
            std.debug.print("{s} on {s} (iteration {d}) terminated abnormally\n{s}", .{ tool.name(), image.name, iteration, out.stderr });
            return error.ChildFailed;
        },
    };
    const ok = if (tool.isZ2()) code == 0 or code == 1 else code == 0;
    if (!ok) {
        std.debug.print("{s} on {s} (iteration {d}) exited with {d}\n{s}", .{ tool.name(), image.name, iteration, code, out.stderr });
        return error.ChildFailed;
    }
    return code;
}

fn maxRssKb(out: *const RunOutcome) ?u64 {
    const ru = out.rusage orelse return null;
    if (ru.maxrss < 0) return null;
    // Linux/BSD report kilobytes; Darwin reports bytes.
    return switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => @as(u64, @intCast(ru.maxrss)) / 1024,
        else => @intCast(ru.maxrss),
    };
}

// ---------------------------------------------------------------------------
// Parsing tool output
// ---------------------------------------------------------------------------

const ParsedOutput = struct {
    findings: ?u64,
    timings: ?Timings,
};

/// z2: `findings` array length and, when present, the `timings` object.
/// trivy: total number of `Vulnerabilities` across `Results`.
fn parseToolOutput(arena: std.mem.Allocator, tool: Tool, stdout: []const u8) !ParsedOutput {
    const trimmed = std.mem.trim(u8, stdout, " \t\r\n");
    if (trimmed.len == 0) return .{ .findings = null, .timings = null };
    const root = try std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{});
    if (root != .object) return error.UnexpectedJson;
    if (!tool.isZ2()) return .{ .findings = trivyFindings(root), .timings = null };
    return .{
        .findings = if (root.object.get("findings")) |f| (if (f == .array) f.array.items.len else null) else null,
        .timings = if (root.object.get("timings")) |t| parseTimings(t) else null,
    };
}

fn parseTimings(value: std.json.Value) ?Timings {
    if (value != .object) return null;
    var t: Timings = .{};
    inline for (@typeInfo(Timings).@"struct".fields) |field| {
        if (value.object.get(field.name)) |v| {
            if (v == .integer and v.integer >= 0) @field(t, field.name) = @as(u64, @intCast(v.integer));
        }
    }
    return t;
}

fn trivyFindings(root: std.json.Value) ?u64 {
    const results = root.object.get("Results") orelse return 0;
    if (results != .array) return null;
    var total: u64 = 0;
    for (results.array.items) |result| {
        if (result != .object) continue;
        const vulns = result.object.get("Vulnerabilities") orelse continue;
        if (vulns == .array) total += vulns.array.items.len;
    }
    return total;
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

fn nsToMs(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / @as(f64, std.time.ns_per_ms);
}

/// Median (average of the two middle values for even counts), min and max.
/// `values` is sorted in place.
fn stat(values: []f64) Stat {
    std.debug.assert(values.len > 0);
    std.mem.sort(f64, values, {}, std.sort.asc(f64));
    const n = values.len;
    const median = if (n % 2 == 1) values[n / 2] else (values[n / 2 - 1] + values[n / 2]) / 2.0;
    return .{ .median = median, .min = values[0], .max = values[n - 1] };
}

/// Collects `getter(sample)` over all samples; null when no sample has it.
fn collect(arena: std.mem.Allocator, samples: []const Sample, comptime getter: fn (Sample) ?f64) !?Stat {
    var values: std.ArrayList(f64) = .empty;
    for (samples) |s| if (getter(s)) |v| try values.append(arena, v);
    if (values.items.len == 0) return null;
    return stat(values.items);
}

fn computeStats(arena: std.mem.Allocator, samples: []const Sample) !?ToolStats {
    if (samples.len == 0) return null;
    const G = struct {
        fn wall(s: Sample) ?f64 {
            return nsToMs(s.wall_ns);
        }
        fn user(s: Sample) ?f64 {
            return if (s.user_ns) |v| nsToMs(v) else null;
        }
        fn sys(s: Sample) ?f64 {
            return if (s.sys_ns) |v| nsToMs(v) else null;
        }
        fn rss(s: Sample) ?f64 {
            return if (s.max_rss_kb) |v| @floatFromInt(v) else null;
        }
        fn findings(s: Sample) ?f64 {
            return if (s.findings) |v| @floatFromInt(v) else null;
        }
        fn manifest(s: Sample) ?f64 {
            return if (s.timings) |t| nsToMs(t.manifest_ns) else null;
        }
        fn layers(s: Sample) ?f64 {
            return if (s.timings) |t| nsToMs(t.layers_ns) else null;
        }
        fn inventory(s: Sample) ?f64 {
            return if (s.timings) |t| nsToMs(t.inventory_ns) else null;
        }
        fn match(s: Sample) ?f64 {
            return if (s.timings) |t| nsToMs(t.match_ns) else null;
        }
        fn layerTasks(s: Sample) ?f64 {
            return if (s.timings) |t| @floatFromInt(t.layer_tasks) else null;
        }
        fn osvTasks(s: Sample) ?f64 {
            return if (s.timings) |t| @floatFromInt(t.osv_tasks) else null;
        }
        fn bytes(s: Sample) ?f64 {
            return if (s.timings) |t| @floatFromInt(t.bytes_extracted) else null;
        }
        fn downloaded(s: Sample) ?f64 {
            const t = s.timings orelse return null;
            return if (t.bytes_downloaded) |b| @floatFromInt(b) else null;
        }
    };
    const timings: ?TimingStats = if (try collect(arena, samples, G.manifest)) |manifest| .{
        .manifest_ms = manifest,
        .layers_ms = (try collect(arena, samples, G.layers)).?,
        .inventory_ms = (try collect(arena, samples, G.inventory)).?,
        .match_ms = (try collect(arena, samples, G.match)).?,
        .layer_tasks = (try collect(arena, samples, G.layerTasks)).?,
        .osv_tasks = (try collect(arena, samples, G.osvTasks)).?,
        .bytes_extracted = (try collect(arena, samples, G.bytes)).?,
        .bytes_downloaded = try collect(arena, samples, G.downloaded),
    } else null;
    return .{
        .wall_ms = (try collect(arena, samples, G.wall)).?,
        .user_ms = try collect(arena, samples, G.user),
        .sys_ms = try collect(arena, samples, G.sys),
        .max_rss_kb = try collect(arena, samples, G.rss),
        .findings = try collect(arena, samples, G.findings),
        .timings = timings,
    };
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn writeTable(w: *Io.Writer, report: Report) !void {
    try w.print("\nbench: set={s} iterations={d} offline={} cpus={d} sha={s}\n", .{
        report.set, report.iterations, report.offline, report.host.cpu_count, report.host.git_sha,
    });
    for (report.tools) |tool| {
        try w.print("  {s}: {s} ({s})\n", .{ tool.name, if (tool.available) tool.path else "not found", tool.version });
    }
    try w.print("\n{s:<14} {s:<16} {s:>26} {s:>10} {s:>10} {s:>12} {s:>9}\n", .{
        "IMAGE", "TOOL", "WALL ms (med/min/max)", "USER ms", "SYS ms", "MAX RSS kB", "FINDINGS",
    });
    for (report.images) |image| {
        for (image.tools) |tool| {
            try w.print("{s:<14} {s:<16} ", .{ image.name, tool.tool });
            const stats = tool.stats orelse {
                try w.writeAll("n/a\n");
                continue;
            };
            var buf: [64]u8 = undefined;
            const wall = try std.fmt.bufPrint(&buf, "{d:.1} / {d:.1} / {d:.1}", .{ stats.wall_ms.median, stats.wall_ms.min, stats.wall_ms.max });
            try w.print("{s:>26} ", .{wall});
            try printMedian(w, stats.user_ms, 10, 1);
            try printMedian(w, stats.sys_ms, 10, 1);
            try printMedian(w, stats.max_rss_kb, 12, 0);
            try printMedian(w, stats.findings, 9, 0);
            try w.writeByte('\n');
            if (stats.timings) |t| {
                try w.print("{s:<14} {s:<16} stages ms: manifest {d:.1}, layers {d:.1}, inventory {d:.1}, match {d:.1}; tasks: layers {d}, osv {d}; extracted {d} bytes", .{
                    "",                                                "",                t.manifest_ms.median,                          t.layers_ms.median,
                    t.inventory_ms.median,                             t.match_ms.median, @as(u64, @intFromFloat(t.layer_tasks.median)), @as(u64, @intFromFloat(t.osv_tasks.median)),
                    @as(u64, @intFromFloat(t.bytes_extracted.median)),
                });
                if (t.bytes_downloaded) |d| {
                    try w.print(", downloaded {d} bytes", .{@as(u64, @intFromFloat(d.median))});
                }
                try w.writeByte('\n');
            }
        }
    }
    try w.writeByte('\n');
}

fn printMedian(w: *Io.Writer, s: ?Stat, width: usize, comptime decimals: u8) !void {
    var buf: [32]u8 = undefined;
    const text = if (s) |v|
        try std.fmt.bufPrint(&buf, "{d:." ++ [_]u8{'0' + decimals} ++ "}", .{v.median})
    else
        "n/a";
    try w.splatByteAll(' ', width -| text.len);
    try w.writeAll(text);
    try w.writeByte(' ');
}

fn writeJsonFile(arena: std.mem.Allocator, io: Io, path: []const u8, report: Report) !void {
    if (std.fs.path.dirname(path)) |dir| try Io.Dir.cwd().createDirPath(io, dir);
    const bytes = try std.json.Stringify.valueAlloc(arena, report, .{ .whitespace = .indent_2 });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes });
}

// ---------------------------------------------------------------------------
// Budget check
// ---------------------------------------------------------------------------

const Violation = struct {
    image: []const u8,
    metric: []const u8,
    ceiling: f64,
    limit: f64,
    observed: f64,
    /// Percentage above the ceiling.
    delta_pct: f64,
};

const CheckOutcome = struct {
    violations: []const Violation,
    warnings: []const []const u8,
};

/// Compares each image's z2 medians to `ceiling * (1 + tolerance)`. An image
/// without a budget, or a budget without a measured metric, is a warning.
fn checkBudget(arena: std.mem.Allocator, budget: Budget, images: []const ImageReport) !CheckOutcome {
    var violations: std.ArrayList(Violation) = .empty;
    var warnings: std.ArrayList([]const u8) = .empty;
    for (images) |image| {
        const stats = z2Stats(image) orelse {
            try warnings.append(arena, try std.fmt.allocPrint(arena, "{s}: no z2 measurements", .{image.name}));
            continue;
        };
        const image_budget = budget.images.map.get(image.name) orelse {
            try warnings.append(arena, try std.fmt.allocPrint(arena, "{s}: no budget entry", .{image.name}));
            continue;
        };
        const checks = [_]struct { metric: []const u8, ceiling: ?f64, observed: ?Stat, tolerance: ?f64 }{
            .{ .metric = "wall_ms", .ceiling = image_budget.wall_ms, .observed = stats.wall_ms, .tolerance = budget.tolerances.wall_ms },
            .{ .metric = "max_rss_kb", .ceiling = image_budget.max_rss_kb, .observed = stats.max_rss_kb, .tolerance = budget.tolerances.max_rss_kb },
        };
        for (checks) |check| {
            const ceiling = check.ceiling orelse continue;
            const observed = check.observed orelse {
                try warnings.append(arena, try std.fmt.allocPrint(arena, "{s}: {s} has a budget but was not measured", .{ image.name, check.metric }));
                continue;
            };
            const limit = ceiling * (1.0 + (check.tolerance orelse budget.tolerance));
            if (observed.median > limit) {
                try violations.append(arena, .{
                    .image = image.name,
                    .metric = check.metric,
                    .ceiling = ceiling,
                    .limit = limit,
                    .observed = observed.median,
                    .delta_pct = (observed.median / ceiling - 1.0) * 100.0,
                });
            }
        }
    }
    return .{ .violations = violations.items, .warnings = warnings.items };
}

fn z2Stats(image: ImageReport) ?ToolStats {
    for (image.tools) |tool| {
        if (std.mem.eql(u8, tool.tool, "z2")) return tool.stats;
    }
    return null;
}

fn printCheck(w: *Io.Writer, budget_path: []const u8, outcome: CheckOutcome) !void {
    for (outcome.warnings) |warning| try w.print("warning: {s}\n", .{warning});
    if (outcome.violations.len == 0) {
        try w.print("budget check passed ({s})\n", .{budget_path});
        return;
    }
    try w.print("budget check FAILED ({s}): {d} violation(s)\n", .{ budget_path, outcome.violations.len });
    for (outcome.violations) |v| {
        try w.print("  {s} {s}: ceiling {d:.1}, limit {d:.1} (with tolerance), observed median {d:.1} (+{d:.1}%)\n", .{
            v.image, v.metric, v.ceiling, v.limit, v.observed, v.delta_pct,
        });
    }
}

// ---------------------------------------------------------------------------
// Tests (offline, no child processes)
// ---------------------------------------------------------------------------

const testing = std.testing;

test "stat: median of odd and even counts, min and max" {
    var odd = [_]f64{ 5, 1, 3 };
    const s1 = stat(&odd);
    try testing.expectEqual(@as(f64, 3), s1.median);
    try testing.expectEqual(@as(f64, 1), s1.min);
    try testing.expectEqual(@as(f64, 5), s1.max);

    var even = [_]f64{ 4, 1, 3, 2 };
    const s2 = stat(&even);
    try testing.expectEqual(@as(f64, 2.5), s2.median);
    try testing.expectEqual(@as(f64, 1), s2.min);
    try testing.expectEqual(@as(f64, 4), s2.max);
}

test "computeStats: optional metrics are null when no sample has them" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const samples = [_]Sample{
        .{ .wall_ns = 2_000_000, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 3, .exit_code = 1 },
        .{ .wall_ns = 1_000_000, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 3, .exit_code = 1 },
    };
    const stats = (try computeStats(arena, &samples)).?;
    try testing.expectEqual(@as(f64, 1.5), stats.wall_ms.median);
    try testing.expect(stats.user_ms == null);
    try testing.expect(stats.max_rss_kb == null);
    try testing.expectEqual(@as(f64, 3), stats.findings.?.median);
    try testing.expect(stats.timings == null);
}

test "parseToolOutput: z2 findings and optional timings" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const without = try parseToolOutput(arena, .z2,
        \\{"layers_scanned": 1, "package_count": 2, "findings": [{"a":1},{"b":2}], "os": null}
    );
    try testing.expectEqual(@as(?u64, 2), without.findings);
    try testing.expect(without.timings == null);

    const with = try parseToolOutput(arena, .z2,
        \\{"findings": [], "timings": {"manifest_ns": 10, "layers_ns": 20, "inventory_ns": 30,
        \\ "match_ns": 40, "layer_tasks": 2, "osv_tasks": 0, "bytes_extracted": 4096}}
    );
    try testing.expectEqual(@as(?u64, 0), with.findings);
    try testing.expectEqual(@as(u64, 20), with.timings.?.layers_ns);
    try testing.expectEqual(@as(u64, 4096), with.timings.?.bytes_extracted);
    try testing.expectEqual(@as(u64, 2), with.timings.?.layer_tasks);
}

test "parseToolOutput: trivy vulnerabilities are summed across results" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const parsed = try parseToolOutput(arena, .trivy,
        \\{"SchemaVersion": 2, "Results": [
        \\  {"Target": "a", "Vulnerabilities": [{"VulnerabilityID": "CVE-1"}, {"VulnerabilityID": "CVE-2"}]},
        \\  {"Target": "b"},
        \\  {"Target": "c", "Vulnerabilities": [{"VulnerabilityID": "CVE-3"}]}
        \\]}
    );
    try testing.expectEqual(@as(?u64, 3), parsed.findings);
    const clean = try parseToolOutput(arena, .trivy,
        \\{"SchemaVersion": 2}
    );
    try testing.expectEqual(@as(?u64, 0), clean.findings);
}

test "checkBudget: violations use ceiling*(1+tolerance), missing budget warns" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const budget = try std.json.parseFromSliceLeaky(Budget, arena,
        \\{"tolerance": 0.15, "tolerances": {"max_rss_kb": 0.5},
        \\ "images": {"alpine": {"wall_ms": 100, "max_rss_kb": 1000}, "debian": {"wall_ms": 100}}}
    , .{});

    const mk = struct {
        fn stats(wall: f64, rss: ?f64) ToolStats {
            return .{
                .wall_ms = .{ .median = wall, .min = wall, .max = wall },
                .user_ms = null,
                .sys_ms = null,
                .max_rss_kb = if (rss) |r| .{ .median = r, .min = r, .max = r } else null,
                .findings = null,
                .timings = null,
            };
        }
    };
    const images = [_]ImageReport{
        .{ .name = "alpine", .path = "", .tools = &.{
            .{ .tool = "z2", .available = true, .samples = &.{}, .stats = mk.stats(120, 1400) },
            .{ .tool = "trivy", .available = false, .samples = &.{}, .stats = null },
        } },
        .{ .name = "debian", .path = "", .tools = &.{
            .{ .tool = "z2", .available = true, .samples = &.{}, .stats = mk.stats(114, null) },
        } },
        .{ .name = "ubuntu", .path = "", .tools = &.{
            .{ .tool = "z2", .available = true, .samples = &.{}, .stats = mk.stats(1, 1) },
        } },
    };
    const outcome = try checkBudget(arena, budget, &images);

    // alpine wall 120 > 100*1.15 = 115 -> violation; rss 1400 <= 1000*1.5 -> ok.
    try testing.expectEqual(@as(usize, 1), outcome.violations.len);
    const v = outcome.violations[0];
    try testing.expectEqualStrings("alpine", v.image);
    try testing.expectEqualStrings("wall_ms", v.metric);
    try testing.expectEqual(@as(f64, 100), v.ceiling);
    try testing.expectApproxEqAbs(@as(f64, 115), v.limit, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 20), v.delta_pct, 1e-9);

    // debian wall 114 <= 115 -> ok; ubuntu has no budget -> warning only.
    try testing.expectEqual(@as(usize, 1), outcome.warnings.len);
    try testing.expectEqualStrings("ubuntu: no budget entry", outcome.warnings[0]);
}

test "parseArgs: defaults and overrides" {
    const defaults = try parseArgs(&[_][:0]const u8{"bench"});
    try testing.expectEqualStrings("ci", defaults.set);
    try testing.expect(!defaults.set_explicit);

    const argv = [_][:0]const u8{ "bench", "--set", "local", "--iterations", "3", "--online", "--check", "b.json" };
    const opts = try parseArgs(&argv);
    try testing.expectEqualStrings("local", opts.set);
    try testing.expect(opts.set_explicit);
    try testing.expectEqual(@as(usize, 3), opts.iterations);
    try testing.expect(!opts.offline);
    try testing.expectEqualStrings("b.json", opts.check.?);
    try testing.expectEqualStrings(default_z2, opts.z2);
    try testing.expectEqualStrings(default_manifest, opts.manifest);
}

test "repository: strips tag and digest, keeps a registry port" {
    try testing.expectEqualStrings("docker.io/library/alpine", repository("docker.io/library/alpine:3.20"));
    try testing.expectEqualStrings("docker.io/library/alpine", repository("docker.io/library/alpine:3.20@sha256:abc"));
    try testing.expectEqualStrings("docker.io/library/alpine", repository("docker.io/library/alpine@sha256:abc"));
    try testing.expectEqualStrings("localhost:5000/app", repository("localhost:5000/app:v1"));
    try testing.expectEqualStrings("alpine", repository("alpine"));
}

test "Image.pinnedRef: repo@digest, registry only" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const live: Image = .{ .name = "alpine-3.20", .ref = "docker.io/library/alpine:3.20", .digest = "sha256:d9e8" };
    try testing.expect(live.isRegistry());
    try testing.expectEqualStrings("docker.io/library/alpine@sha256:d9e8", try live.pinnedRef(arena));

    const tar: Image = .{ .name = "alpine", .path = "testdata/alpine/image.tar" };
    try testing.expect(!tar.isRegistry());
    try testing.expectError(error.MissingRef, tar.pinnedRef(arena));
}

test "Tool.name: hyphenated variant names, trivy is the only non-z2 tool" {
    try testing.expectEqualStrings("z2-registry-cold", Tool.z2_registry_cold.name());
    try testing.expectEqualStrings("z2-registry-warm", Tool.z2_registry_warm.name());
    try testing.expectEqualStrings("z2-docker", Tool.z2_docker.name());
    try testing.expectEqualStrings("z2", Tool.z2.name());
    try testing.expectEqualStrings("trivy", Tool.trivy.name());
    inline for (@typeInfo(Tool).@"enum".fields) |field| {
        const tool: Tool = @enumFromInt(field.value);
        try testing.expectEqual(tool != .trivy, tool.isZ2());
    }
}

test "liveRefusal: registry images need an explicit --set and no --check" {
    const tar_only = [_]Image{.{ .name = "alpine", .path = "testdata/alpine/image.tar" }};
    const with_live = [_]Image{
        .{ .name = "alpine", .path = "testdata/alpine/image.tar" },
        .{ .name = "alpine-3.20", .ref = "docker.io/library/alpine:3.20", .digest = "sha256:d9e8" },
    };
    // bench-check: default set, --check.
    try testing.expect(liveRefusal(.{ .check = "bench/budget.json" }, &tar_only) == null);
    // A registry image in a set that was not named explicitly is refused.
    try testing.expect(liveRefusal(.{ .set = "live" }, &with_live) != null);
    // ... and so is gating it with a budget.
    try testing.expect(liveRefusal(.{ .set = "live", .set_explicit = true, .check = "b.json" }, &with_live) != null);
    try testing.expect(liveRefusal(.{ .set = "live", .set_explicit = true }, &with_live) == null);
}

test "parseTimings: bytes_downloaded is optional and survives into the stats" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const without = try parseToolOutput(arena, .z2_registry_cold,
        \\{"findings": [], "timings": {"manifest_ns": 1, "layers_ns": 2, "inventory_ns": 3,
        \\ "match_ns": 4, "layer_tasks": 1, "osv_tasks": 0, "bytes_extracted": 10}}
    );
    try testing.expect(without.timings.?.bytes_downloaded == null);

    const with = try parseToolOutput(arena, .z2_registry_warm,
        \\{"findings": [], "timings": {"manifest_ns": 1, "layers_ns": 2, "inventory_ns": 3,
        \\ "match_ns": 4, "layer_tasks": 1, "osv_tasks": 0, "bytes_extracted": 10, "bytes_downloaded": 3456}}
    );
    try testing.expectEqual(@as(?u64, 3456), with.timings.?.bytes_downloaded);

    const samples = [_]Sample{
        .{ .wall_ns = 1, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 0, .exit_code = 0, .timings = with.timings },
        .{ .wall_ns = 1, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 0, .exit_code = 0, .timings = without.timings },
    };
    const stats = (try computeStats(arena, &samples)).?;
    try testing.expectEqual(@as(f64, 3456), stats.timings.?.bytes_downloaded.?.median);
    const none = (try computeStats(arena, samples[1..])).?;
    try testing.expect(none.timings.?.bytes_downloaded == null);
}
