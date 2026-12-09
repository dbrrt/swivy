//! bench — reproducible benchmark harness for swivy (and Trivy when installed).
//!
//! Usage:
//!   bench [--manifest bench/images.json] [--iterations 5] [--set ci|local|live]
//!         [--swivy <path>] [--offline|--online] [--timings]
//!         [--json <out path>] [--check bench/budget.json]
//!
//! For every image in the chosen set the tool runs swivy N times as a child
//! process (`<swivy> scan --tar <path> --format json [--offline] [--timings]`),
//! measures wall time on the monotonic `Io.Clock`, user/sys CPU time and peak
//! RSS from the child's rusage, and counts findings from the JSON on stdout.
//! If `trivy` is on PATH it is measured the same way; otherwise its columns
//! read "n/a". Medians are the gated statistic; min/max are reported for
//! context. `--check` compares swivy medians against `bench/budget.json`.
//!
//! Live set (spec 007 T006, like-for-like since spec 008 T011): a manifest
//! entry with a `ref` and a pinned `digest` (and no `path`) is a registry
//! image. It is measured with five tool variants instead of the tarball
//! pair, every one of them starting from "the image is not on this host":
//!   `swivy-registry-cold`   `swivy scan <repo>@<digest> --no-cache --timings`
//!                           with `XDG_CACHE_HOME`, `XDG_DATA_HOME` and
//!                           `CORAIL_ROOT` pointed at a directory wiped
//!                           before every iteration (swivy's layer cache and
//!                           corail's blob/token/manifest caches are cold);
//!   `swivy-registry-warm`   the same without `--no-cache`, in a cache
//!                           directory primed by one untimed run;
//!   `docker-pull+swivy-docker` `docker rmi` (untimed), then `docker pull` +
//!                           `swivy scan <repo>@<digest> --from docker` timed
//!                           as one measurement (the pull alone is kept as
//!                           `pull_ns`);
//!   `docker-pull+trivy`     `docker rmi` and `trivy clean --scan-cache`
//!                           (untimed), then `docker pull` + `trivy image`
//!                           timed as one measurement;
//!   `trivy-warm-pull`       `trivy image` on the already pulled image with
//!                           `trivy clean --scan-cache` before every timed
//!                           iteration (the old `trivy` row, minus its warm
//!                           analysis cache).
//! Every swivy row gets the same vulnerability source (`--db-only --db-dir` or
//! `--offline`), so with `--db-dir` swivy matches like Trivy does. A failed
//! iteration (Docker Hub `RateLimited`, a crashed child, a pull error) marks
//! the tool and the image failed, keeps the samples already taken and moves
//! on: the report is always written, and the process exits 1 at the end
//! when anything failed. `--mirror <host>` swaps the registry host of every
//! live ref (`docker.io/library/alpine@…` -> `mirror.gcr.io/library/alpine@…`)
//! for both sides when Docker Hub's anonymous pull limit is exhausted.
//! Registry images need the network, so they only run when `--set` names
//! their set explicitly and never under `--check`: `bench-check`/CI use the
//! `ci` set and can never reach them.
//!
//! The bench tool is deliberately independent of the `swivy` module: it only
//! talks to the swivy binary through its CLI and JSON output, so a change in swivy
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
    \\  --swivy <path>       swivy binary to measure (default: zig-out/bin/swivy)
    \\  --offline            swivy --offline, trivy --offline-scan (default)
    \\  --online             let both tools reach their vulnerability sources
    \\  --timings            pass --timings to swivy and record its stage timings
    \\  --json <path>        results file (default: bench/results/latest.json)
    \\  --check <budget>     compare swivy medians to bench/budget.json ceilings;
    \\                       exit 1 on any violation
    \\  --db-dir <dir>       measure swivy against this local vulnerability
    \\                       database instead: `--db-only --db-dir <dir>`
    \\                       replaces `--offline` (spec 004 T032); trivy is
    \\                       unaffected
    \\  --mirror <host>      live set: pull every registry image from this
    \\                       host instead of its own (docker.io/library/x ->
    \\                       <host>/library/x, same digest) on both the swivy
    \\                       and the docker/trivy side, e.g. mirror.gcr.io
    \\                       when Docker Hub's anonymous pull limit is spent
    \\  --persist-cache <dir> live set: keep each image's swivy-registry-cold/
    \\                       warm cache under <dir>/<image> instead of a
    \\                       scratch dir deleted at the end of the run, so a
    \\                       second invocation with the same <dir> measures
    \\                       against what the first one left behind (the
    \\                       CI-persisted-cache scenario, not the in-run
    \\                       "warm" proxy)
    \\  --help               this text
    \\
;

const default_manifest = "bench/images.json";
const default_swivy = "zig-out/bin/swivy";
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
    /// nothing). With `mirror`, the repository's registry host is replaced
    /// by it (a pull-through cache such as mirror.gcr.io serves the same
    /// content-addressed manifest under the same digest). Requires
    /// `isRegistry()`.
    fn pinnedRef(image: Image, arena: std.mem.Allocator, mirror: ?[]const u8) ![]const u8 {
        const ref = image.ref orelse return error.MissingRef;
        const digest = image.digest orelse return error.MissingDigest;
        const repo = repository(ref);
        if (mirror) |host| {
            return std.fmt.allocPrint(arena, "{s}/{s}@{s}", .{ host, withoutRegistry(repo), digest });
        }
        return std.fmt.allocPrint(arena, "{s}@{s}", .{ repo, digest });
    }
};

/// `repo` without its registry host. The first path component is a host
/// when it contains a `.` or a `:` or is `localhost` (the Docker reference
/// grammar); otherwise the repository has no host and is returned as is.
fn withoutRegistry(repo: []const u8) []const u8 {
    const slash = std.mem.indexOfScalar(u8, repo, '/') orelse return repo;
    const first = repo[0..slash];
    const is_host = std.mem.indexOfScalar(u8, first, '.') != null or
        std.mem.indexOfScalar(u8, first, ':') != null or
        std.mem.eql(u8, first, "localhost");
    return if (is_host) repo[slash + 1 ..] else repo;
}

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

/// Stage timings as emitted by `swivy scan --format json --timings`.
const Timings = struct {
    manifest_ns: u64 = 0,
    layers_ns: u64 = 0,
    inventory_ns: u64 = 0,
    match_ns: u64 = 0,
    layer_tasks: u64 = 0,
    osv_tasks: u64 = 0,
    bytes_extracted: u64 = 0,
    /// Compressed bytes pulled from the registry (spec 007 T006); only a
    /// registry scan can report it, and only once swivy emits the key. `null`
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
    /// `docker-pull+…` variants (spec 008 T011): wall time of the `docker
    /// pull` alone, so `wall_ns - pull_ns` is the scan of the pulled image.
    /// `wall_ns` spans pull and scan; `user_ns`/`sys_ns` are the sum of
    /// both children's rusage (the pull's bytes move inside dockerd, whose
    /// CPU no child rusage can see) and `max_rss_kb` is the larger one.
    pull_ns: ?u64 = null,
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
    /// `docker pull` alone and the scan that followed it (`wall - pull`),
    /// `docker-pull+…` variants only.
    pull_ms: ?Stat = null,
    scan_ms: ?Stat = null,
};

const ToolReport = struct {
    tool: []const u8,
    available: bool,
    samples: []const Sample,
    stats: ?ToolStats,
    /// An iteration (or the untimed priming/pull step) failed: `samples`
    /// holds the iterations completed before it and `failure` says why.
    failed: bool = false,
    failure: ?[]const u8 = null,
};

const ImageReport = struct {
    name: []const u8,
    /// Tarball scanned, null for a registry image.
    path: ?[]const u8,
    /// `<repo>@<digest>` every live variant scanned, null for a tarball.
    ref: ?[]const u8 = null,
    tools: []const ToolReport,
    /// Some tool on this image failed (see its `failure`).
    failed: bool = false,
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
    /// 3 (spec 008 T011): `samples[].pull_ns`, `stats.pull_ms`/`scan_ms`,
    /// `tools[].failed`/`failure`, `images[].failed`, `mirror`, `db_dir`
    /// and the `live` summary (ratios and verdicts) for a live set.
    schema: u32 = 3,
    set: []const u8,
    iterations: usize,
    offline: bool,
    /// `--db-dir` every swivy row matched against, null for `--offline`/online.
    db_dir: ?[]const u8 = null,
    /// `--mirror` host the live refs were rewritten to, null for none.
    mirror: ?[]const u8 = null,
    host: Host,
    tools: []const ToolInfo,
    images: []const ImageReport,
    /// Per-image ratios and success-criteria verdicts; null unless the set
    /// has a registry image.
    live: ?LiveSummary = null,
};

/// Spec 008 T011: what `moon run bench-live` is for. Medians of wall time,
/// ratios "other side / swivy", so >= 1 means swivy is faster.
const LiveImageSummary = struct {
    image: []const u8,
    ref: []const u8,
    failed: bool,
    swivy_registry_cold_ms: ?f64,
    swivy_registry_warm_ms: ?f64,
    /// `docker pull` + `swivy --from docker`, and its two halves.
    docker_pull_swivy_docker_ms: ?f64,
    docker_pull_ms: ?f64,
    swivy_docker_scan_ms: ?f64,
    /// `docker pull` + `trivy image` (cold scan cache), and its two halves.
    docker_pull_trivy_ms: ?f64,
    docker_pull_trivy_pull_ms: ?f64,
    trivy_scan_ms: ?f64,
    /// `trivy image` on the pulled image, cold scan cache.
    trivy_warm_pull_ms: ?f64,
    bytes_downloaded_cold: ?u64,
    /// Wave 3 SC-001: registry path (cold) >= 3x faster than pull + `--from docker`.
    ratio_docker_over_cold: ?f64,
    sc001_pass: ?bool,
    /// Wave 7 SC-003: registry path (cold) >= 5x faster than pull + Trivy.
    ratio_trivy_over_cold: ?f64,
    sc003_pass: ?bool,
    /// The same two ratios against the warm registry path.
    ratio_docker_over_warm: ?f64,
    ratio_trivy_over_warm: ?f64,
    /// Trivy's cold-cache scan of the pulled image over swivy's cold registry
    /// scan: the "image already on disk" comparison wave 7 printed, now
    /// with Trivy's analysis cache cleared.
    ratio_trivy_warm_pull_over_cold: ?f64,
};

const LiveTotals = struct {
    images: usize,
    images_failed: usize,
    sc001_images_passing: usize,
    sc003_images_passing: usize,
    median_ratio_docker_over_cold: ?f64,
    median_ratio_trivy_over_cold: ?f64,
    sc001_pass_median: ?bool,
    sc003_pass_median: ?bool,
};

const LiveSummary = struct {
    sc001_min_ratio: f64 = sc001_min_ratio,
    sc003_min_ratio: f64 = sc003_min_ratio,
    per_image: []const LiveImageSummary,
    summary: LiveTotals,
};

/// Wave 3 SC-001: swivy's registry path is at least 3x faster than pulling
/// through the daemon and scanning with `--from docker`.
const sc001_min_ratio: f64 = 3.0;
/// Wave 7 SC-003: at least 5x faster than pulling through the daemon and
/// scanning with Trivy.
const sc003_min_ratio: f64 = 5.0;

const Options = struct {
    manifest: []const u8 = default_manifest,
    set: []const u8 = "ci",
    /// `--set` was given on the command line: the only way a set with
    /// registry images may run.
    set_explicit: bool = false,
    iterations: usize = 5,
    swivy: []const u8 = default_swivy,
    offline: bool = true,
    timings: bool = false,
    json_out: []const u8 = default_json,
    check: ?[]const u8 = null,
    /// spec 004 T032: when set, swivy is measured against a local vulnerability
    /// database instead of `--offline` (which skips Stage 3 — both the
    /// local-db and online paths — entirely, `scanner.zig`'s `mergeAndScan`
    /// gates it on `!options.offline`). `--db-only` makes this a strict,
    /// no-network local-db-or-fail run (never a silent online fallback),
    /// matching design.md §10.4's "the existing `ci` image set runs with
    /// `--db-only` against the miniature database so the end-to-end budget
    /// includes the local match stage".
    db_dir: ?[]const u8 = null,
    /// Registry host substituted into every live ref (spec 008 T011).
    mirror: ?[]const u8 = null,
    /// When set, the live set's `swivy-registry-cold`/`swivy-registry-warm`
    /// per-image cache directory (`XDG_CACHE_HOME`/`XDG_DATA_HOME`/
    /// `CORAIL_ROOT`, see `benchRegistryImage`) lives under this directory
    /// instead of a `bench/cache/live-cache/<image>` scratch dir that gets
    /// deleted at the end of the run — and is *not* deleted, so a second
    /// invocation with the same `--persist-cache <dir>` sees whatever the
    /// first left behind. This is what turns the in-run "warm" number (a
    /// cache primed and consumed inside one process) into the number that
    /// actually matches a CI pipeline persisting this directory in its own
    /// cache between separate pipeline runs (see `bench/README.md`'s
    /// "Persisted cache across CI runs" section).
    persist_cache: ?[]const u8 = null,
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

    // Tool discovery: swivy is required, trivy is optional.
    const swivy_version = toolVersion(arena, gpa, io, &.{ opts.swivy, "--version" }) catch |err| switch (err) {
        error.FileNotFound => return fail("swivy binary not found: {s} (build it first or pass --swivy)\n", .{opts.swivy}),
        else => return err,
    };
    const trivy_version: ?[]const u8 = toolVersion(arena, gpa, io, &.{ "trivy", "--version" }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    const tools = [_]ToolInfo{
        .{ .name = "swivy", .path = opts.swivy, .available = true, .version = swivy_version },
        .{ .name = "trivy", .path = "trivy", .available = trivy_version != null, .version = trivy_version orelse "n/a" },
    };

    const host: Host = .{
        .os = @tagName(builtin.os.tag),
        .arch = @tagName(builtin.cpu.arch),
        .cpu_count = std.Thread.getCpuCount() catch 0,
        .git_sha = gitSha(arena, gpa, io),
    };

    std.log.info("set={s} iterations={d} swivy={s} ({s}) trivy={s} cpus={d} sha={s} db_dir={s} mirror={s}", .{
        opts.set,                   opts.iterations, opts.swivy,   swivy_version,
        trivy_version orelse "n/a", host.cpu_count,  host.git_sha, opts.db_dir orelse "none",
        opts.mirror orelse "none",
    });

    if (liveRefusal(opts, images)) |reason| return fail("{s}\n", .{reason});

    var image_reports: std.ArrayList(ImageReport) = .empty;
    var any_live = false;
    for (images) |image| {
        if (image.isRegistry()) {
            any_live = true;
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
        try tool_reports.append(arena, try benchTool(arena, gpa, io, .swivy, opts, image, null));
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

    var any_failed = false;
    for (image_reports.items) |image| any_failed = any_failed or image.failed;

    const report: Report = .{
        .set = opts.set,
        .iterations = opts.iterations,
        .offline = opts.offline,
        .db_dir = opts.db_dir,
        .mirror = opts.mirror,
        .host = host,
        .tools = &tools,
        .images = image_reports.items,
        .live = if (any_live) try liveSummary(arena, image_reports.items) else null,
    };

    try writeTable(stdout, report);
    if (report.live) |live| try writeLiveSummary(stdout, live);
    try stdout.flush();

    try writeJsonFile(arena, io, opts.json_out, report);
    std.log.info("results written to {s}", .{opts.json_out});
    if (any_failed) {
        // The partial report is on disk and printed; say so loudly. Under
        // --check the budget verdict is still printed first, but a failed
        // swivy run can never pass a budget check.
        std.debug.print("bench: some iterations failed, the report is partial (see FAILED rows)\n", .{});
    }
    defer if (any_failed) std.process.exit(1);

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
        } else if (std.mem.eql(u8, arg, "--swivy")) {
            opts.swivy = try nextArg(args, &i);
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
        } else if (std.mem.eql(u8, arg, "--mirror")) {
            opts.mirror = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--persist-cache")) {
            opts.persist_cache = try nextArg(args, &i);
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

/// Spec 007 T006 / 008 T011: one registry image through every live
/// variant. Cold and warm registry runs come first (they need nothing but
/// the network), then the docker-side variants, each of which removes the
/// image from the daemon and pulls it inside the timed window, and last
/// Trivy on the image the final pull left behind. That image is removed
/// again at the end so the next image's pull cannot reuse layers this run
/// fetched (a base layer shared between two live images, say). A failed
/// variant is recorded and the next one still runs.
fn benchRegistryImage(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    parent_env: *const std.process.Environ.Map,
    opts: Options,
    image: Image,
    have_trivy: bool,
) !ImageReport {
    const pinned = try image.pinnedRef(arena, opts.mirror);
    const cwd = try std.process.currentPathAlloc(io, arena);
    // `--persist-cache <dir>` keeps this image's registry-variant cache
    // under a directory the caller owns across separate `bench` invocations
    // (see `Options.persist_cache`'s doc comment); without it, the cache
    // lives in a scratch directory this function deletes on the way out,
    // as before.
    const cache_root_rel = try std.fs.path.join(arena, &.{
        opts.persist_cache orelse try std.fs.path.join(arena, &.{ "bench", "cache", "live-cache" }),
        image.name,
    });
    // `std.fs.path.join` does not special-case an absolute later component
    // (unlike `std.fs.path.resolve`) — it just joins segments with `/`, so
    // `--persist-cache /abs/dir` would otherwise silently land under
    // `<cwd>/abs/dir` instead of `/abs/dir`. Only the relative default
    // (`bench/cache/live-cache/<image>`) needs `cwd` prefixed.
    const cache_root_abs = if (std.fs.path.isAbsolute(cache_root_rel))
        cache_root_rel
    else
        try std.fs.path.join(arena, &.{ cwd, cache_root_rel });
    defer if (opts.persist_cache == null) {
        Io.Dir.cwd().deleteTree(io, cache_root_rel) catch |err| {
            std.log.warn("cannot remove {s}: {t}", .{ cache_root_rel, err });
        };
    };

    var tool_reports: std.ArrayList(ToolReport) = .empty;
    for ([_]Tool{ .swivy_registry_cold, .swivy_registry_warm }) |tool| {
        const sub = try std.fs.path.join(arena, &.{ cache_root_rel, tool.name() });
        var env = try parent_env.clone(gpa);
        defer env.deinit();
        const dir_abs = try std.fs.path.join(arena, &.{ cache_root_abs, tool.name() });
        // swivy's layer-metadata cache lives under $XDG_CACHE_HOME/swivy/layers;
        // corail's blob/token/manifest caches under $CORAIL_ROOT, else
        // $XDG_DATA_HOME/corail. Pointing all three at the same scratch
        // directory makes "cold" mean cold for every cache a scan can hit.
        try env.put("XDG_CACHE_HOME", dir_abs);
        try env.put("XDG_DATA_HOME", dir_abs);
        try env.put("CORAIL_ROOT", dir_abs);
        try tool_reports.append(arena, try benchTool(arena, gpa, io, tool, opts, image, .{ .env = &env, .cache_dir = sub, .pinned = pinned }));
    }

    try tool_reports.append(arena, try benchTool(arena, gpa, io, .docker_pull_swivy_docker, opts, image, .{ .pinned = pinned }));
    if (have_trivy) {
        try tool_reports.append(arena, try benchTool(arena, gpa, io, .docker_pull_trivy, opts, image, .{ .pinned = pinned }));
        try tool_reports.append(arena, try benchTool(arena, gpa, io, .trivy_warm_pull, opts, image, .{ .pinned = pinned }));
    } else {
        try tool_reports.append(arena, unavailable(.docker_pull_trivy));
        try tool_reports.append(arena, unavailable(.trivy_warm_pull));
    }
    dockerRemove(gpa, io, pinned);

    var failed = false;
    for (tool_reports.items) |tool| failed = failed or tool.failed;
    return .{ .name = image.name, .path = null, .ref = pinned, .tools = tool_reports.items, .failed = failed };
}

/// Removes the image `ref` names from the daemon (untimed) so the next
/// `docker pull` of it is cold. `docker rmi <repo>@<digest>` only untags
/// that one reference, and the image (and its layers) survives while any
/// other reference names the same image ID: the same digest pulled from
/// another registry (Docker Hub in one run, a mirror in the next) or the
/// mirror's own re-serialised index digest. So every digest reference of
/// the ID is untagged (they are the same content by definition), and when
/// a real tag still pins the image, which this harness never created, the
/// case is logged: the following pull then finds every layer on disk and
/// is not a cold pull. "No such image" is not an error here (the first
/// iteration starts without the image).
fn dockerRemove(gpa: std.mem.Allocator, io: Io, ref: []const u8) void {
    // The daemon may hold this digest under another repository name (the
    // same image pulled from Docker Hub by an earlier run, while this one
    // goes through a mirror): `docker image inspect <our ref>` cannot find
    // that, `docker images --digests` lists it.
    if (runMeasured(gpa, io, &.{ "docker", "images", "--digests", "--no-trunc", "--format", "{{.Repository}}@{{.Digest}}" }, null)) |listing| {
        defer gpa.free(listing.stdout);
        defer gpa.free(listing.stderr);
        var lines = std.mem.tokenizeScalar(u8, listing.stdout, '\n');
        while (lines.next()) |line| {
            const other = std.mem.trim(u8, line, " \r");
            if (sameDigest(other, ref) and !std.mem.eql(u8, other, ref)) dockerRemoveRefs(gpa, io, other);
        }
    } else |err| std.log.warn("docker images: {t}", .{err});
    dockerRemoveRefs(gpa, io, ref);
}

/// `a` and `b` are `<repo>@<digest>` references with the same digest.
fn sameDigest(a: []const u8, b: []const u8) bool {
    const da = std.mem.indexOfScalar(u8, a, '@') orelse return false;
    const db = std.mem.indexOfScalar(u8, b, '@') orelse return false;
    return a[da + 1 ..].len > 0 and std.mem.eql(u8, a[da + 1 ..], b[db + 1 ..]);
}

/// Untags every digest reference of the image `ref` names and reports a
/// tag that still pins it.
fn dockerRemoveRefs(gpa: std.mem.Allocator, io: Io, ref: []const u8) void {
    const info = dockerInspect(gpa, io, ref) orelse return;
    defer gpa.free(info);
    // `<id>|<tag> <tag> |<digest ref> <digest ref> `
    var parts = std.mem.splitScalar(u8, info, '|');
    const id = std.mem.trim(u8, parts.next() orelse return, " \n");
    const tags = std.mem.trim(u8, parts.next() orelse "", " \n");
    const digests = std.mem.trim(u8, parts.next() orelse "", " \n");
    var digest_refs = std.mem.tokenizeScalar(u8, digests, ' ');
    while (digest_refs.next()) |digest_ref| dockerRmi(gpa, io, digest_ref);
    if (dockerHas(gpa, io, id)) {
        std.log.warn("docker rmi left image {s} in the daemon (tags: {s}); the next pull of {s} is not cold", .{ id, tags, ref });
    }
}

fn dockerRmi(gpa: std.mem.Allocator, io: Io, ref: []const u8) void {
    const out = runMeasured(gpa, io, &.{ "docker", "rmi", ref }, null) catch |err| {
        std.log.warn("docker rmi {s}: {t}", .{ ref, err });
        return;
    };
    gpa.free(out.stdout);
    gpa.free(out.stderr);
}

/// `<id>|<tags>|<digest refs>` of the image `ref` names, or null when the
/// daemon does not hold it. Caller frees.
fn dockerInspect(gpa: std.mem.Allocator, io: Io, ref: []const u8) ?[]u8 {
    const out = runMeasured(gpa, io, &.{
        "docker",                                                                       "image", "inspect", "--format",
        "{{.Id}}|{{range .RepoTags}}{{.}} {{end}}|{{range .RepoDigests}}{{.}} {{end}}", ref,
    }, null) catch return null;
    defer gpa.free(out.stderr);
    if (!exitedZero(out.term)) {
        gpa.free(out.stdout);
        return null;
    }
    return out.stdout;
}

/// Whether the daemon holds `ref` (`docker image inspect`, untimed).
fn dockerHas(gpa: std.mem.Allocator, io: Io, ref: []const u8) bool {
    const out = runMeasured(gpa, io, &.{ "docker", "image", "inspect", "--format", "{{.Id}}", ref }, null) catch return false;
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    return switch (out.term) {
        .exited => |code| code == 0,
        else => false,
    };
}

/// `trivy clean --scan-cache` (untimed): drops Trivy's per-layer analysis
/// results so the next `trivy image` analyses the image again instead of
/// replaying a cached result.
fn trivyCleanScanCache(gpa: std.mem.Allocator, io: Io) !void {
    const out = try runMeasured(gpa, io, &.{ "trivy", "clean", "--scan-cache" }, null);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    switch (out.term) {
        .exited => |code| if (code == 0) return,
        else => {},
    }
    std.debug.print("trivy clean --scan-cache failed\n{s}", .{out.stderr});
    return error.ChildFailed;
}

// ---------------------------------------------------------------------------
// Running child processes
// ---------------------------------------------------------------------------

const Tool = enum {
    swivy,
    trivy,
    swivy_registry_cold,
    swivy_registry_warm,
    docker_pull_swivy_docker,
    docker_pull_trivy,
    trivy_warm_pull,

    /// Report/table name.
    fn name(tool: Tool) []const u8 {
        return switch (tool) {
            .swivy => "swivy",
            .trivy => "trivy",
            .swivy_registry_cold => "swivy-registry-cold",
            .swivy_registry_warm => "swivy-registry-warm",
            .docker_pull_swivy_docker => "docker-pull+swivy-docker",
            .docker_pull_trivy => "docker-pull+trivy",
            .trivy_warm_pull => "trivy-warm-pull",
        };
    }

    /// The scanner the timed command runs (its exit-code contract and JSON
    /// shape).
    fn isSwivy(tool: Tool) bool {
        return switch (tool) {
            .swivy, .swivy_registry_cold, .swivy_registry_warm, .docker_pull_swivy_docker => true,
            .trivy, .docker_pull_trivy, .trivy_warm_pull => false,
        };
    }

    /// The timed window starts with `docker rmi` (untimed) and `docker
    /// pull` (timed) of the pinned ref.
    fn pullsInsideTiming(tool: Tool) bool {
        return tool == .docker_pull_swivy_docker or tool == .docker_pull_trivy;
    }

    /// Trivy's analysis cache is dropped before every timed iteration.
    fn clearsTrivyCache(tool: Tool) bool {
        return tool == .docker_pull_trivy or tool == .trivy_warm_pull;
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
        .swivy => {
            // --no-cache: without it, the second and later iterations (and
            // every later `bench-check` invocation on a persistent machine)
            // hit the layer-metadata cache (wave 3) and skip decompress+
            // tar-walk+classify entirely, so the "layers" stage this
            // benchmark exists to guard would silently stop being measured.
            try argv.appendSlice(arena, &.{ opts.swivy, "scan", "--tar", image.path.?, "--format", "json", "--no-cache" });
            try appendSwivyOptions(arena, &argv, opts);
        },
        .swivy_registry_cold => {
            try argv.appendSlice(arena, &.{ opts.swivy, "scan", live.?.pinned, "--format", "json", "--no-cache", "--timings" });
            try appendSwivyOptions(arena, &argv, opts);
        },
        .swivy_registry_warm => {
            try argv.appendSlice(arena, &.{ opts.swivy, "scan", live.?.pinned, "--format", "json", "--timings" });
            try appendSwivyOptions(arena, &argv, opts);
        },
        .docker_pull_swivy_docker => {
            try argv.appendSlice(arena, &.{ opts.swivy, "scan", live.?.pinned, "--from", "docker", "--format", "json", "--no-cache", "--timings" });
            try appendSwivyOptions(arena, &argv, opts);
        },
        .trivy, .docker_pull_trivy, .trivy_warm_pull => {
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

    var samples: std.ArrayList(Sample) = .empty;
    var failure: Failure = .{ .arena = arena, .tool = tool, .image = image };

    if (tool == .swivy_registry_warm and opts.persist_cache == null) {
        // Prime the cache with one untimed run: the cold variant ran with
        // --no-cache and wrote nothing, so the first cached run is a miss.
        // Skipped under `--persist-cache`: there the point is to measure
        // whatever a prior, separate invocation actually left behind (a
        // real CI-restored cache, empty or not), not to force this run's
        // own warm state regardless of it.
        const dir = live.?.cache_dir.?;
        try Io.Dir.cwd().createDirPath(io, dir);
        std.log.info("{s} {s}: priming {s} (untimed)", .{ tool.name(), image.name, dir });
        primeWarm(gpa, io, argv.items, env, &failure) catch |err| switch (err) {
            error.ChildFailed => return failure.report(samples.items),
            else => return err,
        };
    }

    for (0..opts.iterations) |iteration| {
        const sample = benchIteration(arena, gpa, io, tool, argv.items, env, live, iteration + 1, &failure) catch |err| switch (err) {
            error.ChildFailed => return failure.report(samples.items),
            else => return err,
        };
        try samples.append(arena, sample);
        std.log.debug("{s} {s} #{d}: {d:.1} ms, findings={?d}", .{ tool.name(), image.name, iteration + 1, nsToMs(sample.wall_ns), sample.findings });
    }

    return .{
        .tool = tool.name(),
        .available = true,
        .samples = samples.items,
        .stats = try computeStats(arena, samples.items),
    };
}

/// Why a tool's run stopped, kept so the report can carry it (spec 008
/// T011: a failed iteration produces a partial report, not an abort).
const Failure = struct {
    arena: std.mem.Allocator,
    tool: Tool,
    image: Image,
    reason: ?[]const u8 = null,

    /// Records `fmt` as the reason, prints it, and returns the error the
    /// callers unwind with. `iteration` 0 is the untimed priming run.
    fn set(self: *Failure, iteration: usize, comptime fmt: []const u8, args: anytype) error{ChildFailed} {
        const detail = std.fmt.allocPrint(self.arena, fmt, args) catch "out of memory";
        self.reason = std.fmt.allocPrint(self.arena, "{s} on {s} (iteration {d}): {s}", .{
            self.tool.name(), self.image.name, iteration, detail,
        }) catch detail;
        std.debug.print("{s}\n", .{self.reason.?});
        return error.ChildFailed;
    }

    fn report(self: Failure, samples: []const Sample) ToolReport {
        return .{
            .tool = self.tool.name(),
            .available = true,
            .samples = samples,
            .stats = computeStats(self.arena, samples) catch null,
            .failed = true,
            .failure = self.reason orelse "failed",
        };
    }
};

fn primeWarm(gpa: std.mem.Allocator, io: Io, argv: []const []const u8, env: ?*const std.process.Environ.Map, failure: *Failure) !void {
    const primed = try runMeasured(gpa, io, argv, env);
    defer gpa.free(primed.stdout);
    defer gpa.free(primed.stderr);
    _ = try expectExit(0, primed, failure);
}

/// One timed iteration: the variant's untimed preparation (wipe the cold
/// cache, `docker rmi`, `trivy clean --scan-cache`), then the measurement
/// (`docker pull` + scan for the `docker-pull+…` variants, the scan alone
/// otherwise).
fn benchIteration(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    tool: Tool,
    argv: []const []const u8,
    env: ?*const std.process.Environ.Map,
    live: ?LiveRun,
    iteration: usize,
    failure: *Failure,
) !Sample {
    if (tool == .swivy_registry_cold) {
        const dir = live.?.cache_dir.?;
        // deleteTree tolerates a missing path.
        try Io.Dir.cwd().deleteTree(io, dir);
        try Io.Dir.cwd().createDirPath(io, dir);
    }
    if (tool.pullsInsideTiming()) dockerRemove(gpa, io, live.?.pinned);
    if (tool == .trivy_warm_pull and !dockerHas(gpa, io, live.?.pinned)) {
        // The pull variant before us failed or was skipped: fetch untimed.
        std.log.info("docker pull {s} (untimed)", .{live.?.pinned});
        const pull = try runMeasured(gpa, io, &.{ "docker", "pull", live.?.pinned }, null);
        defer gpa.free(pull.stdout);
        defer gpa.free(pull.stderr);
        if (!exitedZero(pull.term)) return failure.set(iteration, "docker pull failed: {s}", .{lastLine(pull.stderr)});
    }
    if (tool.clearsTrivyCache()) {
        trivyCleanScanCache(gpa, io) catch return failure.set(iteration, "trivy clean --scan-cache failed", .{});
    }

    var pull: ?RunOutcome = null;
    defer if (pull) |p| {
        gpa.free(p.stdout);
        gpa.free(p.stderr);
    };
    const start = Io.Clock.awake.now(io);
    if (tool.pullsInsideTiming()) {
        pull = try runMeasured(gpa, io, &.{ "docker", "pull", live.?.pinned }, null);
        if (!exitedZero(pull.?.term)) return failure.set(iteration, "docker pull failed: {s}", .{lastLine(pull.?.stderr)});
    }
    const out = try runMeasured(gpa, io, argv, env);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    const end = Io.Clock.awake.now(io);
    const code = try expectExit(iteration, out, failure);

    const parsed = parseToolOutput(arena, tool, out.stdout) catch |err|
        return failure.set(iteration, "cannot parse JSON output: {s}", .{@errorName(err)});
    // swivy also exits 1 on a usage error, which prints no JSON: a scan that
    // produced no `findings` array did not happen.
    if (tool.isSwivy() and parsed.findings == null) {
        return failure.set(iteration, "produced no JSON report: {s}", .{lastLine(out.stderr)});
    }

    var sample: Sample = .{
        .wall_ns = out.wall_ns,
        .user_ns = if (out.rusage) |ru| timevalNs(ru.utime) else null,
        .sys_ns = if (out.rusage) |ru| timevalNs(ru.stime) else null,
        .max_rss_kb = if (out.rusage != null) maxRssKb(&out) else null,
        .findings = parsed.findings,
        .exit_code = code,
        .timings = parsed.timings,
    };
    if (pull) |p| {
        // One measurement from before the pull's spawn to after the scan's
        // exit; the pull's own wall time is kept beside it.
        const elapsed = start.durationTo(end).nanoseconds;
        sample.wall_ns = if (elapsed > 0) @intCast(elapsed) else 0;
        sample.pull_ns = p.wall_ns;
        if (p.rusage) |ru| {
            sample.user_ns = (sample.user_ns orelse 0) + timevalNs(ru.utime);
            sample.sys_ns = (sample.sys_ns orelse 0) + timevalNs(ru.stime);
            if (maxRssKb(&p)) |rss| sample.max_rss_kb = @max(sample.max_rss_kb orelse 0, rss);
        }
    }
    return sample;
}

fn exitedZero(term: std.process.Child.Term) bool {
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

/// Last non-empty line: where a tool's error message usually is (swivy logs
/// `info:` progress lines above it).
fn lastLine(bytes: []const u8) []const u8 {
    var it = std.mem.splitBackwardsScalar(u8, bytes, '\n');
    while (it.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len > 0) return trimmed;
    }
    return "";
}

/// The scan options every swivy variant shares: the vulnerability source
/// (`--db-only --db-dir`, `--offline` or online) and `--timings`.
fn appendSwivyOptions(arena: std.mem.Allocator, argv: *std.ArrayList([]const u8), opts: Options) !void {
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
/// `error.ChildFailed` with the reason recorded in `failure`. swivy exits 1
/// when findings exist; that is a successful scan. `iteration` 0 is the
/// untimed priming run.
fn expectExit(iteration: usize, out: RunOutcome, failure: *Failure) !u8 {
    const code: u8 = switch (out.term) {
        .exited => |c| c,
        else => return failure.set(iteration, "terminated abnormally: {s}", .{lastLine(out.stderr)}),
    };
    const ok = if (failure.tool.isSwivy()) code == 0 or code == 1 else code == 0;
    if (!ok) return failure.set(iteration, "exited with {d}: {s}", .{ code, lastLine(out.stderr) });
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

/// swivy: `findings` array length and, when present, the `timings` object.
/// trivy: total number of `Vulnerabilities` across `Results`.
fn parseToolOutput(arena: std.mem.Allocator, tool: Tool, stdout: []const u8) !ParsedOutput {
    const trimmed = std.mem.trim(u8, stdout, " \t\r\n");
    if (trimmed.len == 0) return .{ .findings = null, .timings = null };
    const root = try std.json.parseFromSliceLeaky(std.json.Value, arena, trimmed, .{});
    if (root != .object) return error.UnexpectedJson;
    if (!tool.isSwivy()) return .{ .findings = trivyFindings(root), .timings = null };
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
        fn pull(s: Sample) ?f64 {
            return if (s.pull_ns) |v| nsToMs(v) else null;
        }
        fn scan(s: Sample) ?f64 {
            return if (s.pull_ns) |v| nsToMs(s.wall_ns -| v) else null;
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
        .pull_ms = try collect(arena, samples, G.pull),
        .scan_ms = try collect(arena, samples, G.scan),
    };
}

// ---------------------------------------------------------------------------
// Live summary (spec 008 T011)
// ---------------------------------------------------------------------------

fn toolWallMedian(image: ImageReport, tool: Tool) ?f64 {
    const stats = toolStats(image, tool) orelse return null;
    return stats.wall_ms.median;
}

fn toolStats(image: ImageReport, tool: Tool) ?ToolStats {
    for (image.tools) |t| {
        if (std.mem.eql(u8, t.tool, tool.name())) return t.stats;
    }
    return null;
}

fn ratio(numerator: ?f64, denominator: ?f64) ?f64 {
    const n = numerator orelse return null;
    const d = denominator orelse return null;
    if (d <= 0) return null;
    return n / d;
}

fn passes(r: ?f64, min: f64) ?bool {
    return if (r) |v| v >= min else null;
}

/// Ratios and verdicts for every registry image in `images` (tarball
/// images are skipped). A ratio whose operand is missing (a failed or
/// unavailable variant) is null and counts as neither pass nor fail; the
/// medians in `summary` are over the images that have the ratio.
fn liveSummary(arena: std.mem.Allocator, images: []const ImageReport) !LiveSummary {
    var per_image: std.ArrayList(LiveImageSummary) = .empty;
    var docker_ratios: std.ArrayList(f64) = .empty;
    var trivy_ratios: std.ArrayList(f64) = .empty;
    var totals: LiveTotals = .{
        .images = 0,
        .images_failed = 0,
        .sc001_images_passing = 0,
        .sc003_images_passing = 0,
        .median_ratio_docker_over_cold = null,
        .median_ratio_trivy_over_cold = null,
        .sc001_pass_median = null,
        .sc003_pass_median = null,
    };
    for (images) |image| {
        const ref = image.ref orelse continue;
        const cold = toolWallMedian(image, .swivy_registry_cold);
        const warm = toolWallMedian(image, .swivy_registry_warm);
        const docker = toolStats(image, .docker_pull_swivy_docker);
        const trivy = toolStats(image, .docker_pull_trivy);
        const trivy_warm = toolWallMedian(image, .trivy_warm_pull);
        const docker_wall: ?f64 = if (docker) |s| s.wall_ms.median else null;
        const trivy_wall: ?f64 = if (trivy) |s| s.wall_ms.median else null;
        const cold_stats = toolStats(image, .swivy_registry_cold);
        const downloaded: ?u64 = if (cold_stats) |s| (if (s.timings) |t| (if (t.bytes_downloaded) |d| @as(u64, @intFromFloat(d.median)) else null) else null) else null;

        const r_docker = ratio(docker_wall, cold);
        const r_trivy = ratio(trivy_wall, cold);
        const entry: LiveImageSummary = .{
            .image = image.name,
            .ref = ref,
            .failed = image.failed,
            .swivy_registry_cold_ms = cold,
            .swivy_registry_warm_ms = warm,
            .docker_pull_swivy_docker_ms = docker_wall,
            .docker_pull_ms = if (docker) |s| (if (s.pull_ms) |p| p.median else null) else null,
            .swivy_docker_scan_ms = if (docker) |s| (if (s.scan_ms) |p| p.median else null) else null,
            .docker_pull_trivy_ms = trivy_wall,
            .docker_pull_trivy_pull_ms = if (trivy) |s| (if (s.pull_ms) |p| p.median else null) else null,
            .trivy_scan_ms = if (trivy) |s| (if (s.scan_ms) |p| p.median else null) else null,
            .trivy_warm_pull_ms = trivy_warm,
            .bytes_downloaded_cold = downloaded,
            .ratio_docker_over_cold = r_docker,
            .sc001_pass = passes(r_docker, sc001_min_ratio),
            .ratio_trivy_over_cold = r_trivy,
            .sc003_pass = passes(r_trivy, sc003_min_ratio),
            .ratio_docker_over_warm = ratio(docker_wall, warm),
            .ratio_trivy_over_warm = ratio(trivy_wall, warm),
            .ratio_trivy_warm_pull_over_cold = ratio(trivy_warm, cold),
        };
        try per_image.append(arena, entry);
        totals.images += 1;
        if (entry.failed) totals.images_failed += 1;
        if (entry.sc001_pass == true) totals.sc001_images_passing += 1;
        if (entry.sc003_pass == true) totals.sc003_images_passing += 1;
        if (r_docker) |r| try docker_ratios.append(arena, r);
        if (r_trivy) |r| try trivy_ratios.append(arena, r);
    }
    if (docker_ratios.items.len > 0) {
        totals.median_ratio_docker_over_cold = stat(docker_ratios.items).median;
        totals.sc001_pass_median = totals.median_ratio_docker_over_cold.? >= sc001_min_ratio;
    }
    if (trivy_ratios.items.len > 0) {
        totals.median_ratio_trivy_over_cold = stat(trivy_ratios.items).median;
        totals.sc003_pass_median = totals.median_ratio_trivy_over_cold.? >= sc003_min_ratio;
    }
    return .{ .per_image = per_image.items, .summary = totals };
}

fn writeLiveSummary(w: *Io.Writer, live: LiveSummary) !void {
    try w.print("live summary (median wall ms; ratio = other side / swivy, so >= 1 means swivy is faster)\n", .{});
    try w.print("  SC-001 (wave 3): swivy-registry-cold >= {d:.0}x faster than docker-pull+swivy-docker\n", .{live.sc001_min_ratio});
    try w.print("  SC-003 (wave 7): swivy-registry-cold >= {d:.0}x faster than docker-pull+trivy (cold scan cache)\n\n", .{live.sc003_min_ratio});
    try w.print("{s:<18} {s:>9} {s:>9} {s:>25} {s:>22} {s:>11} {s:>14} {s:>14} {s:>11} {s:>11}\n", .{
        "IMAGE",      "COLD",        "WARM",       "PULL+SWIVYDOCKER (pull)", "PULL+TRIVY (pull)",
        "TRIVY-WARM", "DOCKER/COLD", "TRIVY/COLD", "DOCKER/WARM",             "TRIVY/WARM",
    });
    for (live.per_image) |e| {
        var b1: [32]u8 = undefined;
        var b2: [32]u8 = undefined;
        const pull_swivy = try fmtPair(&b1, e.docker_pull_swivy_docker_ms, e.docker_pull_ms);
        const pull_trivy = try fmtPair(&b2, e.docker_pull_trivy_ms, e.docker_pull_trivy_pull_ms);
        try w.print("{s:<18} ", .{e.image});
        try printOptional(w, e.swivy_registry_cold_ms, 9, 0);
        try printOptional(w, e.swivy_registry_warm_ms, 9, 0);
        try w.print("{s:>25} {s:>22} ", .{ pull_swivy, pull_trivy });
        try printOptional(w, e.trivy_warm_pull_ms, 11, 0);
        try printVerdict(w, e.ratio_docker_over_cold, e.sc001_pass, 14);
        try printVerdict(w, e.ratio_trivy_over_cold, e.sc003_pass, 14);
        try printOptional(w, e.ratio_docker_over_warm, 11, 2);
        try printOptional(w, e.ratio_trivy_over_warm, 11, 2);
        if (e.failed) try w.writeAll(" FAILED (partial)");
        try w.writeByte('\n');
    }
    const s = live.summary;
    try w.print("\nimages {d} (failed {d}); SC-001 passing {d}/{d}, median docker/cold ", .{ s.images, s.images_failed, s.sc001_images_passing, s.images });
    try printVerdict(w, s.median_ratio_docker_over_cold, s.sc001_pass_median, 0);
    try w.print("; SC-003 passing {d}/{d}, median trivy/cold ", .{ s.sc003_images_passing, s.images });
    try printVerdict(w, s.median_ratio_trivy_over_cold, s.sc003_pass_median, 0);
    try w.writeAll("\n\n");
}

fn fmtPair(buf: []u8, total: ?f64, pull: ?f64) ![]const u8 {
    const t = total orelse return "n/a";
    if (pull) |p| return std.fmt.bufPrint(buf, "{d:.0} ({d:.0})", .{ t, p });
    return std.fmt.bufPrint(buf, "{d:.0}", .{t});
}

fn printOptional(w: *Io.Writer, value: ?f64, width: usize, comptime decimals: u8) !void {
    var buf: [32]u8 = undefined;
    const text = if (value) |v|
        try std.fmt.bufPrint(&buf, "{d:." ++ [_]u8{'0' + decimals} ++ "}", .{v})
    else
        "n/a";
    try w.splatByteAll(' ', width -| text.len);
    try w.writeAll(text);
    try w.writeByte(' ');
}

fn printVerdict(w: *Io.Writer, r: ?f64, pass: ?bool, width: usize) !void {
    var buf: [32]u8 = undefined;
    const text = if (r) |v|
        try std.fmt.bufPrint(&buf, "{d:.2}x {s}", .{ v, if (pass == true) "PASS" else "FAIL" })
    else
        "n/a";
    try w.splatByteAll(' ', width -| text.len);
    try w.writeAll(text);
    if (width > 0) try w.writeByte(' ');
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn writeTable(w: *Io.Writer, report: Report) !void {
    try w.print("\nbench: set={s} iterations={d} offline={} db_dir={s} mirror={s} cpus={d} sha={s}\n", .{
        report.set,                  report.iterations,     report.offline,      report.db_dir orelse "none",
        report.mirror orelse "none", report.host.cpu_count, report.host.git_sha,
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
                if (tool.failed) {
                    try w.print("FAILED: {s}\n", .{tool.failure orelse "failed"});
                } else {
                    try w.writeAll("n/a\n");
                }
                continue;
            };
            var buf: [64]u8 = undefined;
            const wall = try std.fmt.bufPrint(&buf, "{d:.1} / {d:.1} / {d:.1}", .{ stats.wall_ms.median, stats.wall_ms.min, stats.wall_ms.max });
            try w.print("{s:>26} ", .{wall});
            try printMedian(w, stats.user_ms, 10, 1);
            try printMedian(w, stats.sys_ms, 10, 1);
            try printMedian(w, stats.max_rss_kb, 12, 0);
            try printMedian(w, stats.findings, 9, 0);
            if (tool.failed) try w.print(" FAILED after {d} sample(s): {s}", .{ tool.samples.len, tool.failure orelse "failed" });
            try w.writeByte('\n');
            if (stats.pull_ms) |p| {
                try w.print("{s:<14} {s:<16} docker pull {d:.1} ms, scan {d:.1} ms (medians)\n", .{
                    "", "", p.median, if (stats.scan_ms) |s| s.median else 0,
                });
            }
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

/// Compares each image's swivy medians to `ceiling * (1 + tolerance)`. An image
/// without a budget, or a budget without a measured metric, is a warning.
fn checkBudget(arena: std.mem.Allocator, budget: Budget, images: []const ImageReport) !CheckOutcome {
    var violations: std.ArrayList(Violation) = .empty;
    var warnings: std.ArrayList([]const u8) = .empty;
    for (images) |image| {
        const stats = swivyStats(image) orelse {
            try warnings.append(arena, try std.fmt.allocPrint(arena, "{s}: no swivy measurements", .{image.name}));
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

fn swivyStats(image: ImageReport) ?ToolStats {
    for (image.tools) |tool| {
        if (std.mem.eql(u8, tool.tool, "swivy")) return tool.stats;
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

test "parseToolOutput: swivy findings and optional timings" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const without = try parseToolOutput(arena, .swivy,
        \\{"layers_scanned": 1, "package_count": 2, "findings": [{"a":1},{"b":2}], "os": null}
    );
    try testing.expectEqual(@as(?u64, 2), without.findings);
    try testing.expect(without.timings == null);

    const with = try parseToolOutput(arena, .swivy,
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
            .{ .tool = "swivy", .available = true, .samples = &.{}, .stats = mk.stats(120, 1400) },
            .{ .tool = "trivy", .available = false, .samples = &.{}, .stats = null },
        } },
        .{ .name = "debian", .path = "", .tools = &.{
            .{ .tool = "swivy", .available = true, .samples = &.{}, .stats = mk.stats(114, null) },
        } },
        .{ .name = "ubuntu", .path = "", .tools = &.{
            .{ .tool = "swivy", .available = true, .samples = &.{}, .stats = mk.stats(1, 1) },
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

    const argv = [_][:0]const u8{ "bench", "--set", "local", "--iterations", "3", "--online", "--check", "b.json", "--mirror", "mirror.gcr.io", "--db-dir", "bench/parity/db" };
    const opts = try parseArgs(&argv);
    try testing.expectEqualStrings("local", opts.set);
    try testing.expect(opts.set_explicit);
    try testing.expectEqual(@as(usize, 3), opts.iterations);
    try testing.expect(!opts.offline);
    try testing.expectEqualStrings("b.json", opts.check.?);
    try testing.expectEqualStrings("mirror.gcr.io", opts.mirror.?);
    try testing.expectEqualStrings("bench/parity/db", opts.db_dir.?);
    try testing.expect(defaults.mirror == null);
    try testing.expectEqualStrings(default_swivy, opts.swivy);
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
    try testing.expectEqualStrings("docker.io/library/alpine@sha256:d9e8", try live.pinnedRef(arena, null));
    // --mirror swaps the registry host and keeps the digest.
    try testing.expectEqualStrings("mirror.gcr.io/library/alpine@sha256:d9e8", try live.pinnedRef(arena, "mirror.gcr.io"));

    const tar: Image = .{ .name = "alpine", .path = "testdata/alpine/image.tar" };
    try testing.expect(!tar.isRegistry());
    try testing.expectError(error.MissingRef, tar.pinnedRef(arena, null));
}

test "withoutRegistry: host component is dropped, bare repositories kept" {
    try testing.expectEqualStrings("library/alpine", withoutRegistry("docker.io/library/alpine"));
    try testing.expectEqualStrings("app", withoutRegistry("localhost:5000/app"));
    try testing.expectEqualStrings("team/app", withoutRegistry("registry.example:443/team/app"));
    try testing.expectEqualStrings("library/alpine", withoutRegistry("library/alpine"));
    try testing.expectEqualStrings("alpine", withoutRegistry("alpine"));
}

test "Tool.name: variant names, scanner and timed-window flags" {
    try testing.expectEqualStrings("swivy-registry-cold", Tool.swivy_registry_cold.name());
    try testing.expectEqualStrings("swivy-registry-warm", Tool.swivy_registry_warm.name());
    try testing.expectEqualStrings("docker-pull+swivy-docker", Tool.docker_pull_swivy_docker.name());
    try testing.expectEqualStrings("docker-pull+trivy", Tool.docker_pull_trivy.name());
    try testing.expectEqualStrings("trivy-warm-pull", Tool.trivy_warm_pull.name());
    try testing.expectEqualStrings("swivy", Tool.swivy.name());
    try testing.expectEqualStrings("trivy", Tool.trivy.name());
    try testing.expect(Tool.docker_pull_swivy_docker.isSwivy());
    try testing.expect(!Tool.docker_pull_trivy.isSwivy());
    try testing.expect(!Tool.trivy_warm_pull.isSwivy());
    try testing.expect(Tool.docker_pull_swivy_docker.pullsInsideTiming());
    try testing.expect(Tool.docker_pull_trivy.pullsInsideTiming());
    try testing.expect(!Tool.trivy_warm_pull.pullsInsideTiming());
    try testing.expect(!Tool.swivy_registry_cold.pullsInsideTiming());
    try testing.expect(Tool.docker_pull_trivy.clearsTrivyCache());
    try testing.expect(Tool.trivy_warm_pull.clearsTrivyCache());
    try testing.expect(!Tool.trivy.clearsTrivyCache());
}

test "sameDigest: same digest under any repository, never without one" {
    try testing.expect(sameDigest("docker.io/library/debian@sha256:37", "mirror.gcr.io/library/debian@sha256:37"));
    try testing.expect(sameDigest("debian@sha256:37", "mirror.gcr.io/library/debian@sha256:37"));
    try testing.expect(!sameDigest("mirror.gcr.io/library/debian@sha256:38", "mirror.gcr.io/library/debian@sha256:37"));
    try testing.expect(!sameDigest("debian@<none>", "mirror.gcr.io/library/debian@sha256:37"));
    try testing.expect(!sameDigest("debian:12", "mirror.gcr.io/library/debian@sha256:37"));
    try testing.expect(!sameDigest("debian@", "mirror.gcr.io/library/debian@"));
}

test "lastLine: last non-empty trimmed line" {
    try testing.expectEqualStrings("error: RateLimited", lastLine("info: pulling x...\nerror: RateLimited\n\n"));
    try testing.expectEqualStrings("", lastLine("\n  \n"));
    try testing.expectEqualStrings("one", lastLine("one"));
}

test "computeStats: pull_ms and scan_ms come from pull_ns" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const samples = [_]Sample{
        .{ .wall_ns = 5_000_000, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 0, .exit_code = 0, .pull_ns = 3_000_000 },
        .{ .wall_ns = 7_000_000, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 0, .exit_code = 0, .pull_ns = 4_000_000 },
    };
    const stats = (try computeStats(arena, &samples)).?;
    try testing.expectEqual(@as(f64, 3.5), stats.pull_ms.?.median);
    try testing.expectEqual(@as(f64, 2.5), stats.scan_ms.?.median);
    const plain = [_]Sample{.{ .wall_ns = 1, .user_ns = null, .sys_ns = null, .max_rss_kb = null, .findings = 0, .exit_code = 0 }};
    const none = (try computeStats(arena, &plain)).?;
    try testing.expect(none.pull_ms == null);
    try testing.expect(none.scan_ms == null);
}

test "liveSummary: ratios, verdicts, failed and missing variants" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mk = struct {
        fn stats(wall: f64, pull: ?f64) ToolStats {
            return .{
                .wall_ms = .{ .median = wall, .min = wall, .max = wall },
                .user_ms = null,
                .sys_ms = null,
                .max_rss_kb = null,
                .findings = null,
                .timings = null,
                .pull_ms = if (pull) |p| .{ .median = p, .min = p, .max = p } else null,
                .scan_ms = if (pull) |p| .{ .median = wall - p, .min = wall - p, .max = wall - p } else null,
            };
        }
        fn tool(t: Tool, s: ?ToolStats) ToolReport {
            return .{ .tool = t.name(), .available = s != null, .samples = &.{}, .stats = s, .failed = s == null };
        }
    };
    const images = [_]ImageReport{
        // Passing image: 1000 ms cold vs 4000 (docker) and 6000 (trivy).
        .{ .name = "fast", .path = null, .ref = "r/fast@sha256:1", .tools = &.{
            mk.tool(.swivy_registry_cold, mk.stats(1000, null)),
            mk.tool(.swivy_registry_warm, mk.stats(500, null)),
            mk.tool(.docker_pull_swivy_docker, mk.stats(4000, 3500)),
            mk.tool(.docker_pull_trivy, mk.stats(6000, 3600)),
            mk.tool(.trivy_warm_pull, mk.stats(200, null)),
        } },
        // Failing image (2x, 2.5x) whose trivy-warm-pull failed.
        .{ .name = "slow", .path = null, .ref = "r/slow@sha256:2", .failed = true, .tools = &.{
            mk.tool(.swivy_registry_cold, mk.stats(2000, null)),
            mk.tool(.swivy_registry_warm, mk.stats(2000, null)),
            mk.tool(.docker_pull_swivy_docker, mk.stats(4000, 1000)),
            mk.tool(.docker_pull_trivy, mk.stats(5000, 1000)),
            mk.tool(.trivy_warm_pull, null),
        } },
        // Cold failed before any sample: no ratio at all.
        .{ .name = "gone", .path = null, .ref = "r/gone@sha256:3", .failed = true, .tools = &.{
            mk.tool(.swivy_registry_cold, null),
            mk.tool(.swivy_registry_warm, null),
            mk.tool(.docker_pull_swivy_docker, mk.stats(4000, 1000)),
            mk.tool(.docker_pull_trivy, mk.stats(5000, 1000)),
            mk.tool(.trivy_warm_pull, mk.stats(100, null)),
        } },
        // A tarball image in the same set is ignored.
        .{ .name = "tar", .path = "x.tar", .tools = &.{} },
    };
    const live = try liveSummary(arena, &images);
    try testing.expectEqual(@as(usize, 3), live.per_image.len);

    const fast = live.per_image[0];
    try testing.expectApproxEqAbs(@as(f64, 4.0), fast.ratio_docker_over_cold.?, 1e-9);
    try testing.expectEqual(@as(?bool, true), fast.sc001_pass);
    try testing.expectApproxEqAbs(@as(f64, 6.0), fast.ratio_trivy_over_cold.?, 1e-9);
    try testing.expectEqual(@as(?bool, true), fast.sc003_pass);
    try testing.expectApproxEqAbs(@as(f64, 8.0), fast.ratio_docker_over_warm.?, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 12.0), fast.ratio_trivy_over_warm.?, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 0.2), fast.ratio_trivy_warm_pull_over_cold.?, 1e-9);
    try testing.expectEqual(@as(?f64, 3500), fast.docker_pull_ms);
    try testing.expectEqual(@as(?f64, 500), fast.swivy_docker_scan_ms);
    try testing.expectEqual(@as(?f64, 2400), fast.trivy_scan_ms);
    try testing.expect(!fast.failed);

    const slow = live.per_image[1];
    try testing.expectEqual(@as(?bool, false), slow.sc001_pass);
    try testing.expectEqual(@as(?bool, false), slow.sc003_pass);
    try testing.expect(slow.trivy_warm_pull_ms == null);
    try testing.expect(slow.failed);

    const gone = live.per_image[2];
    try testing.expect(gone.ratio_docker_over_cold == null);
    try testing.expect(gone.sc001_pass == null);
    try testing.expect(gone.sc003_pass == null);

    const s = live.summary;
    try testing.expectEqual(@as(usize, 3), s.images);
    try testing.expectEqual(@as(usize, 2), s.images_failed);
    try testing.expectEqual(@as(usize, 1), s.sc001_images_passing);
    try testing.expectEqual(@as(usize, 1), s.sc003_images_passing);
    // Medians over the two images that have ratios: (4, 2) -> 3; (6, 2.5) -> 4.25.
    try testing.expectApproxEqAbs(@as(f64, 3.0), s.median_ratio_docker_over_cold.?, 1e-9);
    try testing.expectEqual(@as(?bool, true), s.sc001_pass_median);
    try testing.expectApproxEqAbs(@as(f64, 4.25), s.median_ratio_trivy_over_cold.?, 1e-9);
    try testing.expectEqual(@as(?bool, false), s.sc003_pass_median);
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

    const without = try parseToolOutput(arena, .swivy_registry_cold,
        \\{"findings": [], "timings": {"manifest_ns": 1, "layers_ns": 2, "inventory_ns": 3,
        \\ "match_ns": 4, "layer_tasks": 1, "osv_tasks": 0, "bytes_extracted": 10}}
    );
    try testing.expect(without.timings.?.bytes_downloaded == null);

    const with = try parseToolOutput(arena, .swivy_registry_warm,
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
