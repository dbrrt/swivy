//! swivy — scan a Docker image for known vulnerabilities.
//!
//! Usage:
//!   swivy scan <image-ref> [options]        pull straight from a registry
//!   swivy scan <image-ref> --from docker     export via `docker save`, then scan
//!   swivy scan --tar <path> [options]        scan an existing `docker save` tarball
//!   swivy scan --oci-layout <dir> [options]  scan an OCI image layout directory
//!   swivy scan --fs <dir> [options]          scan a directory tree/extracted rootfs
//!   swivy scan --repo <path|url> [options]   scan a git working tree, or a
//!                                            shallow clone of a repository URL
//!                                            (spec 009)
//!   swivy scan --sbom <file> [options]       read packages from an existing
//!                                            CycloneDX 1.4+ or SPDX 2.3 JSON
//!                                            SBOM instead of scanning a target
//!                                            (spec 009 US3)
//!   swivy db update|status|verify|gc|rollback|keygen|pack [options]
//!                                            manage the local vulnerability
//!                                            database (spec 004) — see
//!                                            `db/cli.zig`'s own `usage` string
//!   swivy cache gc [--cache-dir <dir>] [--max-size-mb <n>]
//!                                            reclaim the layer-metadata cache
//!                                            down to a size budget, oldest
//!                                            entries first (see `layercache.gc`)
//!
//! Exactly one of `<image-ref>`, `--tar <path>`, `--oci-layout <dir>`,
//! `--fs <dir>`, `--repo <path|url>`, `--sbom <file>` may be given.
//!
//! Options:
//!   --from docker         export via `docker save` instead of pulling from
//!                         the registry directly (only with an image-ref)
//!   --platform os/arch    platform to select from a multi-arch registry
//!                         manifest or OCI layout index (default linux/amd64)
//!   --username <user>     registry Basic credentials, used to answer a
//!   --password <pass>     Basic or Bearer challenge (both must be given)
//!   --format table|json|sarif|cyclonedx
//!                         output format (default: table); sarif is SARIF
//!                         2.1.0, cyclonedx is a CycloneDX 1.6 JSON BOM
//!                         (spec 006 US3)
//!   --chunk <n>           packages per OSV.dev request (default: 100)
//!   --offline             inventory packages only, skip OSV.dev
//!   --timings             print a per-stage timing breakdown on stderr and
//!                         include a `timings` object in the JSON report
//!   --no-cache            bypass the layer-metadata cache: no lookup, no
//!                         write (spec 003 US3)
//!   --parallel <n>        registry layer download/worker concurrency
//!                         (default: corail's own default, see
//!                         `corail.registry.max_layer_workers`); ignored
//!                         outside a registry pull
//!   --scanners os|<list>  which analyzers run (default: everything).
//!                         "os" disables every language-ecosystem analyzer
//!                         (npm/pypi/go/maven/rubygems/cargo); a
//!                         comma-separated list (e.g. "npm,pypi") enables
//!                         only those language analyzers — OS package
//!                         detection always runs regardless (spec 005)
//!   --skip-dirs <list>    comma-separated directory prefixes
//!                         language-ecosystem analyzers never look under
//!   --skip-files <list>   comma-separated file paths/names
//!                         language-ecosystem analyzers never look at
//!   --db-dir <dir>        local vulnerability database directory (spec 004
//!                         FR-010; default `$XDG_CACHE_HOME/swivy/db`)
//!   --db-max-age <secs>   how old the local database's generation may be
//!                         and still count as "fresh" (default 7 days)
//!   --db-only             require the local database; fail clearly (no
//!                         online fallback) when it's missing/stale/corrupt
//!   --online              always match against OSV.dev online, even when
//!                         a fresh local database is present
//!   --severity <list>     comma-separated, case-insensitive allow-list of
//!                         UNKNOWN|LOW|MEDIUM|HIGH|CRITICAL (spec 006 US2);
//!                         only vulnerabilities in the list are reported;
//!                         a package finding whose vulnerabilities are all
//!                         filtered out is dropped entirely; an
//!                         unrecognised value is a usage error (exit 64)
//!   --ignore-unfixed      drop findings with no fixed version anywhere in
//!                         them (spec 006 US2; see `policy.zig`'s doc
//!                         comment for the exact per-finding semantics)
//!   --ignorefile <path>   `.swivyignore`-style suppression list (default:
//!                         `.swivyignore` in the current directory, if it
//!                         exists; an explicitly-given path that can't be
//!                         read is a usage error). Lines are
//!                         "<id> [expiry=YYYY-MM-DD] [reason=...]"; `#`
//!                         comments and blank lines are skipped. An
//!                         expired entry is not applied and is counted
//!                         toward a one-time warning instead.
//!   --exit-code <n>       process exit code when findings remain after
//!                         every filter above (default: 1); 0 always means
//!                         no findings survived filtering, 2 means the
//!                         scan itself failed, 64 means a usage error
//!   --output <file>       write the selected --format report to <file>
//!                         instead of stdout (spec 006 US3 acceptance #3);
//!                         a short table summary is still printed to
//!                         stdout afterwards, unless --quiet
//!   --quiet               suppress the report normally printed to
//!                         stdout: with --output, the extra table summary;
//!                         without it, the report itself. The file written
//!                         by --output is never affected by --quiet.
//!   --no-progress         disable ANSI colour in the table's SEVERITY
//!                         column, the same as when stdout isn't a real
//!                         TTY (spec 006 US4 acceptance #2); swivy has no
//!                         progress spinner today; this flag only ever
//!                         affects colour
//!   --sbom <file>         read a CycloneDX 1.4+ or SPDX 2.3 JSON document
//!                         and match its components/packages directly —
//!                         no extraction, no walk, no classification;
//!                         a component/package with no purl this scanner
//!                         recognises is counted (not silently dropped)
//!                         and logged as unsupported (spec 009 US3)
//!
//! Environment:
//!   SWIVY_REGISTRY_TOKEN  bearer token for a registry pull, used as-is (no
//!                         `WWW-Authenticate` challenge round trip)
//!   XDG_CACHE_HOME, HOME  locate the layer-metadata cache
//!                         (`$XDG_CACHE_HOME/swivy/layers`, else
//!                         `~/.cache/swivy/layers`); see `layercache.zig`

const std = @import("std");
const builtin = @import("builtin");

/// `std.os.linux.getpid` is a raw syscall. On macOS that instruction is SIGSYS.
fn hostPid() i32 {
    if (comptime builtin.os.tag == .linux) return @intCast(std.os.linux.getpid());
    return std.c.getpid();
}
const Io = std.Io;
const swivy = @import("swivy");
const corail = @import("corail");
/// Generated by build.zig (spec 007 T008): `version` is `build.zig.zon`'s
/// `.version`, `git_sha` is `-Dgit_sha` or `git rev-parse --short HEAD`
/// at configure time ("unknown" without git).
const build_options = @import("build_options");

/// Default `--ignorefile` path (spec 006 US2 acceptance #3): read only
/// when it exists — an absent default file is not an error, unlike an
/// explicitly-given `--ignorefile` path that can't be read.
const default_ignorefile_name = ".swivyignore";

/// SARIF `tool.driver.version` / CycloneDX `metadata.tools[0].version`
/// (spec 006 T011) and the version half of `swivy --version` (spec 007
/// T008): `build.zig.zon`'s `.version`, handed in by build.zig so there is
/// exactly one source of truth — see `report/sarif.zig`/
/// `report/cyclonedx.zig`'s doc comments, which take this as a plain
/// caller-supplied string for exactly this reason.
const tool_version: []const u8 = build_options.version;

const usage =
    \\usage: swivy scan (<image-ref> | --tar <path> | --oci-layout <dir> | --fs <dir> |
    \\                   --repo <path|url> | --sbom <file>) [--from docker]
    \\                   [--platform os/arch] [--username <user> --password <pass>]
    \\                   [--format table|json|sarif|cyclonedx] [--chunk <n>] [--offline]
    \\                   [--timings] [--no-cache] [--parallel <n>] [--scanners os|<list>]
    \\                   [--skip-dirs <list>] [--skip-files <list>]
    \\                   [--db-dir <dir>] [--db-max-age <secs>] [--db-only] [--online]
    \\                   [--severity <list>] [--ignore-unfixed] [--ignorefile <path>]
    \\                   [--exit-code <n>] [--output <file>] [--quiet] [--no-progress]
    \\       swivy db update|status|verify|gc|rollback|keygen|pack [options]
    \\       swivy --version
    \\
;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    // Thread-safe allocator for the concurrent scan tasks' private arenas.
    const gpa = std.heap.smp_allocator;

    var stdout_buffer: [4096]u8 = undefined;
    var stdout_writer: Io.File.Writer = .init(.stdout(), io, &stdout_buffer);
    const stdout = &stdout_writer.interface;

    const args = try init.minimal.args.toSlice(arena);

    // `CORAIL_TRACE=1` timelines corail's pull (connects, token, manifest,
    // per-layer stream begin/done) on stderr, exactly as `corail pull`
    // does; off, it is one relaxed load per mark (spec 007 T007).
    corail.trace.init(init.environ_map);
    // corail's image-store root: `$CORAIL_ROOT`, else `$XDG_DATA_HOME/corail`
    // or `~/.local/share/corail` for a rootless user (root keeps
    // `/var/lib/corail`). The registry path never persists blobs there
    // (`persist_blobs = false`, spec 003), but corail keeps its anonymous
    // Docker Hub token cache under this root, and without this call the
    // library's compile-time default `/var/lib/corail` stayed in force —
    // unwritable rootless, so every scan paid the token round trip and the
    // live benchmark's per-variant `CORAIL_ROOT` (spec 007 T006) could not
    // reach corail at all.
    corail.image_store.init(init.environ_map);

    // `swivy --version` (spec 007 T008, FR-005): `swivy <version> (<sha>)` on
    // stdout, exit 0. Checked before anything else so it needs no scan
    // arguments, no database and no network — the bench and parity
    // harnesses probe it to record the tool version in their reports.
    if (args.len >= 2 and std.mem.eql(u8, args[1], "--version")) {
        try stdout.print("swivy {s} ({s})\n", .{ tool_version, build_options.git_sha });
        try stdout.flush();
        return;
    }

    // `swivy db <subcommand>` (spec 004 T026) is a separate command tree from
    // `scan`, dispatched straight to `db/cli.zig` before `scan`'s own
    // argument loop below even looks at `args[1]`.
    if (args.len >= 2 and std.mem.eql(u8, args[1], "db")) {
        const code = try swivy.db_cli.run(arena, io, args, init.environ_map, stdout);
        try stdout.flush();
        std.process.exit(code);
    }

    // `swivy cache gc` is a separate, tiny command tree, the same reason `db`
    // is dispatched before `scan`'s own argument loop below.
    if (args.len >= 2 and std.mem.eql(u8, args[1], "cache")) {
        const code = try runCacheCli(arena, io, args, init.environ_map, stdout);
        try stdout.flush();
        std.process.exit(code);
    }

    // `runScan` (not `main` itself) owns everything past the `db` dispatch
    // above, purely so this `catch` can translate its error into spec
    // 006 FR-005's exit-code contract: `error.Usage` (every argument-
    // validation failure in `runScan`, via `fail()`) is 64, anything else
    // (a scan failure — bad tarball, registry error, etc.) is 2. Letting
    // an error simply propagate out of `main` instead would fall through
    // to Zig's own `wrapMain`, which exits 1 for *any* error regardless
    // of kind — too coarse for FR-005's four distinct exit codes.
    runScan(init, arena, io, gpa, stdout, args) catch |err| {
        if (err != error.Usage) std.log.err("scan failed: {t}", .{err});
        std.process.exit(exitCodeForError(err));
    };
}

/// Pure FR-005 exit-code decision for the two error-carrying cases:
/// `error.Usage` (every argument-validation failure in `runScan`, via
/// `fail()`, which has already printed its own message — see the call
/// site) is 64; anything else (a scan failure) is 2. Kept as its own
/// function, alongside `exitCodeForFindings` below, so both halves of
/// FR-005's four-way exit-code contract are covered by a test without a
/// real process actually exiting.
fn exitCodeForError(err: anyerror) u8 {
    return if (err == error.Usage) 64 else 2;
}

/// Everything `swivy scan ...` does once `main` has ruled out the `db`
/// subcommand: parse `scan`'s own flags, run the scan, apply spec 006's
/// policy filters, write the report, and exit per FR-005 — see `main`'s
/// doc comment on why this is split out rather than being `main`'s own
/// body.
fn runScan(
    init: std.process.Init,
    arena: std.mem.Allocator,
    io: Io,
    gpa: std.mem.Allocator,
    stdout: *Io.Writer,
    args: []const [:0]const u8,
) !void {
    var image_ref: ?[]const u8 = null;
    var tar_path: ?[]const u8 = null;
    var oci_layout_dir: ?[]const u8 = null;
    var fs_dir: ?[]const u8 = null;
    var repo_target: ?[]const u8 = null;
    var sbom_path: ?[]const u8 = null;
    var from_docker = false;
    var platform_str: []const u8 = "linux/amd64";
    var username: ?[]const u8 = null;
    var password: ?[]const u8 = null;
    var format: swivy.report.Format = .table;
    var options: swivy.scanner.Options = .{};
    var no_cache = false;
    var parallel: ?usize = null;
    var db_dir_flag: ?[]const u8 = null;
    var severity_flag: ?[]const u8 = null;
    var ignore_unfixed = false;
    var ignorefile_flag: ?[]const u8 = null;
    var exit_code: u8 = 1;
    var output_path: ?[]const u8 = null;
    var quiet = false;
    var no_progress = false;

    if (args.len < 2 or !std.mem.eql(u8, args[1], "scan")) return fail(usage, .{});
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--tar")) {
            tar_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--oci-layout")) {
            oci_layout_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--fs")) {
            fs_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--repo")) {
            repo_target = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--sbom")) {
            sbom_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--from")) {
            const value = try nextArg(args, &i);
            if (!std.mem.eql(u8, value, "docker")) return fail("unknown --from value: {s} (only \"docker\" is supported)\n", .{value});
            from_docker = true;
        } else if (std.mem.eql(u8, arg, "--platform")) {
            platform_str = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--username")) {
            username = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--password")) {
            password = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--format")) {
            const value = try nextArg(args, &i);
            format = std.meta.stringToEnum(swivy.report.Format, value) orelse
                return fail("unknown format: {s}\n", .{value});
        } else if (std.mem.eql(u8, arg, "--chunk")) {
            options.osv_chunk_size = try std.fmt.parseInt(usize, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, arg, "--offline")) {
            options.offline = true;
        } else if (std.mem.eql(u8, arg, "--timings")) {
            options.timings = true;
        } else if (std.mem.eql(u8, arg, "--no-cache")) {
            no_cache = true;
        } else if (std.mem.eql(u8, arg, "--parallel")) {
            parallel = try std.fmt.parseInt(usize, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, arg, "--scanners")) {
            const value = try nextArg(args, &i);
            options.scanners = parseScanners(value) catch
                return fail("unknown --scanners value: {s}\n", .{value});
        } else if (std.mem.eql(u8, arg, "--skip-dirs")) {
            options.skip_dirs = try splitList(arena, try nextArg(args, &i));
        } else if (std.mem.eql(u8, arg, "--skip-files")) {
            options.skip_files = try splitList(arena, try nextArg(args, &i));
        } else if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_flag = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-max-age")) {
            const secs = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch
                return fail("invalid --db-max-age value\n", .{});
            // Found by spec 009's adversarial review: a `secs` value above
            // ~584 years overflowed `u64` nanoseconds here and panicked the
            // whole process instead of failing cleanly. Saturating to the
            // largest representable duration reads the same as "never
            // treat the local database as stale", the sensible behaviour
            // for an age *ceiling* this large — not a usage error, and
            // certainly not a crash.
            options.db_max_age_ns = dbMaxAgeNs(secs);
        } else if (std.mem.eql(u8, arg, "--db-only")) {
            options.db_only = true;
        } else if (std.mem.eql(u8, arg, "--online")) {
            options.online = true;
        } else if (std.mem.eql(u8, arg, "--severity")) {
            severity_flag = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--ignore-unfixed")) {
            ignore_unfixed = true;
        } else if (std.mem.eql(u8, arg, "--ignorefile")) {
            ignorefile_flag = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--exit-code")) {
            exit_code = std.fmt.parseInt(u8, try nextArg(args, &i), 10) catch
                return fail("invalid --exit-code value\n", .{});
        } else if (std.mem.eql(u8, arg, "--output")) {
            output_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--quiet")) {
            quiet = true;
        } else if (std.mem.eql(u8, arg, "--no-progress")) {
            no_progress = true;
        } else if (std.mem.startsWith(u8, arg, "--")) {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        } else {
            image_ref = arg;
        }
    }

    const source_count: u8 = @as(u8, @intFromBool(tar_path != null)) +
        @as(u8, @intFromBool(oci_layout_dir != null)) +
        @as(u8, @intFromBool(image_ref != null)) +
        @as(u8, @intFromBool(fs_dir != null)) +
        @as(u8, @intFromBool(repo_target != null)) +
        @as(u8, @intFromBool(sbom_path != null));
    if (source_count != 1) return fail("exactly one of <image-ref>, --tar, --oci-layout, --fs, --repo, --sbom is required\n{s}", .{usage});
    if (from_docker and (tar_path != null or oci_layout_dir != null or fs_dir != null or repo_target != null or sbom_path != null))
        return fail("--from docker requires an image reference, not --tar/--oci-layout/--fs/--repo/--sbom\n{s}", .{usage});
    if (options.db_only and options.online)
        return fail("--db-only and --online are mutually exclusive\n", .{});

    // spec 006 US2: resolve `--severity`/`--ignorefile` before the (possibly
    // slow) scan even starts, matching `--scanners`/`--platform`/etc.'s
    // existing "validate every option up front" convention above.
    const severity_allow: ?[]const swivy.policy.SeverityClass = if (severity_flag) |value|
        swivy.policy.parseSeverityList(arena, value) catch |err| switch (err) {
            error.UnknownSeverity => return fail("unknown --severity value in: {s}\n", .{value}),
            else => return err,
        }
    else
        null;

    // `--ignorefile <path>` must exist when given explicitly (a typo'd
    // path is a usage error, exit 64, same as any other bad option value);
    // the default `.swivyignore` is silently skipped when absent, since most
    // scans have no ignorefile at all and that's not an error.
    const ignore_rules: []const swivy.policy.IgnoreRule = blk: {
        const data: ?[]const u8 = if (ignorefile_flag) |path|
            Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited) catch |err|
                return fail("failed to read --ignorefile {s}: {t}\n", .{ path, err })
        else
            Io.Dir.cwd().readFileAlloc(io, default_ignorefile_name, arena, .unlimited) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return fail("failed to read {s}: {t}\n", .{ default_ignorefile_name, err }),
            };
        break :blk if (data) |d| try swivy.policy.parseIgnoreFile(arena, d) else &.{};
    };

    // spec 004 FR-010: resolve the local database directory the same way
    // `cache_dir` above resolves the layer-metadata cache — an explicit
    // `--db-dir` wins, otherwise `$XDG_CACHE_HOME/swivy/db` (or `$HOME/.cache/
    // swivy/db`); a resolution failure just means Stage 3 always falls back
    // online (or, under `--db-only`, fails clearly there), never a scan
    // failure here.
    options.db_dir = db_dir_flag orelse swivy.db_cli.resolveDbDir(arena, init.environ_map) catch |err| blk: {
        std.log.warn("local database disabled: could not resolve a database directory: {t}", .{err});
        break :blk null;
    };

    const platform = parsePlatform(platform_str) orelse return fail("invalid --platform (want os/arch): {s}\n", .{platform_str});
    // Both flags are required together: a username without a password (or
    // vice versa) is almost certainly a mistake, not "anonymous with extra
    // steps", so it's rejected rather than silently ignored.
    if ((username == null) != (password == null))
        return fail("--username and --password must be given together\n", .{});
    const credentials: ?corail.registry.Credentials = if (username) |u|
        .{ .username = u, .password = password.? }
    else
        null;
    const bearer_token = init.environ_map.get("SWIVY_REGISTRY_TOKEN");

    // spec 003 US3: resolve the layer-metadata cache directory once, here,
    // so every source (tarball, OCI layout, registry) shares one cache.
    // `--no-cache` disables it outright; failing to resolve a location
    // (no `$HOME`/`$XDG_CACHE_HOME`) is not fatal — the scan still runs, it
    // just always misses the cache.
    options.cache_dir = if (no_cache) null else swivy.layercache.resolveLayersDir(arena, init.environ_map) catch |err| blk: {
        std.log.warn("layer cache disabled: could not resolve a cache directory: {t}", .{err});
        break :blk null;
    };

    // spec 009 FR-005: which target the scan came from, threaded into the
    // report (table/JSON today — see `write_opts` below) alongside the
    // path/commit that names it. Filled in by whichever branch below
    // actually runs; every existing source (tarball, OCI layout,
    // `--from docker`, registry) reports `.image`, unchanged in substance
    // from before this wave, just now named in the output.
    //
    // Adversarial review note (spec 009): `.sbom` used to be left `null`
    // here (no branch set it), so a `--sbom` report had no way to tell a
    // reader it came from an SBOM document at all — `report.TargetKind`
    // itself was also missing an `.sbom` variant, despite spec.md's
    // `TargetSource` key entity naming `image | fs | repo | sbom`. Both
    // are fixed: see the `--sbom` branch below and `report.TargetKind`.
    var target_info: ?swivy.report.Target = null;

    const result = if (tar_path) |path| blk: {
        std.log.info("scanning {s}...", .{path});
        target_info = .{ .kind = .image, .path = path };
        break :blk try swivy.scanner.scanImageTar(arena, gpa, io, path, options);
    } else if (oci_layout_dir) |dir| blk: {
        std.log.info("scanning oci-layout {s}...", .{dir});
        target_info = .{ .kind = .image, .path = dir };
        break :blk try swivy.scanner.scanImageOciLayout(arena, gpa, io, dir, options);
    } else if (fs_dir) |dir| blk: {
        std.log.info("scanning fs {s}...", .{dir});
        target_info = .{ .kind = .fs, .path = dir };
        break :blk try scanFs(arena, gpa, io, dir, parallel, options);
    } else if (repo_target) |target| blk: {
        std.log.info("scanning repo {s}...", .{target});
        const repo_scan = try scanRepo(arena, gpa, io, target, parallel, options);
        target_info = .{ .kind = .repo, .path = target, .commit = repo_scan.commit };
        break :blk repo_scan.result;
    } else if (sbom_path) |path| blk: {
        std.log.info("reading sbom {s}...", .{path});
        target_info = .{ .kind = .sbom, .path = path };
        const data = Io.Dir.cwd().readFileAlloc(io, path, arena, .unlimited) catch |err|
            return fail("failed to read --sbom {s}: {t}\n", .{ path, err });
        const parsed = swivy.sbom.parse(arena, data, null) catch |err|
            return fail("failed to parse --sbom {s}: {t}\n", .{ path, err });
        if (parsed.unsupported > 0) std.log.warn(
            "{d} SBOM component(s)/package(s) had no purl this scanner recognises and were not matched",
            .{parsed.unsupported},
        );
        break :blk try swivy.sbom.scan(arena, gpa, io, parsed.packages, options);
    } else if (from_docker) blk: {
        const ref = image_ref.?;
        const dest = try std.fmt.allocPrint(arena, "/tmp/swivy-{s}.tar", .{sanitize(arena, ref) catch ref});
        std.log.info("exporting {s} with docker save...", .{ref});
        try swivy.image.save(arena, io, ref, dest);
        defer Io.Dir.cwd().deleteFile(io, dest) catch {};
        std.log.info("scanning {s}...", .{dest});
        target_info = .{ .kind = .image, .path = ref };
        break :blk try swivy.scanner.scanImageTar(arena, gpa, io, dest, options);
    } else blk: {
        const ref = image_ref.?;
        std.log.info("pulling {s}...", .{ref});
        target_info = .{ .kind = .image, .path = ref };
        break :blk try scanRegistry(arena, gpa, io, ref, platform, credentials, bearer_token, parallel, options);
    };

    // spec 006 US2: apply the policy filters, in this order:
    // severity -> --ignore-unfixed -> ignorefile. Severity first, since
    // it's the coarsest "do I even care about this class of bug" cut and
    // narrows `vulns` per finding, which the other two then just read
    // (`fixed_version`/`id`/`aliases`) without needing to reconsider
    // anything severity already dropped. `--ignore-unfixed` next, since
    // like the ignorefile it's a per-finding "does this finding still
    // need reporting" decision (see `policy.zig`'s doc comments) — it's
    // cheaper to compute (no rule lookup) than the ignorefile pass, and
    // ordering between two per-finding filters that never re-add a
    // finding the other removed doesn't otherwise change the final
    // result, only which one does slightly less work when the other has
    // already shrunk the list. Ignorefile last, since it is the only
    // stage that produces the `ignored` accounting the JSON report needs.
    var findings: []const swivy.types.Finding = result.findings;
    // spec 006 T015: `--timings` gains counts for each policy stage,
    // separate from the raw "found" count (`ScanResult.findings.len`
    // before any filter ran) — a copy of `result.timings` (itself only
    // non-null when `Options.timings` was set) mutated in step with
    // `findings` below, then handed to `filtered_result` further down.
    var timings = result.timings;
    if (timings) |*t| t.findings_found = findings.len;
    if (severity_allow) |allowed| {
        const before = findings.len;
        findings = try swivy.policy.filterBySeverity(arena, findings, allowed);
        if (timings) |*t| t.findings_severity_filtered = before - findings.len;
    }
    if (ignore_unfixed) {
        const before = findings.len;
        findings = try swivy.policy.filterIgnoreUnfixed(arena, findings);
        if (timings) |*t| t.findings_ignore_unfixed_filtered = before - findings.len;
    }
    var ignored: []const swivy.policy.IgnoredFinding = &.{};
    if (ignore_rules.len > 0) {
        const applied = try swivy.policy.applyIgnoreFile(arena, findings, ignore_rules, try todayDate(arena, io));
        if (timings) |*t| t.findings_ignorefile_filtered = findings.len - applied.kept.len;
        findings = applied.kept;
        ignored = applied.ignored;
        if (applied.expired_count > 0) {
            std.log.warn("{d} ignorefile entr{s} expired and were not applied", .{
                applied.expired_count,
                @as([]const u8, if (applied.expired_count == 1) "y has" else "ies have"),
            });
        }
    }

    // Feed `report.write` a copy of `result` with `findings`/`timings`
    // replaced by the post-filter versions, so every format (table/json/
    // sarif/cyclonedx) shows exactly what survived filtering —
    // `scanner.ScanResult` itself is untouched by this wave (see
    // `policy.zig`'s `IgnoredFinding` doc comment), so a top-level JSON
    // `ignored` key is spliced in below rather than added to `ScanResult`.
    var filtered_result = result;
    filtered_result.findings = findings;
    filtered_result.timings = timings;

    // spec 006 T013/US4: colour the table's SEVERITY column only when
    // stdout is really a terminal and `--no-progress` wasn't given (swivy
    // has no progress spinner today — see that flag's doc comment above,
    // this is its only real effect). `isTty` failing (redirected to a
    // file or pipe, or a test's own `Io`) is "not a TTY", never a scan
    // failure.
    const is_tty = if (no_progress) false else (Io.File.stdout().isTty(io) catch false);
    const write_opts: swivy.report.WriteOptions = .{
        .color = is_tty,
        .tool_version = tool_version,
        .timestamp = try nowIso8601(arena, io),
        .target = target_info,
    };

    // The report stage is timed here rather than in the scanner because the
    // scanner never sees the writer; it is only measured with --timings.
    var report_start: Io.Timestamp = .zero;
    if (options.timings) report_start = Io.Clock.awake.now(io);

    // spec 006 US3 acceptance #3: `--output <file>` writes the selected
    // `--format` report there, and a plain table summary still goes to
    // stdout afterwards (so a human always sees a summary even when the
    // machine-readable report went to a file) unless `--quiet`. With no
    // `--output`, the selected format itself goes straight to stdout, as
    // before this wave, again unless `--quiet` — `--quiet` never affects
    // the file `--output` writes, only what (if anything) also reaches
    // stdout.
    if (output_path) |path| {
        const file = try Io.Dir.cwd().createFile(io, path, .{});
        defer file.close(io);
        var file_buffer: [4096]u8 = undefined;
        var file_writer: Io.File.Writer = .init(file, io, &file_buffer);
        if (format == .json and ignored.len > 0) {
            try writeJsonWithIgnored(arena, &file_writer.interface, filtered_result, ignored, target_info);
        } else {
            try swivy.report.write(arena, &file_writer.interface, filtered_result, format, write_opts);
        }
        try file_writer.interface.flush();
        if (!quiet) {
            try swivy.report.write(arena, stdout, filtered_result, .table, write_opts);
            try stdout.flush();
        }
    } else if (!quiet) {
        if (format == .json and ignored.len > 0) {
            try writeJsonWithIgnored(arena, stdout, filtered_result, ignored, target_info);
        } else {
            try swivy.report.write(arena, stdout, filtered_result, format, write_opts);
        }
        try stdout.flush();
    }
    if (filtered_result.timings) |t| {
        const report_ns: u64 = @intCast(@max(report_start.durationTo(Io.Clock.awake.now(io)).toNanoseconds(), 0));
        printTimings(t, report_ns);
    }

    const code = exitCodeForFindings(findings.len, exit_code);
    if (code != 0) std.process.exit(code);
}

/// Pure FR-005 exit-code decision for the "findings remain after
/// filtering" vs. "none do" cases (the other two — 64 usage, 2 scan
/// error — are decided by `main`'s own `catch`, before this is ever
/// reached): 0 when nothing survived filtering, `configured` (the
/// `--exit-code` value, default 1) otherwise. Kept as its own function,
/// rather than inlined at the `std.process.exit` call site, purely so a
/// test can exercise it without a real process actually exiting.
fn exitCodeForFindings(findings_len: usize, configured: u8) u8 {
    return if (findings_len == 0) 0 else configured;
}

/// Today's date as `"YYYY-MM-DD"` (UTC), computed once here from the
/// `.real` wall clock and handed to `policy.applyIgnoreFile` as a plain
/// string — `policy.zig` itself has no time source of its own (see its
/// module doc comment), precisely so its expiry logic stays testable
/// with a fixed date.
fn todayDate(arena: std.mem.Allocator, io: Io) ![]const u8 {
    const ns = Io.Clock.real.now(io).nanoseconds;
    const secs: u64 = @intCast(@divFloor(ns, std.time.ns_per_s));
    const epoch_secs: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const year_day = epoch_secs.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    return std.fmt.allocPrint(arena, "{d:0>4}-{d:0>2}-{d:0>2}", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
    });
}

/// The current UTC instant as `"YYYY-MM-DDTHH:MM:SSZ"` (ISO-8601), for
/// CycloneDX's `metadata.timestamp` (spec 006 T011/T010). A sibling of
/// `todayDate` above (same `.real` clock, same epoch-seconds breakdown),
/// kept as its own function rather than folded into `todayDate` since
/// `policy.applyIgnoreFile` specifically wants a bare date and no other
/// caller wants both strings computed together.
fn nowIso8601(arena: std.mem.Allocator, io: Io) ![]const u8 {
    const ns = Io.Clock.real.now(io).nanoseconds;
    const secs: u64 = @intCast(@divFloor(ns, std.time.ns_per_s));
    const epoch_secs: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const year_day = epoch_secs.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_secs = epoch_secs.getDaySeconds();
    return std.fmt.allocPrint(arena, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_secs.getHoursIntoDay(),
        day_secs.getMinutesIntoHour(),
        day_secs.getSecondsIntoMinute(),
    });
}

/// Writes the ordinary JSON report, then splices in a top-level `ignored`
/// array (`docs/report-schema.md`'s forward-looking shape: `{ id,
/// package, reason }` per entry) — done by parsing `report.write`'s own
/// JSON output back into a dynamic `std.json.Value` and adding one key,
/// rather than by teaching `report.zig`/`scanner.ScanResult` about
/// `ignored` themselves, which is out of this wave's T006-T008 scope (see
/// `policy.zig`'s `IgnoredFinding` doc comment). This keeps the rest of
/// `report.zig`'s JSON shape (schema_version, findings, os, timings, ...)
/// exactly as that file produces it, additive-only per FR-002, and only
/// runs at all when there's something to add (`ignored.len > 0`, checked
/// by the caller) — an ordinary scan with no ignorefile pays nothing extra.
fn writeJsonWithIgnored(arena: std.mem.Allocator, w: *Io.Writer, result: swivy.scanner.ScanResult, ignored: []const swivy.policy.IgnoredFinding, target: ?swivy.report.Target) !void {
    var buf: Io.Writer.Allocating = .init(arena);
    try swivy.report.write(arena, &buf.writer, result, .json, .{ .target = target });

    var parsed = try std.json.parseFromSlice(std.json.Value, arena, buf.written(), .{});
    var ignored_arr: std.json.Array = .init(arena);
    for (ignored) |entry| {
        var pkg_obj: std.json.ObjectMap = .empty;
        try pkg_obj.put(arena, "name", .{ .string = entry.package.name });
        try pkg_obj.put(arena, "version", .{ .string = entry.package.version });

        var obj: std.json.ObjectMap = .empty;
        try obj.put(arena, "id", .{ .string = entry.id });
        try obj.put(arena, "package", .{ .object = pkg_obj });
        try obj.put(arena, "reason", .{ .string = entry.reason });
        try ignored_arr.append(.{ .object = obj });
    }
    try parsed.value.object.put(arena, "ignored", .{ .array = ignored_arr });

    try std.json.Stringify.value(parsed.value, .{ .whitespace = .indent_2 }, w);
    try w.writeByte('\n');
}

// --- spec 006 US2 tests (T008) -------------------------------------------

test "exitCodeForFindings: 0 iff nothing survived filtering, else --exit-code's value" {
    try testing.expectEqual(@as(u8, 0), exitCodeForFindings(0, 1));
    try testing.expectEqual(@as(u8, 0), exitCodeForFindings(0, 3));
    try testing.expectEqual(@as(u8, 1), exitCodeForFindings(2, 1));
    try testing.expectEqual(@as(u8, 3), exitCodeForFindings(2, 3));
}

test "exitCodeForError: error.Usage is 64, everything else is 2" {
    try testing.expectEqual(@as(u8, 64), exitCodeForError(error.Usage));
    try testing.expectEqual(@as(u8, 2), exitCodeForError(error.NoManifest));
    try testing.expectEqual(@as(u8, 2), exitCodeForError(error.LayerPullFailed));
}

test "dbMaxAgeNs: ordinary values multiply normally, an overflowing value saturates instead of panicking" {
    try testing.expectEqual(@as(u64, 7 * std.time.ns_per_day), dbMaxAgeNs(7 * std.time.s_per_day));
    try testing.expectEqual(@as(u64, 0), dbMaxAgeNs(0));
    // Found by spec 009's adversarial review: this exact value
    // (`--db-max-age 999999999999`) panicked with "integer overflow"
    // before `dbMaxAgeNs` existed.
    try testing.expectEqual(std.math.maxInt(u64), dbMaxAgeNs(999_999_999_999));
    try testing.expectEqual(std.math.maxInt(u64), dbMaxAgeNs(std.math.maxInt(u64)));
}

test "todayDate: well-formed YYYY-MM-DD" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();

    const date = try todayDate(arena_state.allocator(), io);
    try testing.expectEqual(@as(usize, 10), date.len);
    try testing.expectEqual(@as(u8, '-'), date[4]);
    try testing.expectEqual(@as(u8, '-'), date[7]);
    for (date, 0..) |c, idx| {
        if (idx == 4 or idx == 7) continue;
        try testing.expect(std.ascii.isDigit(c));
    }
    // Sanity bound: this wave was written in 2026, and swivy has no way to
    // travel back before its own epoch — a looser check than an exact
    // value, so the test doesn't need its own fixed clock.
    try testing.expect(std.mem.order(u8, date[0..4], "2020") == .gt);
}

test "writeJsonWithIgnored: 'ignored' is a distinct top-level array, not silently dropped findings" {
    const a = testing.allocator;
    const kept_findings = [_]swivy.types.Finding{
        .{
            .package = .{ .name = "kept-pkg", .version = "1.0.0", .ecosystem = .alpine },
            .vulns = &.{.{ .id = "CVE-KEPT" }},
        },
    };
    const ignored_entries = [_]swivy.policy.IgnoredFinding{
        .{
            .id = "CVE-IGNORED",
            .package = .{ .name = "ignored-pkg", .version = "2.0.0", .ecosystem = .npm },
            .reason = "accepted risk",
        },
    };

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();

    try writeJsonWithIgnored(arena_state.allocator(), &out.writer, .{
        .packages = &.{},
        .findings = &kept_findings,
        .layers_scanned = 1,
    }, &ignored_entries, null);

    const text = out.written();

    // The suppressed vuln shows up under "ignored", not "findings".
    const Ignored = struct { id: []const u8, package: struct { name: []const u8, version: []const u8 }, reason: []const u8 };
    const Parsed = struct { findings: []const swivy.types.Finding, ignored: []const Ignored };
    const parsed = try std.json.parseFromSlice(Parsed, a, text, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    try testing.expectEqual(@as(usize, 1), parsed.value.findings.len);
    try testing.expectEqualStrings("kept-pkg", parsed.value.findings[0].package.name);

    try testing.expectEqual(@as(usize, 1), parsed.value.ignored.len);
    try testing.expectEqualStrings("CVE-IGNORED", parsed.value.ignored[0].id);
    try testing.expectEqualStrings("ignored-pkg", parsed.value.ignored[0].package.name);
    try testing.expectEqualStrings("2.0.0", parsed.value.ignored[0].package.version);
    try testing.expectEqualStrings("accepted risk", parsed.value.ignored[0].reason);
}

test "policy pipeline order (severity -> ignore-unfixed -> ignorefile) matches runScan's" {
    // An arena, not `testing.allocator` directly: `filterBySeverity`
    // allocates a fresh `vulns` slice per surviving finding, and a finding
    // dropped by a later stage (`filterIgnoreUnfixed`) would otherwise
    // orphan its predecessor's slice — exactly the kind of intermediate-
    // stage bookkeeping `runScan` itself doesn't need to do either, since
    // it already runs the whole pipeline in one request-scoped arena.
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const findings = [_]swivy.types.Finding{
        // Filtered out by --severity below (medium, not high/critical).
        .{ .package = .{ .name = "a", .version = "1", .ecosystem = .alpine }, .vulns = &.{.{ .id = "CVE-A", .severity_class = .medium }} },
        // Survives severity, then dropped by --ignore-unfixed (no fix).
        .{ .package = .{ .name = "b", .version = "1", .ecosystem = .alpine }, .vulns = &.{.{ .id = "CVE-B", .severity_class = .high }} },
        // Survives severity and ignore-unfixed, then suppressed by the ignorefile.
        .{ .package = .{ .name = "c", .version = "1", .ecosystem = .alpine }, .vulns = &.{.{ .id = "CVE-C", .severity_class = .high, .fixed_version = "2.0" }} },
        // Survives everything.
        .{ .package = .{ .name = "d", .version = "1", .ecosystem = .alpine }, .vulns = &.{.{ .id = "CVE-D", .severity_class = .critical, .fixed_version = "2.0" }} },
    };

    var current: []const swivy.types.Finding = &findings;
    const allowed = [_]swivy.policy.SeverityClass{ .high, .critical };
    current = try swivy.policy.filterBySeverity(a, current, &allowed);
    current = try swivy.policy.filterIgnoreUnfixed(a, current);
    defer a.free(current);

    const rules = [_]swivy.policy.IgnoreRule{.{ .id = "CVE-C" }};
    const applied = try swivy.policy.applyIgnoreFile(a, current, &rules, "2026-01-01");
    defer {
        a.free(applied.kept);
        a.free(applied.ignored);
    }

    try testing.expectEqual(@as(usize, 1), applied.kept.len);
    try testing.expectEqualStrings("d", applied.kept[0].package.name);
    try testing.expectEqual(@as(usize, 1), applied.ignored.len);
    try testing.expectEqualStrings("CVE-C", applied.ignored[0].id);
    try testing.expectEqual(exitCodeForFindings(applied.kept.len, 1), @as(u8, 1));
}

/// Upper bound on the layers a registry manifest may carry (spec 007
/// T007): the slot array `scanRegistry` hands `pullStream`'s sink factory
/// is allocated at this size before the manifest is known, so the pull
/// needs no probe round trip. Docker's overlay driver stops at 127 layers
/// and no real image comes near this; a manifest beyond it fails with
/// `error.TooManyLayers` rather than growing the array under the workers.
const max_registry_layers: usize = 1024;

/// A whole-layer-stream failure inside `pullStream` (a transient mid-stream
/// network error, not a digest mismatch — those are permanent and retrying
/// them is pointless) gets this many extra attempts before `scanRegistry`
/// gives up (spec 003 US4, T016). `corail.registry.Session` already retries
/// individual HTTP requests underneath this; this is a coarser retry for
/// whatever gets past that. Three attempts in total — the same count as
/// wave 1's OSV.dev policy (`osv.zig`'s `max_attempts`), which spec 008
/// T009 applies to a registry's HTTP 429 as well (see `pullWithRetry`).
const max_layer_pull_retries: usize = 2;

/// Base backoff before the first retry of a rate-limited pull; doubles on
/// each further attempt, with jitter (`registryBackoffDelay`). Same policy
/// as `osv.zig`'s `base_backoff_ms` (wave 1, spec 008 T009).
const registry_base_backoff_ms: i64 = 200;

/// Pulls `ref_str` straight from its registry — no `docker save`, no rootfs
/// on disk, and (via `corail.pull_stream`'s `persist_blobs = false`) no
/// blob file either. `corail.pull_stream.pullStream` does the actual
/// concurrent per-layer download+decompress+walk (one worker thread per
/// in-flight layer, `Options.max_workers`-capped); this function's own job
/// is the glue: resolve the layer count so `MetadataSink`s have somewhere
/// to write before any worker starts, hand out one sink per layer, and once
/// `pullStream` returns, feed the filled slots through the exact same
/// `scanner.mergeAndScan` pipeline `scanImageTar`/`scanImageOciLayout` use.
fn scanRegistry(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    ref_str: []const u8,
    platform: corail.registry.Platform,
    credentials: ?corail.registry.Credentials,
    bearer_token: ?[]const u8,
    parallel: ?usize,
    options: swivy.scanner.Options,
) !swivy.scanner.ScanResult {
    var counter: swivy.scanner.CountingAllocator = .{ .child = result_arena };
    const arena = if (options.timings) counter.allocator() else result_arena;
    var timings: ?swivy.scanner.Timings = if (options.timings) .{} else null;
    var last: Io.Timestamp = if (options.timings) Io.Clock.awake.now(io) else .zero;

    // corail's connection policy (its NETWORK.md NP1, what `corail pull`
    // itself installs): a vtable shim over `netLookup`/`netConnectIp` so
    // the std HTTP client connects to one resolved address (IPv4 first,
    // sequential fallback) and reuses DNS answers. Without it, Zig 0.16's
    // `HostName.connect` races a `connect()` per A/AAAA record — 16 on
    // Docker Hub — and every loser is cancelled through a signal that the
    // kernel restarts, so on this host (no IPv6 route) a cold alpine pull
    // took 8-13 s and 24 s of CPU across the thread pool where `corail
    // pull` takes 1.7 s and 0.1 s (spec 007 T007, found by the live
    // benchmark). Only the client's network I/O goes through the shim;
    // `io` itself stays the caller's for files, timers and the group.
    var policy: corail.netpolicy.Policy = undefined;
    policy.install(io);
    defer policy.uninstall();
    var client: std.http.Client = .{ .allocator = gpa, .io = policy.io() };
    defer client.deinit();

    const ref = try corail.registry.parseReference(gpa, ref_str);
    defer ref.deinit(gpa);

    // Docker's own default: plain HTTP only for registries reachable
    // without any configuration (localhost/127.0.0.0/8/::1), TLS otherwise.
    // There's no `--insecure` flag (yet) — every real registry swivy talks to
    // is TLS, and the loopback test registry needs exactly this.
    const insecure = corail.registry.isLoopbackHost(ref.apiHost());

    // `pullStream` resolves the manifest itself, internally, right before
    // it spawns its worker threads — but its `SinkFactory` only ever hands
    // this code a `layer_index`, and a sink (with somewhere in `slots` to
    // write) must already exist the instant a worker calls it. There's no
    // way to learn `m.layers.len` from `pullStream` itself before that
    // happens, so this pre-resolves the manifest through a throwaway
    // `Session` on the same shared `http.Client`, purely to size `slots`.
    // The cost: one extra small manifest round trip (Hub's on-disk token
    // cache makes the second `authenticate()` a no-op; a non-Hub registry
    // pays one extra `WWW-Authenticate` challenge). What it buys: zero
    // synchronization on the hot path below — `sink_factory.make()` indexes
    // straight into `slots[layer_index]` with no lock, which is race-free
    // because `pullStream`'s worker threads dispense each index exactly
    // once (its `next` atomic counter) over a slice that is never resized,
    // so no two workers ever touch the same slot and no slot pointer is
    // ever invalidated by another slot's growth.
    //
    // Spec 007 T007: that probe used to be a real `Session` resolving the
    // manifest ahead of `pullStream` — three serial round trips (token,
    // index, manifest) that `pullStream` then repeated, about 1 s of a
    // 2.6 s cold alpine scan. The slot array is now simply pre-sized to
    // `max_registry_layers` (an empty `LayerSlot` costs nothing: its arena
    // allocates on first use) and narrowed to `summary.layers.len` once
    // the pull has resolved the manifest; `RegistrySinkCtx.make` rejects a
    // layer index past the cap instead of ever growing the slice.
    const all_slots = try arena.alloc(swivy.scanner.LayerSlot, max_registry_layers);
    for (all_slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    defer for (all_slots) |*slot| slot.arena.deinit();
    if (timings) |*t| t.manifest_ns = lap(io, &last);

    var pull_opts: corail.pull_stream.Options = .{
        .platform = platform,
        .credentials = credentials,
        .bearer_token = bearer_token,
        .insecure = insecure,
        .persist_blobs = false,
        .fetch_config = false,
    };
    // T017: `--parallel` maps straight onto `Options.max_workers`; leaving
    // it unset keeps that field's own default (`registry.max_layer_workers`).
    if (parallel) |p| pull_opts.max_workers = p;

    var summary = try pullWithRetry(gpa, io, &client, ref, pull_opts, all_slots, options);
    defer summary.deinit();
    // One slot per manifest layer from here on (`pullStream` sized
    // `summary.layers` from the manifest it resolved; `make` never touched
    // a slot beyond it).
    const slots = all_slots[0..summary.layers.len];
    if (timings) |*t| {
        // The registry path resolves the manifest inside `pullStream`, so
        // that time is part of `layers_ns`; `manifest_ns` above covers only
        // the reference parsing.
        t.layers_ns = lap(io, &last);
        t.layer_tasks = summary.layers.len;
        // Spec 007 T006: compressed bytes the pull consumed, layer by
        // layer (`corail.pull_stream.LayerResult.bytes`), for the live
        // benchmark's "bytes downloaded" column. A layer-cache hit is
        // `.skipped_by_sink` with `bytes == 0` (spec 008 T010), so only
        // layers actually fetched count.
        var downloaded: u64 = 0;
        for (summary.layers) |lr| downloaded += lr.bytes;
        t.bytes_downloaded = downloaded;
    }

    for (summary.layers) |lr| {
        if (lr.status == .failed) {
            // `.warn`, not `.err`: the caller already turns this into a
            // fatal `error.LayerPullFailed` (and a non-zero exit code) —
            // this line is the operator-facing "which layer" detail, not a
            // second independent failure signal. Kept below `.err` so a
            // test that deliberately triggers this path (a digest
            // mismatch) doesn't trip `zig build test`'s "unexpected error
            // log" step failure on an outcome the test itself expects.
            std.log.warn("layer {d} ({s}) failed: {t}", .{ lr.index, lr.descriptor.digest, lr.err.? });
            return error.LayerPullFailed;
        }
    }

    // spec 003 US3 (T014): write back every freshly (not cache-loaded)
    // extracted layer now that `pullStream` has confirmed its digest —
    // never before: `RegistrySinkCtx.make`'s cache *lookup* trusts the
    // manifest's claimed digest before it's verified (a wrong claim there
    // just costs a spurious miss), but a cache *write* must not, or a layer
    // whose bytes turned out not to match its claimed digest could poison
    // the cache under that digest.
    if (options.cache_dir) |dir| {
        for (slots, summary.layers) |*slot, lr| {
            if (slot.from_cache or lr.status != .ok) continue;
            const scratch = slot.arena.allocator();
            // spec 005: see `layercache.cacheKey`'s doc comment — must match
            // the key `RegistrySinkCtx.make`'s lookup used for this same
            // layer/options combination.
            const cache_key = swivy.layercache.cacheKey(scratch, lr.descriptor.digest, options.scanners, options.skip_dirs, options.skip_files) catch |err| {
                std.log.warn("failed to write layer cache entry for layer {d} ({s}): {t}", .{ lr.index, lr.descriptor.digest, err });
                continue;
            };
            swivy.layercache.write(io, dir, cache_key, &slot.md, scratch) catch |err| {
                std.log.warn("failed to write layer cache entry for layer {d} ({s}): {t}", .{ lr.index, lr.descriptor.digest, err });
            };
        }
    }

    var result = try swivy.scanner.mergeAndScan(arena, gpa, io, slots, options, timings, last);
    if (result.timings) |*t| t.alloc_bytes = counter.bytes;
    return result;
}

/// Runs `pullStream` up to `1 + max_layer_pull_retries` times, stopping as
/// soon as an attempt has no failed layers (or the retries run out). Each
/// attempt re-pulls every layer in the manifest, not just the ones that
/// failed: `corail.pull_stream.pullStream` resolves and streams the whole
/// manifest in one call with no API to scope it to a subset of layer
/// indices (`pull_stream.zig`'s `SinkFactory` hands out a sink per layer,
/// but there is no "only these indices" parameter to `pullStream` itself),
/// so a partial retry would need a corail API change — out of scope for
/// this file. A full re-pull is safe to repeat: `slots` is reset before
/// each attempt so a layer that already succeeded simply gets extracted
/// again identically, and the parent only ever reads the *last* attempt's
/// `summary`/`slots`. (Layers the layer cache already holds answer `.skip`
/// on every attempt and are never re-fetched, see `RegistrySinkCtx.make`.)
///
/// Spec 008 T009: an HTTP 429 from the registry — `error.RateLimited` in
/// corail's error set, either from manifest resolution (then `pullStream`
/// itself fails) or from a layer's blob GET (then that layer's slot
/// carries it) — is retried under wave 1's policy: three attempts in
/// total, sleeping `200ms * 2^attempt` (±25% jitter) before each retry.
/// Other layer failures keep retrying immediately as before; other
/// resolution errors are not retried at all (they are not transient).
/// Exhausting the attempts returns the error, which `main` maps to exit 2.
fn pullWithRetry(
    gpa: std.mem.Allocator,
    io: Io,
    client: *std.http.Client,
    ref: corail.registry.Reference,
    opts: corail.pull_stream.Options,
    slots: []swivy.scanner.LayerSlot,
    scan_options: swivy.scanner.Options,
) !corail.pull_stream.PullSummary {
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        if (attempt > 0) {
            for (slots) |*slot| {
                slot.arena.deinit();
                slot.* = .{ .arena = .init(gpa) };
            }
        }
        var sink_ctx: RegistrySinkCtx = .{
            .slots = slots,
            .io = io,
            .cache_dir = scan_options.cache_dir,
            .scanners = scan_options.scanners,
            .skip_dirs = scan_options.skip_dirs,
            .skip_files = scan_options.skip_files,
        };
        var summary = corail.pull_stream.pullStream(gpa, io, client, ref, opts, sink_ctx.factory()) catch |err| switch (err) {
            error.RateLimited => {
                if (attempt >= max_layer_pull_retries) {
                    std.log.warn("registry rate-limited the pull (HTTP 429) on all {d} attempts; giving up", .{max_layer_pull_retries + 1});
                    return err;
                }
                std.log.warn("registry rate-limited the pull (HTTP 429); backing off and retrying (attempt {d}/{d})", .{ attempt + 2, max_layer_pull_retries + 1 });
                try registryBackoffDelay(io, attempt).sleep(io);
                continue;
            },
            else => return err,
        };
        if (summary.failures() == 0 or attempt >= max_layer_pull_retries) return summary;
        const rate_limited = pullHasError(&summary, error.RateLimited);
        std.log.warn("{d} layer(s) failed to pull{s}; retrying (attempt {d}/{d})", .{
            summary.failures(),
            if (rate_limited) " (registry rate limit, HTTP 429)" else "",
            attempt + 2,
            max_layer_pull_retries + 1,
        });
        summary.deinit();
        if (rate_limited) try registryBackoffDelay(io, attempt).sleep(io);
    }
}

/// True when any failed layer in `summary` failed with exactly `err`.
fn pullHasError(summary: *const corail.pull_stream.PullSummary, wanted: anyerror) bool {
    for (summary.layers) |lr| {
        if (lr.status != .failed) continue;
        const got = lr.err orelse continue;
        if (got == wanted) return true;
    }
    return false;
}

/// `200ms * 2^attempt`, plus up to ±25% random jitter, as an `Io.Clock`
/// duration ready to `.sleep(io)` — wave 1's backoff, applied to registry
/// rate limits (spec 008 T009). A local copy of `osv.zig`'s private
/// `backoffDelay` (same seeding: the Io clock, the attempt number and the
/// thread id, so concurrent retries don't line up), kept here rather than
/// exported from that file because the registry pull is the only other
/// caller and the function is a dozen lines.
fn registryBackoffDelay(io: Io, attempt: usize) Io.Clock.Duration {
    const shift: u6 = @intCast(attempt);
    const base_ns: i64 = (@as(i64, registry_base_backoff_ms) * std.time.ns_per_ms) << shift;
    const ts = Io.Clock.awake.now(io);
    const seed: u64 = @as(u64, @truncate(@as(u128, @bitCast(@as(i128, ts.nanoseconds))))) ^
        (@as(u64, attempt) *% 0x9E3779B97F4A7C15) ^
        @as(u64, std.Thread.getCurrentId());
    var prng = std.Random.DefaultPrng.init(seed);
    const jitter_max = @divTrunc(base_ns, 4);
    const jitter = prng.random().intRangeAtMost(i64, -jitter_max, jitter_max);
    return .{ .raw = .fromNanoseconds(@as(i96, base_ns + jitter)), .clock = .awake };
}

/// Hands `corail.pull_stream.pullStream` one `MetadataSink` per layer,
/// backed by that layer's own arena in the pre-sized `slots` array `main.zig`
/// built before the pull started (see `scanRegistry`'s doc comment for why).
const RegistrySinkCtx = struct {
    slots: []swivy.scanner.LayerSlot,
    io: Io,
    /// spec 003 US3 (T014). `null` disables lookup entirely (`--no-cache`,
    /// or resolution failed — see `main`).
    cache_dir: ?[]const u8,
    /// spec 005 T003 (`--scanners`/`--skip-dirs`/`--skip-files`), copied
    /// onto every `MetadataSink` this factory constructs below.
    scanners: swivy.metadatasink.Scanners,
    skip_dirs: []const []const u8,
    skip_files: []const []const u8,

    fn make(ctx: *anyopaque, layer_index: usize, descriptor: *const corail.pull_stream.Descriptor) anyerror!corail.pull_stream.SinkDecision {
        const self: *RegistrySinkCtx = @ptrCast(@alignCast(ctx));
        // `slots` is pre-sized to `max_registry_layers` (see `scanRegistry`);
        // a manifest with more layers than that is refused here, before
        // any worker could write past the array.
        if (layer_index >= self.slots.len) return error.TooManyLayers;
        const slot = &self.slots[layer_index];
        const layer_gpa = slot.arena.allocator();

        // A registry layer's digest is the manifest's own claim, known
        // before any bytes are fetched — unlike a `docker save` tarball
        // layer (scanner.zig's `computeLayerDigest`), nothing needs to be
        // derived here. It just isn't *verified* yet: `pullStream` only
        // confirms it once this layer's bytes are fully downloaded and
        // hashed, well after `make` returns. Trusting it for a lookup here
        // is fine regardless (a wrong claim just costs a spurious miss,
        // never a wrong hit under the *real* digest), but a hit here can
        // only be write-safe to the cache after that later verification —
        // see `scanRegistry`'s write-back loop, not here.
        //
        // Spec 008 T010: a hit answers `.skip`, and `pullStream` then makes
        // no blob request for this layer at all (`LayerResult.status ==
        // .skipped_by_sink`, `bytes == 0`, so `Timings.bytes_downloaded`
        // counts only layers actually fetched). What the scan uses for the
        // layer is the cached slot loaded here, which was written under
        // this digest only after a previous pull verified those bytes —
        // the trust boundary is the manifest's digest claim, the same one
        // any digest-keyed layer cache (Docker's, Trivy's) relies on.
        if (self.cache_dir) |dir| {
            // spec 005: see `layercache.cacheKey`'s doc comment for why the
            // digest alone is not a safe cache key once --scanners/
            // --skip-dirs/--skip-files can vary between scans.
            const cache_key = try swivy.layercache.cacheKey(layer_gpa, descriptor.digest, self.scanners, self.skip_dirs, self.skip_files);
            if (try swivy.layercache.load(layer_gpa, self.io, dir, cache_key, layer_index)) |cached| {
                slot.md = cached;
                slot.from_cache = true;
                return .skip;
            }
        }

        // `MetadataSink` must stay valid for the rest of the walk (its
        // `sink()` vtable points back at it), so it's arena-allocated
        // rather than kept on this function's stack.
        const sink_ptr = try layer_gpa.create(swivy.metadatasink.MetadataSink);
        sink_ptr.* = swivy.metadatasink.MetadataSink.init(layer_gpa, layer_index, &slot.md);
        sink_ptr.scanners = self.scanners;
        sink_ptr.skip_dirs = self.skip_dirs;
        sink_ptr.skip_files = self.skip_files;
        // Spec 005 T013: same language-ecosystem dispatch `scanner.zig`'s
        // tarball/OCI-layout paths wire in. Unlike those (a synchronous
        // `walk` call on the local stack), this layer's walk runs later,
        // driven by `corail.pull_stream` after `make` returns — the
        // dispatch context must outlive this function, hence arena-
        // allocated exactly like `sink_ptr` itself, for the same reason.
        const lang_ctx = try layer_gpa.create(swivy.lang_dispatch.Ctx);
        lang_ctx.* = .{};
        sink_ptr.lang_dispatch = lang_ctx.dispatch();
        return .{ .sink = sink_ptr.sink() };
    }

    fn factory(self: *RegistrySinkCtx) corail.pull_stream.SinkFactory {
        return .{ .ctx = self, .make = make };
    }
};

// --- spec 009: --fs / --repo scan targets (T004/T006) -------------------

/// `--fs <dir>` (T004): walks a real directory tree with
/// `swivy.fswalk.walkTree` (one shard task per subtree, `--parallel`-capped
/// exactly like the registry path's own worker count), then feeds the
/// resulting slots into `scanner.mergeAndScan` — the same second half of
/// the pipeline `scanImageTar`/`scanImageOciLayout`/`scanRegistry` already
/// share, since `fswalk.walkTree` returns the identical `scanner.LayerSlot`
/// shape those three build (see that function's own doc comment: "a
/// caller ... hands this straight to `mergeAndScan` with no adapter in
/// between"). Also `--repo`'s workhorse (`scanRepo` below): a repo target
/// is exactly an `--fs` walk over the working tree/clone, plus a recorded
/// commit.
fn scanFs(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    dir_path: []const u8,
    parallel: ?usize,
    options: swivy.scanner.Options,
) !swivy.scanner.ScanResult {
    var counter: swivy.scanner.CountingAllocator = .{ .child = result_arena };
    const arena = if (options.timings) counter.allocator() else result_arena;
    var timings: ?swivy.scanner.Timings = if (options.timings) .{} else null;
    var last: Io.Timestamp = if (options.timings) Io.Clock.awake.now(io) else .zero;

    const walk_options: swivy.fswalk.Options = .{
        .scanners = options.scanners,
        .skip_dirs = options.skip_dirs,
        .skip_files = options.skip_files,
        .parallel = parallel orelse 0,
    };
    const slots = try swivy.fswalk.walkTree(gpa, io, dir_path, walk_options);
    defer {
        for (slots) |*slot| slot.arena.deinit();
        gpa.free(slots);
    }
    if (timings) |*t| {
        t.layer_tasks = slots.len;
        t.layers_ns = lap(io, &last);
    }

    var result = try swivy.scanner.mergeAndScan(arena, gpa, io, slots, options, timings, last);
    if (result.timings) |*t| t.alloc_bytes = counter.bytes;
    return result;
}

/// `--repo <path>`: a `scanFs` walk over that already-checked-out working
/// tree, with `git -C <path> rev-parse HEAD` recorded alongside it,
/// best-effort (T006 — not a git repository, or `git` itself missing, just
/// means no commit is recorded, never a scan failure). `--repo <url>`
/// (recognised by `looksLikeGitUrl`) is shallow-cloned first
/// (`git clone --depth 1 <url> <scratch dir>`, spec.md's Assumptions) into
/// a scratch directory under `/tmp` — the same "hand-rolled scratch path
/// under the system temp directory, cleaned up when done" idiom
/// `runScan`'s own `--from docker` export already uses for its `docker
/// save` destination (`/tmp/swivy-<sanitized-ref>.tar`) — then walked and
/// deleted the same way.
fn scanRepo(
    result_arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    target: []const u8,
    parallel: ?usize,
    options: swivy.scanner.Options,
) !struct { result: swivy.scanner.ScanResult, commit: ?[]const u8 } {
    var scratch_dir: ?[]const u8 = null;
    defer if (scratch_dir) |dir| {
        Io.Dir.cwd().deleteTree(io, dir) catch |err| {
            std.log.warn("--repo: failed to clean up scratch clone directory \"{s}\": {t}", .{ dir, err });
        };
    };

    const repo_path = if (looksLikeGitUrl(target)) blk: {
        const dir = try std.fmt.allocPrint(result_arena, "/tmp/swivy-repo-{d}-{d}", .{
            hostPid(),
            std.Thread.getCurrentId(),
        });
        scratch_dir = dir;
        try gitClone(result_arena, io, target, dir);
        break :blk dir;
    } else target;

    const commit = gitRevParseHead(result_arena, io, repo_path) catch |err| blk: {
        std.log.warn("--repo: could not determine a HEAD commit for \"{s}\": {t}", .{ repo_path, err });
        break :blk null;
    };

    const result = try scanFs(result_arena, gpa, io, repo_path, parallel, options);
    return .{ .result = result, .commit = commit };
}

/// A conservative "this `--repo` argument names something to clone, not a
/// local working tree already on disk" check, checked before any
/// filesystem access so a typo'd local path is never silently treated as
/// a URL (or vice versa): a scheme prefix, an scp-like `user@host:path`
/// shorthand (git's own accepted shorthand for ssh, distinguished from a
/// literal `@`/`:` inside a local path by requiring no `/` between them),
/// or a path ending in `.git`.
fn looksLikeGitUrl(target: []const u8) bool {
    const schemes = [_][]const u8{ "http://", "https://", "git://", "ssh://", "file://" };
    for (schemes) |s| if (std.mem.startsWith(u8, target, s)) return true;
    if (std.mem.endsWith(u8, target, ".git")) return true;
    if (std.mem.indexOfScalar(u8, target, '@')) |at| {
        const rest = target[at + 1 ..];
        if (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
            if (std.mem.indexOfScalar(u8, rest[0..colon], '/') == null) return true;
        }
    }
    return false;
}

/// `git clone --depth 1 <url> <dest>`, the same "shell out, check the exit
/// code, log stderr on failure" idiom `image.zig`'s `save` (`docker save`)
/// already uses.
fn gitClone(gpa: std.mem.Allocator, io: Io, url: []const u8, dest: []const u8) !void {
    const result = try std.process.run(gpa, io, .{
        .argv = &.{ "git", "clone", "--depth", "1", url, dest },
    });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code != 0) {
            std.log.err("git clone --depth 1 {s} {s} exited with {d}: {s}", .{ url, dest, code, result.stderr });
            return error.GitCloneFailed;
        },
        else => return error.GitCloneFailed,
    }
}

/// `git -C <repo_path> rev-parse HEAD`, trimmed of its trailing newline.
/// Any failure (not a git repository, detached worktree oddities, `git`
/// missing) is surfaced as an error for `scanRepo` to catch and downgrade
/// to "no commit recorded" (T006: best-effort, never fails the scan).
fn gitRevParseHead(gpa: std.mem.Allocator, io: Io, repo_path: []const u8) ![]const u8 {
    const result = try std.process.run(gpa, io, .{
        .argv = &.{ "git", "-C", repo_path, "rev-parse", "HEAD" },
    });
    defer gpa.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code != 0) {
            gpa.free(result.stdout);
            return error.NotAGitRepo;
        },
        else => {
            gpa.free(result.stdout);
            return error.NotAGitRepo;
        },
    }
    return std.mem.trimEnd(u8, result.stdout, "\n");
}

/// `--db-max-age <secs>` in nanoseconds, saturating instead of overflowing
/// `u64` for a `secs` value above ~584 years (`std.math.maxInt(u64) /
/// std.time.ns_per_s`) — found by spec 009's adversarial review: the plain
/// `secs * std.time.ns_per_s` this replaced panicked the whole process on
/// such a value instead of failing cleanly or saturating. The largest
/// representable duration reads the same as "never treat the local
/// database as stale", the sensible behaviour for an age *ceiling* this
/// large.
fn dbMaxAgeNs(secs: u64) u64 {
    return std.math.mul(u64, secs, std.time.ns_per_s) catch std.math.maxInt(u64);
}

/// Parses `os/arch` or `os/arch/variant` into a `corail.registry.Platform`.
/// Slices borrow from `s`.
fn parsePlatform(s: []const u8) ?corail.registry.Platform {
    var it = std.mem.splitScalar(u8, s, '/');
    const os = it.next() orelse return null;
    const arch = it.next() orelse return null;
    if (os.len == 0 or arch.len == 0) return null;
    const variant = it.next();
    if (it.next() != null) return null; // too many components
    return .{ .os = os, .arch = arch, .variant = variant };
}

/// Parses `--scanners`' comma-separated value ("os", "npm,pypi", ...) into a
/// `swivy.metadatasink.Scanners` set (spec 005 T003). An empty value or an
/// unrecognised token is `error.UnknownScanner`. `--scanners os` naming only
/// `os` yields a set with no language scanner in it, which is exactly what
/// `metadatasink.Scanner`'s doc comment says disables language-ecosystem
/// classification entirely while leaving OS package detection untouched.
fn parseScanners(value: []const u8) !swivy.metadatasink.Scanners {
    var set: swivy.metadatasink.Scanners = .initEmpty();
    var it = std.mem.splitScalar(u8, value, ',');
    var any = false;
    while (it.next()) |tok| {
        if (tok.len == 0) continue;
        const scanner = std.meta.stringToEnum(swivy.metadatasink.Scanner, tok) orelse return error.UnknownScanner;
        set.insert(scanner);
        any = true;
    }
    if (!any) return error.UnknownScanner;
    return set;
}

/// Splits a comma-separated `--skip-dirs`/`--skip-files` value into an
/// arena-owned slice of non-empty entries, in argument order, for
/// `swivy.scanner.Options.skip_dirs`/`.skip_files`.
fn splitList(arena: std.mem.Allocator, value: []const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |tok| {
        if (tok.len == 0) continue;
        try list.append(arena, tok);
    }
    return list.toOwnedSlice(arena);
}

/// Returns the nanoseconds elapsed on the `awake` monotonic clock since
/// `last`, and moves `last` forward to now. Only called when timings are on.
/// Mirrors `scanner.zig`'s private `lap` — kept as a small local copy here
/// rather than exported, since this is the only other timed stage sequence
/// outside that file (the registry pull's manifest-probe + `pullStream`
/// stages), and it's a three-line function.
fn lap(io: Io, last: *Io.Timestamp) u64 {
    const now = Io.Clock.awake.now(io);
    const elapsed = last.durationTo(now).toNanoseconds();
    last.* = now;
    return @intCast(@max(elapsed, 0));
}

/// Prints the `--timings` breakdown to stderr: one line per stage with wall
/// time in milliseconds (one decimal), the number of concurrent tasks the
/// stage spawned ("-" for serial stages), and the bytes it processed.
fn printTimings(t: swivy.scanner.Timings, report_ns: u64) void {
    const total_ns = t.manifest_ns + t.layers_ns + t.inventory_ns + t.match_ns + report_ns;
    std.debug.print("timings:\n  {s:<10} {s:>10} {s:>6} {s:>12}\n", .{ "stage", "ms", "tasks", "bytes" });
    printStage("manifest", t.manifest_ns, null, null);
    printStage("layers", t.layers_ns, t.layer_tasks, t.bytes_extracted);
    printStage("inventory", t.inventory_ns, null, null);
    printStage("match", t.match_ns, t.osv_tasks, null);
    printStage("report", report_ns, null, null);
    printStage("total", total_ns, null, null);
    if (t.bytes_downloaded) |downloaded| std.debug.print("  registry bytes downloaded: {d}\n", .{downloaded});
    std.debug.print("  arena bytes allocated: {d}\n", .{t.alloc_bytes});
    // spec 006 T015: policy-filter counts, separate from the raw "found"
    // count above (`t.findings_found`, filled in only once `main.zig`
    // ran the filter pipeline — see `runScan`'s doc comment on `timings`).
    std.debug.print("  findings: found {d}, filtered by severity {d}, ignore-unfixed {d}, ignorefile {d}\n", .{
        t.findings_found,
        t.findings_severity_filtered,
        t.findings_ignore_unfixed_filtered,
        t.findings_ignorefile_filtered,
    });
}

fn printStage(name: []const u8, ns: u64, tasks: ?usize, bytes: ?u64) void {
    const ms = @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
    std.debug.print("  {s:<10} {d:>10.1} ", .{ name, ms });
    if (tasks) |n| std.debug.print("{d:>6} ", .{n}) else std.debug.print("{s:>6} ", .{"-"});
    if (bytes) |n| std.debug.print("{d:>12}\n", .{n}) else std.debug.print("{s:>12}\n", .{"-"});
}

const cache_usage =
    \\usage: swivy cache gc [--cache-dir <dir>] [--max-size-mb <n>]
    \\
;

/// `swivy cache <subcommand> [args...]` — today just `gc`, kept as its own
/// tiny command tree (like `db`) rather than a `scan` flag, since it needs
/// no scan target. Returns the process exit code; `error.Usage` after
/// printing a message is `main`'s cue to exit 64, same as `db`.
fn runCacheCli(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    if (args.len < 3) return fail(cache_usage, .{});
    const sub = args[2];
    if (!std.mem.eql(u8, sub, "gc")) return fail("unknown cache subcommand: {s}\n{s}", .{ sub, cache_usage });

    var cache_dir_flag: ?[]const u8 = null;
    // 1 GiB: generous relative to the "low megabytes per image" the layer
    // cache's own doc comment describes, but still a real ceiling for a
    // long-lived CI cache directory rather than "never gets checked".
    var max_size_mb: u64 = 1024;

    var i: usize = 3;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--cache-dir")) {
            cache_dir_flag = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--max-size-mb")) {
            max_size_mb = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch
                return fail("invalid --max-size-mb: {s}\n", .{args[i]});
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, cache_usage });
        }
    }

    const cache_dir = cache_dir_flag orelse swivy.layercache.resolveLayersDir(arena, environ_map) catch
        return fail("--cache-dir not given and no cache directory could be resolved (set XDG_CACHE_HOME or HOME)\n", .{});

    const result = try swivy.layercache.gc(arena, io, cache_dir, max_size_mb * 1024 * 1024);
    try stdout.print(
        "removed {d} file(s) ({d:.1} MiB), {d} file(s) remain ({d:.1} MiB)\n",
        .{
            result.removed_files,
            @as(f64, @floatFromInt(result.removed_bytes)) / (1024 * 1024),
            result.remaining_files,
            @as(f64, @floatFromInt(result.remaining_bytes)) / (1024 * 1024),
        },
    );
    return 0;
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

fn sanitize(arena: std.mem.Allocator, ref: []const u8) ![]u8 {
    const out = try arena.dupe(u8, ref);
    for (out) |*c| {
        if (!std.ascii.isAlphanumeric(c.*)) c.* = '-';
    }
    return out;
}

test {
    _ = swivy;
}

test "runCacheCli gc: evicts down to --max-size-mb and reports the result on stdout" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cache_dir = try tmp.dir.realPathFileAlloc(io, ".", arena);

    var slot: swivy.metadatasink.LayerSlot = .{};
    slot.os_release_data = "ID=alpine\n";
    var scratch_state: std.heap.ArenaAllocator = .init(a);
    defer scratch_state.deinit();
    try swivy.layercache.write(io, cache_dir, "sha256:" ++ "01" ** 32, &slot, scratch_state.allocator());
    try swivy.layercache.write(io, cache_dir, "sha256:" ++ "02" ** 32, &slot, scratch_state.allocator());

    var env: std.process.Environ.Map = .init(a);
    defer env.deinit();

    var out_buf: [512]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    const args = [_][:0]const u8{
        "swivy", "cache", "gc", "--cache-dir", cache_dir, "--max-size-mb", "0",
    };
    const code = try runCacheCli(arena, io, &args, &env, &out);
    try testing.expectEqual(@as(u8, 0), code);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "removed 2 file(s)") != null);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "0 file(s) remain") != null);
}

test "runCacheCli: unknown subcommand is error.Usage" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();

    var env: std.process.Environ.Map = .init(a);
    defer env.deinit();

    var out_buf: [64]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    const args = [_][:0]const u8{ "swivy", "cache", "bogus" };
    try testing.expectError(error.Usage, runCacheCli(arena_state.allocator(), io, &args, &env, &out));
}

// --- registry pull tests (spec 003 T012) --------------------------------
//
// All four exercise `scanRegistry` directly against a loopback
// `corail.registry.TestRegistry` serving `testdata/registry/`'s content
// (the exact same os-release + apk `installed` bytes as
// testdata/alpine/image.tar's single layer — see testdata/README.md), so
// "matches the tarball result" is a direct comparison against
// `scanImageTar("testdata/alpine/image.tar")`.

const testing = std.testing;

/// The image config blob every fixture below serves; its content never
/// matters to a scan (swivy doesn't read it), only that a well-formed blob and
/// digest exist for the manifest to reference.
const registry_config_json = "{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{\"Cmd\":[\"/bin/sh\"]}}";

const RegistryFixture = struct {
    layer_bytes: []u8,
    layer_digest: []u8,
    config_digest: []u8,
    manifest_json: []u8,
    manifest_digest: []u8,
    index_json: []u8,

    fn deinit(self: *RegistryFixture, a: std.mem.Allocator) void {
        a.free(self.layer_bytes);
        a.free(self.layer_digest);
        a.free(self.config_digest);
        a.free(self.manifest_json);
        a.free(self.manifest_digest);
        a.free(self.index_json);
    }
};

/// Builds the gzip layer + manifest + index for a one-layer image carrying
/// `testdata/registry/{os-release,apk-installed}`. `served_layer_digest`,
/// when given, is what the manifest claims the layer's digest is (a lie,
/// for the digest-mismatch test); `null` uses the real one.
fn buildRegistryFixture(a: std.mem.Allocator, io: Io, served_layer_digest: ?[]const u8) !RegistryFixture {
    const os_release = try Io.Dir.cwd().readFileAlloc(io, "testdata/registry/os-release", a, .unlimited);
    defer a.free(os_release);
    const apk_installed = try Io.Dir.cwd().readFileAlloc(io, "testdata/registry/apk-installed", a, .unlimited);
    defer a.free(apk_installed);

    var tar_buf: Io.Writer.Allocating = .init(a);
    defer tar_buf.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
        try tw.writeFileBytes("etc/os-release", os_release, .{ .mode = 0o644 });
        try tw.writeFileBytes("lib/apk/db/installed", apk_installed, .{ .mode = 0o644 });
        try tw.finishPedantically();
    }

    // flate.Compress requires the output writer's buffer to be > 8 bytes.
    var gz: Io.Writer.Allocating = try .initCapacity(a, 4096);
    defer gz.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&gz.writer, &window, .gzip, .default);
    try comp.writer.writeAll(tar_buf.writer.buffered());
    try comp.finish();
    const layer_bytes = try a.dupe(u8, gz.writer.buffered());
    errdefer a.free(layer_bytes);

    const layer_digest = try corail.registry.digestOf(a, layer_bytes);
    errdefer a.free(layer_digest);
    const manifest_layer_digest = served_layer_digest orelse layer_digest;

    const config_digest = try corail.registry.digestOf(a, registry_config_json);
    errdefer a.free(config_digest);

    const manifest_json = try std.fmt.allocPrint(a,
        \\{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{s}","size":{d}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{s}","size":{d}}}]}}
    , .{ config_digest, registry_config_json.len, manifest_layer_digest, layer_bytes.len });
    errdefer a.free(manifest_json);
    const manifest_digest = try corail.registry.digestOf(a, manifest_json);
    errdefer a.free(manifest_digest);

    const index_json = try std.fmt.allocPrint(a,
        \\{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{s}","size":{d},"platform":{{"architecture":"amd64","os":"linux"}}}}]}}
    , .{ manifest_digest, manifest_json.len });

    return .{
        .layer_bytes = layer_bytes,
        .layer_digest = layer_digest,
        .config_digest = config_digest,
        .manifest_json = manifest_json,
        .manifest_digest = manifest_digest,
        .index_json = index_json,
    };
}

fn expectRegistryScanMatchesTarball(result: swivy.scanner.ScanResult, tar_result: swivy.scanner.ScanResult) !void {
    try testing.expectEqual(tar_result.layers_scanned, result.layers_scanned);
    try testing.expectEqual(tar_result.packages.len, result.packages.len);
    try testing.expect(result.os_release != null);
    try testing.expectEqualStrings(tar_result.os_release.?.family, result.os_release.?.family);
    try testing.expectEqualStrings(tar_result.os_release.?.version_id, result.os_release.?.version_id);
    for (tar_result.packages, result.packages) |x, y| {
        try testing.expectEqualStrings(x.name, y.name);
        try testing.expectEqualStrings(x.version, y.version);
        try testing.expectEqual(x.ecosystem, y.ecosystem);
    }
}

test "scanRegistry: anonymous pull matches the tarball scan" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    const realm = try std.fmt.allocPrint(a, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer a.free(realm);
    const cdn_base = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/cdn/", .{port});
    defer a.free(cdn_base);

    var reg: corail.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = f.index_json,
        .manifest_json = f.manifest_json,
        .manifest_digest = f.manifest_digest,
        .config_json = registry_config_json,
        .config_digest = f.config_digest,
        .blobs = &.{.{ .digest = f.layer_digest, .data = f.layer_bytes }},
    };
    const thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    const result = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true, .timings = true });
    const tar_result = try swivy.scanner.scanImageTar(result_arena_state.allocator(), a, io, "testdata/alpine/image.tar", .{ .offline = true, .timings = true });

    try expectRegistryScanMatchesTarball(result, tar_result);
    try testing.expect(reg.err == null);
    // Spec 007 T006: the registry path reports the compressed bytes it
    // pulled (here the one layer blob the test registry serves); a tarball
    // scan downloads nothing and reports null.
    try testing.expectEqual(@as(?u64, f.layer_bytes.len), result.timings.?.bytes_downloaded);
    try testing.expectEqual(@as(?u64, null), tar_result.timings.?.bytes_downloaded);
}

test "scanRegistry: SWIVY_REGISTRY_TOKEN-style bearer pull succeeds" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    const realm = try std.fmt.allocPrint(a, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer a.free(realm);
    const cdn_base = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/cdn/", .{port});
    defer a.free(cdn_base);

    var reg: corail.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = f.index_json,
        .manifest_json = f.manifest_json,
        .manifest_digest = f.manifest_digest,
        .config_json = registry_config_json,
        .config_digest = f.config_digest,
        .blobs = &.{.{ .digest = f.layer_digest, .data = f.layer_bytes }},
    };
    const thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    // `main()` reads SWIVY_REGISTRY_TOKEN into exactly this parameter before
    // calling scanRegistry — passing the token straight in here exercises
    // the same `bearer_token` plumbing without needing a real process
    // environment. A pre-supplied bearer token skips the challenge flow
    // entirely (Session.init marks itself already-`challenged`), so this
    // also proves the very first request succeeds carrying it.
    const result = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, corail.registry.TestRegistry.token, null, .{ .offline = true });
    const tar_result = try swivy.scanner.scanImageTar(result_arena_state.allocator(), a, io, "testdata/alpine/image.tar", .{ .offline = true });

    try expectRegistryScanMatchesTarball(result, tar_result);
    try testing.expect(reg.err == null);
}

test "scanRegistry: a digest-mismatched layer surfaces as a named scan error, not a silent drop" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    const corrupt_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    var f = try buildRegistryFixture(a, io, corrupt_digest);
    defer f.deinit(a);

    const realm = try std.fmt.allocPrint(a, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer a.free(realm);
    const cdn_base = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/cdn/", .{port});
    defer a.free(cdn_base);

    var reg: corail.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = f.index_json,
        .manifest_json = f.manifest_json,
        .manifest_digest = f.manifest_digest,
        .config_json = registry_config_json,
        .config_digest = f.config_digest,
        // The manifest claims `corrupt_digest`; the CDN still serves the
        // real (mismatching) bytes under that name.
        .blobs = &.{.{ .digest = corrupt_digest, .data = f.layer_bytes }},
    };
    const thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    try testing.expectError(error.LayerPullFailed, scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true }));
    try testing.expect(reg.err == null);
}

test "scanRegistry: a schema1 manifest produces a clear, recognizable swivy error" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    // Everything but `index_json` is unreachable: resolveManifest rejects
    // schema1 before ever fetching a concrete manifest or a blob.
    const schema1_json = "{\"schemaVersion\":1,\"name\":\"test/repo\",\"tag\":\"latest\",\"fsLayers\":[]}";

    const realm = try std.fmt.allocPrint(a, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer a.free(realm);
    const cdn_base = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/cdn/", .{port});
    defer a.free(cdn_base);

    var reg: corail.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = schema1_json,
        .manifest_json = "",
        .manifest_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        .config_json = registry_config_json,
        .config_digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        .blobs = &.{},
    };
    const thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    try testing.expectError(error.Schema1Unsupported, scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true }));
    try testing.expect(reg.err == null);
}

// Spec 008 T010: the layer cache turns a repeat pull of the same image
// into a manifest-only round trip. `RegistrySinkCtx.make` answers `.skip`
// for a cached layer, so corail never opens its blob.
test "scanRegistry: a second scan of a cached image downloads no layer bytes and yields the same result" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cache_dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(cache_dir);

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    const realm = try std.fmt.allocPrint(a, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer a.free(realm);
    const cdn_base = try std.fmt.allocPrint(a, "http://127.0.0.1:{d}/cdn/", .{port});
    defer a.free(cdn_base);

    var reg: corail.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = f.index_json,
        .manifest_json = f.manifest_json,
        .manifest_digest = f.manifest_digest,
        .config_json = registry_config_json,
        .config_digest = f.config_digest,
        .blobs = &.{.{ .digest = f.layer_digest, .data = f.layer_bytes }},
    };
    const thread = try std.Thread.spawn(.{}, corail.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    const options: swivy.scanner.Options = .{ .offline = true, .timings = true, .cache_dir = cache_dir };

    // Cold: the layer is fetched, walked, and written back to the cache.
    const first = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, options);
    try testing.expectEqual(@as(?u64, f.layer_bytes.len), first.timings.?.bytes_downloaded);
    try testing.expect(first.timings.?.bytes_extracted > 0);
    const served_after_first = reg.served.load(.monotonic);

    // Warm: the sink factory skips the layer, so corail makes no blob
    // request — 401 + token + index + manifest and nothing else — and the
    // pull reports zero downloaded bytes.
    const second = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, options);
    try testing.expectEqual(@as(?u64, 0), second.timings.?.bytes_downloaded);
    try testing.expectEqual(@as(u64, 0), second.timings.?.bytes_extracted);
    try testing.expectEqual(served_after_first + 4, reg.served.load(.monotonic));

    // Same scan result either way.
    try expectRegistryScanMatchesTarball(second, first);
    try testing.expectEqual(first.findings.len, second.findings.len);
    try testing.expectEqual(@as(usize, 1), second.layers_scanned);
    try testing.expect(reg.err == null);
}

// --- registry rate-limit backoff tests (spec 008 T009) -------------------
//
// `corail.pull_stream.ThrottledRegistry` answers a scripted number of
// requests with HTTP 429 before serving them; `pullWithRetry` must absorb
// that with wave 1's backoff (three attempts) and only then fail.

/// `blobs` must outlive the registry (it is borrowed, not copied) — the
/// caller keeps it on its own frame.
fn throttledRegistry(io: Io, server: Io.net.Server, f: *const RegistryFixture, blobs: []const corail.registry.TestRegistry.Blob, target: corail.pull_stream.ThrottledRegistry.Target, count: usize) corail.pull_stream.ThrottledRegistry {
    return .{
        .io = io,
        .server = server,
        .manifest_json = f.manifest_json,
        .config_json = registry_config_json,
        .config_digest = f.config_digest,
        .blobs = blobs,
        .throttle_target = target,
        .throttle_remaining = .init(count),
    };
}

test "scanRegistry: a 429 on the layer blob is retried with backoff and the scan succeeds" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    const blobs = [_]corail.registry.TestRegistry.Blob{.{ .digest = f.layer_digest, .data = f.layer_bytes }};
    var reg = throttledRegistry(io, server, &f, &blobs, .blobs, 1);
    const thread = try std.Thread.spawn(.{}, corail.pull_stream.ThrottledRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    const result = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true, .timings = true });
    const tar_result = try swivy.scanner.scanImageTar(result_arena_state.allocator(), a, io, "testdata/alpine/image.tar", .{ .offline = true });

    try expectRegistryScanMatchesTarball(result, tar_result);
    // Exactly one 429 was handed out, and the successful attempt's bytes
    // are what the scan reports.
    try testing.expectEqual(@as(usize, 1), reg.throttled.load(.monotonic));
    try testing.expectEqual(@as(?u64, f.layer_bytes.len), result.timings.?.bytes_downloaded);
    try testing.expect(reg.err == null);
}

test "scanRegistry: a 429 on the manifest is retried with backoff and the scan succeeds" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    const blobs = [_]corail.registry.TestRegistry.Blob{.{ .digest = f.layer_digest, .data = f.layer_bytes }};
    var reg = throttledRegistry(io, server, &f, &blobs, .manifests, 1);
    const thread = try std.Thread.spawn(.{}, corail.pull_stream.ThrottledRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    const result = try scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true });
    const tar_result = try swivy.scanner.scanImageTar(result_arena_state.allocator(), a, io, "testdata/alpine/image.tar", .{ .offline = true });

    try expectRegistryScanMatchesTarball(result, tar_result);
    try testing.expectEqual(@as(usize, 1), reg.throttled.load(.monotonic));
    try testing.expect(reg.err == null);
}

test "scanRegistry: a registry that keeps answering 429 fails after three attempts with exit code 2" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    var f = try buildRegistryFixture(a, io, null);
    defer f.deinit(a);

    // More 429s than attempts: every manifest fetch is throttled.
    const blobs = [_]corail.registry.TestRegistry.Blob{.{ .digest = f.layer_digest, .data = f.layer_bytes }};
    var reg = throttledRegistry(io, server, &f, &blobs, .manifests, max_layer_pull_retries + 2);
    const thread = try std.Thread.spawn(.{}, corail.pull_stream.ThrottledRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    const image = try std.fmt.allocPrint(a, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer a.free(image);

    var result_arena_state: std.heap.ArenaAllocator = .init(a);
    defer result_arena_state.deinit();
    const failed = scanRegistry(result_arena_state.allocator(), a, io, image, .{}, null, null, null, .{ .offline = true });
    try testing.expectError(error.RateLimited, failed);
    // Three attempts, one 429 each, then the pull gave up.
    try testing.expectEqual(max_layer_pull_retries + 1, reg.throttled.load(.monotonic));
    try testing.expectEqual(@as(u8, 2), exitCodeForError(error.RateLimited));
    try testing.expect(reg.err == null);
}

test "registryBackoffDelay: 200ms base, doubling per attempt, within ±25% jitter" {
    const io = testing.io;
    const expected_ms = [_]i64{ 200, 400, 800 };
    for (expected_ms, 0..) |base, attempt| {
        const d = registryBackoffDelay(io, attempt);
        const ns = d.raw.toNanoseconds();
        const base_ns: i96 = @as(i96, base) * std.time.ns_per_ms;
        try testing.expect(ns >= base_ns - @divTrunc(base_ns, 4));
        try testing.expect(ns <= base_ns + @divTrunc(base_ns, 4));
    }
}

test "parsePlatform" {
    const p = parsePlatform("linux/amd64").?;
    try std.testing.expectEqualStrings("linux", p.os);
    try std.testing.expectEqualStrings("amd64", p.arch);
    try std.testing.expect(p.variant == null);

    const v = parsePlatform("linux/arm/v7").?;
    try std.testing.expectEqualStrings("arm", v.arch);
    try std.testing.expectEqualStrings("v7", v.variant.?);

    try std.testing.expect(parsePlatform("linux") == null);
    try std.testing.expect(parsePlatform("linux/") == null);
    try std.testing.expect(parsePlatform("a/b/c/d") == null);
}

test "parseScanners" {
    // Default-equivalent: every scanner named explicitly.
    const all = try parseScanners("os,npm,pypi,go,maven,rubygems,cargo");
    try std.testing.expect(all.eql(swivy.metadatasink.Scanners.initFull()));

    // "os" alone disables every language scanner but keeps parsing valid.
    const os_only = try parseScanners("os");
    try std.testing.expect(os_only.contains(.os));
    try std.testing.expect(!os_only.contains(.npm));
    try std.testing.expect(!os_only.contains(.pypi));

    // A comma-list names exactly the scanners given.
    const subset = try parseScanners("npm,pypi");
    try std.testing.expect(subset.contains(.npm));
    try std.testing.expect(subset.contains(.pypi));
    try std.testing.expect(!subset.contains(.os));
    try std.testing.expect(!subset.contains(.go));

    try std.testing.expectError(error.UnknownScanner, parseScanners("bogus"));
    try std.testing.expectError(error.UnknownScanner, parseScanners(""));
}

test "splitList" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const dirs = try splitList(arena, "app/test,vendor");
    try std.testing.expectEqual(@as(usize, 2), dirs.len);
    try std.testing.expectEqualStrings("app/test", dirs[0]);
    try std.testing.expectEqualStrings("vendor", dirs[1]);

    // Empty entries (leading/trailing/doubled commas) are dropped, not kept
    // as "" (which would otherwise match everything in
    // MetadataSink.isLangPathSkipped).
    const sparse = try splitList(arena, ",a,,b,");
    try std.testing.expectEqual(@as(usize, 2), sparse.len);
    try std.testing.expectEqualStrings("a", sparse[0]);
    try std.testing.expectEqualStrings("b", sparse[1]);
}

// --- spec 009 T005/T007: --fs / --repo scan targets ----------------------

test "looksLikeGitUrl recognises scheme prefixes, scp-like shorthand and .git, not local paths" {
    try std.testing.expect(looksLikeGitUrl("https://github.com/example/repo.git"));
    try std.testing.expect(looksLikeGitUrl("http://example.com/repo"));
    try std.testing.expect(looksLikeGitUrl("git://example.com/repo"));
    try std.testing.expect(looksLikeGitUrl("ssh://git@example.com/repo.git"));
    try std.testing.expect(looksLikeGitUrl("git@github.com:example/repo.git"));
    try std.testing.expect(looksLikeGitUrl("/some/local/checkout.git"));

    try std.testing.expect(!looksLikeGitUrl("/some/local/checkout"));
    try std.testing.expect(!looksLikeGitUrl("relative/dir"));
    try std.testing.expect(!looksLikeGitUrl("."));
    // A local path that happens to contain '@' before a '/' is not
    // mistaken for scp-like shorthand (no ':' immediately after the
    // '@'-prefixed host, or a '/' appears before the ':').
    try std.testing.expect(!looksLikeGitUrl("/home/user@example/project"));
}

/// Untars `testdata/alpine/image.tar`'s single layer (the same
/// `etc/os-release` + `lib/apk/db/installed` content wave 1's registry
/// tests already compare against, see `buildRegistryFixture`'s doc
/// comment) into a real temporary directory, returning its real absolute
/// path — the fixture both parity tests below scan with `scanFs`.
fn extractAlpineLayerToTmp(gpa: std.mem.Allocator, io: Io, tmp: *std.testing.TmpDir) ![]const u8 {
    const layer_bytes = (try swivy.image.readFileFromTar(gpa, io, "testdata/alpine/image.tar", "layer0/layer.tar")).?;
    defer gpa.free(layer_bytes);

    var reader: Io.Reader = .fixed(layer_bytes);
    try std.tar.extract(io, tmp.dir, &reader, .{});

    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    return gpa.dupe(u8, buf[0..n]);
}

test "scanFs on the extracted alpine fixture matches scanImageTar on the tarball itself (spec 009 SC-001)" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try extractAlpineLayerToTmp(a, io, &tmp);
    defer a.free(root_path);

    const fs_result = try scanFs(arena, a, io, root_path, null, .{ .offline = true });
    const tar_result = try swivy.scanner.scanImageTar(arena, a, io, "testdata/alpine/image.tar", .{ .offline = true });

    // Identical inventory and OS release — the literal SC-001 parity bar
    // (target-kind/path metadata is `main.zig`'s own concern, not
    // `ScanResult`'s, so there is nothing here to exclude).
    try testing.expectEqual(tar_result.packages.len, fs_result.packages.len);
    for (tar_result.packages, fs_result.packages) |x, y| {
        try testing.expectEqualStrings(x.name, y.name);
        try testing.expectEqualStrings(x.version, y.version);
        try testing.expectEqual(x.ecosystem, y.ecosystem);
    }
    try testing.expect(fs_result.os_release != null);
    try testing.expect(tar_result.os_release != null);
    try testing.expectEqualStrings(tar_result.os_release.?.family, fs_result.os_release.?.family);
    try testing.expectEqualStrings(tar_result.os_release.?.version_id, fs_result.os_release.?.version_id);
    // `layers_scanned` isn't compared: for an image it counts manifest
    // layers, for `--fs` it counts `fswalk`'s shard tasks (partitioned by
    // `--parallel`/CPU count, see `fswalk.partitionShards`) — a different
    // quantity entirely, not part of SC-001's parity bar (packages + OS
    // release, asserted above).
    try testing.expect(fs_result.layers_scanned >= 1);
}

test "scanFs on a language-only directory reports packages with real paths and no OS section" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "app");
    try tmp.dir.writeFile(io, .{
        .sub_path = "app/package-lock.json",
        .data =
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        ,
    });

    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    const root_path = try a.dupe(u8, buf[0..n]);
    defer a.free(root_path);

    const result = try scanFs(arena, a, io, root_path, null, .{ .offline = true });

    try testing.expectEqual(@as(usize, 1), result.packages.len);
    try testing.expectEqualStrings("leftpad", result.packages[0].name);
    try testing.expectEqualStrings("app/package-lock.json", result.packages[0].path);
    try testing.expect(result.os_release == null);
}

test "scanRepo on a local git working tree records the same commit git rev-parse HEAD reports (spec 009 T007)" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "requirements.txt", .data = "flask==2.0.0\n" });

    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &buf);
    const repo_path = try a.dupe(u8, buf[0..n]);
    defer a.free(repo_path);

    // A real git repo, one commit — `scanRepo` shells out to the real
    // `git` binary (Constitution IV note: this test needs `git` installed,
    // same assumption `image.zig`'s `docker save` tests make about
    // `docker`; it touches no network, only a fixture-local repo).
    try runGit(a, io, repo_path, &.{ "init", "-q" });
    try runGit(a, io, repo_path, &.{ "config", "user.email", "swivy@example.com" });
    try runGit(a, io, repo_path, &.{ "config", "user.name", "swivy test" });
    try runGit(a, io, repo_path, &.{ "add", "requirements.txt" });
    try runGit(a, io, repo_path, &.{ "commit", "-q", "-m", "initial" });

    const expected_commit = try gitRevParseHead(arena, io, repo_path);

    const repo_scan = try scanRepo(arena, a, io, repo_path, null, .{ .offline = true });

    try testing.expect(repo_scan.commit != null);
    try testing.expectEqualStrings(expected_commit, repo_scan.commit.?);
    try testing.expectEqual(@as(usize, 1), repo_scan.result.packages.len);
    try testing.expectEqualStrings("flask", repo_scan.result.packages[0].name);
}

test "scanRepo on a file:// URL clones, records the right commit, and cleans up its scratch clone (spec 009 T006, adversarial review item 5)" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A real source repo, one commit, outside swivy's own working tree (same
    // `/tmp` scratch idiom as the sibling non-git test below, and for the
    // same reason: `git -C <dir> rev-parse HEAD` must not walk up into
    // swivy's own repository).
    const src_path = try std.fmt.allocPrint(a, "/tmp/swivy-test-repo-url-src-{d}-{d}", .{
        hostPid(),
        std.Thread.getCurrentId(),
    });
    defer a.free(src_path);
    try Io.Dir.cwd().createDirPath(io, src_path);
    defer Io.Dir.cwd().deleteTree(io, src_path) catch {};
    {
        var dir = try Io.Dir.cwd().openDir(io, src_path, .{});
        defer dir.close(io);
        try dir.writeFile(io, .{ .sub_path = "requirements.txt", .data = "flask==2.0.0\n" });
    }
    try runGit(a, io, src_path, &.{ "init", "-q" });
    try runGit(a, io, src_path, &.{ "config", "user.email", "swivy@example.com" });
    try runGit(a, io, src_path, &.{ "config", "user.name", "swivy test" });
    try runGit(a, io, src_path, &.{ "add", "requirements.txt" });
    try runGit(a, io, src_path, &.{ "commit", "-q", "-m", "initial" });
    const expected_commit = try gitRevParseHead(arena, io, src_path);

    // `git clone --depth 1 file://<path>` is a real clone (not a
    // hardlink/reflink local shortcut) but touches no network — this
    // exercises `looksLikeGitUrl`'s `file://` recognition and `gitClone`
    // exactly as a real `https://`/`ssh://` URL would, offline
    // (Constitution IV).
    const url = try std.fmt.allocPrint(arena, "file://{s}", .{src_path});
    try testing.expect(looksLikeGitUrl(url));

    const repo_scan = try scanRepo(arena, a, io, url, null, .{ .offline = true });
    try testing.expect(repo_scan.commit != null);
    try testing.expectEqualStrings(expected_commit, repo_scan.commit.?);
    try testing.expectEqual(@as(usize, 1), repo_scan.result.packages.len);
    try testing.expectEqualStrings("flask", repo_scan.result.packages[0].name);

    // The scratch clone directory `scanRepo` must have used for this
    // exact call (same pid, same thread — this test runs the call
    // directly, not via a spawned task) must be gone once `scanRepo` has
    // returned: cleanup is a `defer` inside `scanRepo` itself, not
    // something the caller has to remember to do.
    const scratch_dir = try std.fmt.allocPrint(arena, "/tmp/swivy-repo-{d}-{d}", .{
        hostPid(),
        std.Thread.getCurrentId(),
    });
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().openDir(io, scratch_dir, .{}));
}

test "scanRepo on a plain (non-git) directory records no commit rather than failing the scan" {
    const a = testing.allocator;
    var threaded: std.Io.Threaded = .init(a, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Deliberately *not* `testing.tmpDir` (which lands under this repo's
    // own `.zig-cache/tmp/`, itself inside swivy's git working tree — `git -C
    // <dir> rev-parse HEAD` would then walk up and find *swivy's own* commit,
    // defeating the point of this test): a scratch directory straight
    // under `/tmp`, the same "outside any repo" idiom this file's own
    // `--from docker`/`--repo <url>` scratch paths already rely on.
    const repo_path = try std.fmt.allocPrint(a, "/tmp/swivy-test-nogit-{d}-{d}", .{
        hostPid(),
        std.Thread.getCurrentId(),
    });
    defer a.free(repo_path);
    try Io.Dir.cwd().createDirPath(io, repo_path);
    defer Io.Dir.cwd().deleteTree(io, repo_path) catch {};

    var dir = try Io.Dir.cwd().openDir(io, repo_path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "requirements.txt", .data = "flask==2.0.0\n" });

    const repo_scan = try scanRepo(arena, a, io, repo_path, null, .{ .offline = true });
    try testing.expect(repo_scan.commit == null);
    try testing.expectEqual(@as(usize, 1), repo_scan.result.packages.len);
}

/// Runs `git <args>` with cwd `repo_path` (via `-C`, mirroring
/// `gitRevParseHead`'s own invocation shape) and fails the test loudly on
/// a non-zero exit, printing stderr — a small test-only helper, not part
/// of `scanRepo`'s own contract (which tolerates `git` failing).
fn runGit(gpa: std.mem.Allocator, io: Io, repo_path: []const u8, args: []const []const u8) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &.{ "git", "-C", repo_path });
    try argv.appendSlice(gpa, args);

    const result = try std.process.run(gpa, io, .{ .argv = argv.items });
    defer gpa.free(result.stdout);
    defer gpa.free(result.stderr);
    switch (result.term) {
        .exited => |code| if (code != 0) {
            std.debug.print("git -C {s} ... failed ({d}): {s}\n", .{ repo_path, code, result.stderr });
            return error.GitCommandFailed;
        },
        else => return error.GitCommandFailed,
    }
}
