//! verify-online — opt-in, network-required end-to-end verification of the
//! local vulnerability database against live OSV.dev (spec 004 T030,
//! design.md §11 item 10, SC-004).
//!
//! `zig build verify-online` (never `zig build test`/`moon run ci` — see
//! `build.zig`'s doc comment on the step): drives the built `swivy` binary
//! through its own CLI exactly the way a human operator would, never the
//! `swivy` module's internals (same independence rationale as
//! `bench/main.zig`, which this tool's child-process-and-capture plumbing
//! is deliberately modelled on):
//!
//!   1. `swivy db update --db-dir <dir>` — a real fetch from OSV.dev's public
//!      dumps, using the CLI's own default ecosystem scope (whatever
//!      `db/cli.zig`'s `default_ecosystems` is *today*, not a copy of it
//!      pinned here, so this tool always exercises exactly what a real
//!      `db update` with no `--ecosystems` override would do).
//!   2. `swivy db verify --db-dir <dir>` — byte-level self-check of the
//!      generation `db update` just published.
//!   3. For each wave-1 reference image under `testdata/*/image.tar`: scan
//!      it twice against the same database generation, once `--db-only`
//!      (Strata, the local database) and once `--online` (live OSV.dev
//!      `querybatch`), and diff the two `--format json` finding sets by
//!      `(package name, version, ecosystem, vulnerability id)`. SC-004
//!      requires these sets to be identical; any difference is printed and
//!      fails the run.
//!
//! Needs real network access to `https://api.osv.dev` (and OSV.dev's dump
//! bucket for step 1); there is no offline mode; this is exactly why it is
//! not part of `zig build test`/`moon run ci` (Constitution IV).
//!
//! Usage:
//!   zig build verify-online -- [--swivy <path>] [--db-dir <dir>]
//!                               [--images-dir <dir>] [--base-url <url>]
//!
//! Exit codes: 0 every reference image's local/online finding sets match
//! (or every image is missing/skipped, in which case there is nothing to
//! check — a warning is printed but this is not itself a failure since the
//! testdata fixtures are optional in some checkouts); 1 a finding-set
//! mismatch (SC-004 violated); 2 an infrastructure failure (the `swivy`
//! binary is missing, `db update`/`db verify` failed outright, or a scan
//! itself failed — as opposed to "scan succeeded and found nothing", exit
//! code 0 from `swivy scan`, or "found something", exit code 1).

const std = @import("std");
const Io = std.Io;

const usage =
    \\usage: verify-online [--swivy <path>] [--db-dir <dir>] [--images-dir <dir>]
    \\                      [--base-url <url>]
    \\
    \\  --swivy <path>     swivy binary to drive (default: zig-out/bin/swivy)
    \\  --db-dir <dir>     database directory `db update` builds into
    \\                     (default: .zig-cache/tmp/verify-online-db — a
    \\                     fresh directory, never the real
    \\                     $XDG_CACHE_HOME/swivy/db, so this tool never
    \\                     clobbers an operator's actual cached database)
    \\  --images-dir <dir> directory holding the wave-1 reference images
    \\                     (default: testdata)
    \\  --base-url <url>   OSV.dev dump base URL `db update` fetches from
    \\                     (default: db/fetch.zig's own default)
    \\  --help             this text
    \\
;

const default_swivy = "zig-out/bin/swivy";
const default_db_dir = ".zig-cache/tmp/verify-online-db";
const default_images_dir = "testdata";

/// The wave-1 reference image set (spec 004 design.md §11 item 6/10;
/// `testdata/README.md`'s "Image tarballs" section). `distroless` and
/// `whiteout` are deliberately excluded: they carry no real OS package
/// database content distinct from `alpine`/`debian`/`ubuntu`/`ubi9` for the
/// purposes of an OSV.dev parity check, and design.md's own item 10 names
/// exactly this set ("alpine, debian, ubi9 etc").
const reference_images = [_][]const u8{ "alpine", "debian", "ubuntu", "ubi9" };

const Options = struct {
    swivy: []const u8 = default_swivy,
    db_dir: []const u8 = default_db_dir,
    images_dir: []const u8 = default_images_dir,
    base_url: ?[]const u8 = null,
};

// ---------------------------------------------------------------------
// `--format json` report shapes (docs/report-schema.md) — only the
// fields this tool's diff needs; every other key is ignored via
// `.ignore_unknown_fields = true`, the same convention swivy's own tests use
// when parsing a report (see that doc's "Compatibility rule").
// ---------------------------------------------------------------------

const JsonVuln = struct {
    id: []const u8 = "",
};

const JsonPackage = struct {
    name: []const u8 = "",
    version: []const u8 = "",
    ecosystem: []const u8 = "",
};

const JsonFinding = struct {
    package: JsonPackage = .{},
    vulns: []const JsonVuln = &.{},
};

const JsonReport = struct {
    findings: []const JsonFinding = &.{},
};

/// One `(package name, version, ecosystem, vulnerability id)` tuple,
/// hashable/comparable so both finding sets can be diffed as plain string
/// sets regardless of array order (neither the local-db match path nor
/// the OSV.dev online path promises any particular order — design.md
/// §5.5 only promises the *set* of findings, and SC-004 itself says
/// "identical", not "identically ordered").
const Key = struct {
    name: []const u8,
    version: []const u8,
    ecosystem: []const u8,
    vuln_id: []const u8,
};

const KeySet = std.HashMap(Key, void, KeyContext, std.hash_map.default_max_load_percentage);

const KeyContext = struct {
    pub fn hash(self: @This(), k: Key) u64 {
        _ = self;
        var h = std.hash.Wyhash.init(0);
        h.update(k.name);
        h.update(k.version);
        h.update(k.ecosystem);
        h.update(k.vuln_id);
        return h.final();
    }
    pub fn eql(self: @This(), a: Key, b: Key) bool {
        _ = self;
        return std.mem.eql(u8, a.name, b.name) and
            std.mem.eql(u8, a.version, b.version) and
            std.mem.eql(u8, a.ecosystem, b.ecosystem) and
            std.mem.eql(u8, a.vuln_id, b.vuln_id);
    }
};

fn keysOf(arena: std.mem.Allocator, report: JsonReport) !KeySet {
    var set: KeySet = .init(arena);
    for (report.findings) |f| {
        for (f.vulns) |v| {
            try set.put(.{
                .name = f.package.name,
                .version = f.package.version,
                .ecosystem = f.package.ecosystem,
                .vuln_id = v.id,
            }, {});
        }
    }
    return set;
}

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

    // Fail fast, clearly, if the binary this tool is supposed to drive
    // was never built (Constitution V: single static binary — this tool
    // never builds it itself; `zig build verify-online` depends on the
    // install step for exactly that reason, see build.zig).
    Io.Dir.cwd().access(io, opts.swivy, .{}) catch {
        std.debug.print("swivy binary not found: {s} (run `zig build` first, or pass --swivy)\n", .{opts.swivy});
        std.process.exit(2);
    };

    try stdout.print("verify-online: db-dir={s} swivy={s}\n", .{ opts.db_dir, opts.swivy });
    try stdout.flush();

    // --- Step 1: a real `db update` against live OSV.dev ---------------
    {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(arena, &.{ opts.swivy, "db", "update", "--db-dir", opts.db_dir, "--timings" });
        if (opts.base_url) |u| try argv.appendSlice(arena, &.{ "--base-url", u });
        const out = try runCapture(gpa, io, argv.items);
        defer gpa.free(out.stdout);
        defer gpa.free(out.stderr);
        try stdout.print("$ {s}\n{s}", .{ try joinArgv(arena, argv.items), out.stderr });
        try stdout.flush();
        switch (out.term) {
            .exited => |code| if (code != 0 and code != 1) {
                std.debug.print("db update failed (exit {d}) — likely no network access to OSV.dev in this environment\n", .{code});
                std.process.exit(2);
            },
            else => {
                std.debug.print("db update did not exit normally: {any}\n", .{out.term});
                std.process.exit(2);
            },
        }
    }

    // --- Step 2: `db verify` --------------------------------------------
    {
        const argv = [_][]const u8{ opts.swivy, "db", "verify", "--db-dir", opts.db_dir };
        const out = try runCapture(gpa, io, &argv);
        defer gpa.free(out.stdout);
        defer gpa.free(out.stderr);
        try stdout.print("$ {s}\n{s}", .{ try joinArgv(arena, &argv), out.stderr });
        try stdout.flush();
        switch (out.term) {
            .exited => |code| if (code != 0) {
                std.debug.print("db verify failed (exit {d}) — the generation `db update` just published is not byte-clean\n", .{code});
                std.process.exit(2);
            },
            else => {
                std.debug.print("db verify did not exit normally: {any}\n", .{out.term});
                std.process.exit(2);
            },
        }
    }

    // --- Step 3: per-image local vs. online parity (SC-004) -------------
    var any_checked = false;
    var any_mismatch = false;
    for (reference_images) |name| {
        const tar_path = try std.fs.path.join(arena, &.{ opts.images_dir, name, "image.tar" });
        Io.Dir.cwd().access(io, tar_path, .{}) catch {
            try stdout.print("skipping {s}: {s} not present\n", .{ name, tar_path });
            try stdout.flush();
            continue;
        };
        any_checked = true;

        const local = try scanJson(arena, gpa, io, opts.swivy, tar_path, opts.db_dir, "--db-only");
        const online = try scanJson(arena, gpa, io, opts.swivy, tar_path, opts.db_dir, "--online");

        const local_keys = try keysOf(arena, local);
        const online_keys = try keysOf(arena, online);

        var missing_locally: usize = 0;
        var extra_locally: usize = 0;
        {
            var it = online_keys.keyIterator();
            while (it.next()) |k| {
                if (!local_keys.contains(k.*)) {
                    missing_locally += 1;
                    try stdout.print(
                        "{s}: MISSING locally: {s} {s} ({s}) {s} (present online, absent from local db)\n",
                        .{ name, k.name, k.version, k.ecosystem, k.vuln_id },
                    );
                }
            }
        }
        {
            var it = local_keys.keyIterator();
            while (it.next()) |k| {
                if (!online_keys.contains(k.*)) {
                    extra_locally += 1;
                    try stdout.print(
                        "{s}: EXTRA locally: {s} {s} ({s}) {s} (present in local db, absent online)\n",
                        .{ name, k.name, k.version, k.ecosystem, k.vuln_id },
                    );
                }
            }
        }

        if (missing_locally == 0 and extra_locally == 0) {
            try stdout.print("{s}: PARITY OK ({d} shared findings)\n", .{ name, local_keys.count() });
        } else {
            any_mismatch = true;
            try stdout.print("{s}: PARITY MISMATCH ({d} missing locally, {d} extra locally)\n", .{ name, missing_locally, extra_locally });
        }
        try stdout.flush();
    }

    if (!any_checked) {
        try stdout.print("no reference images found under {s}; nothing to check\n", .{opts.images_dir});
        try stdout.flush();
        return;
    }

    if (any_mismatch) {
        try stdout.print("verify-online: FAIL (SC-004 parity violated — see MISMATCH lines above)\n", .{});
        try stdout.flush();
        std.process.exit(1);
    }

    try stdout.print("verify-online: PASS (local and online findings identical on every reference image checked, SC-004)\n", .{});
    try stdout.flush();
}

fn scanJson(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    swivy: []const u8,
    tar_path: []const u8,
    db_dir: []const u8,
    mode_flag: []const u8,
) !JsonReport {
    const argv = [_][]const u8{ swivy, "scan", "--tar", tar_path, "--db-dir", db_dir, mode_flag, "--format", "json" };
    const out = try runCapture(gpa, io, &argv);
    defer gpa.free(out.stdout);
    defer gpa.free(out.stderr);
    switch (out.term) {
        // 0 ("nothing found") and 1 ("findings remain", main.zig's default
        // `--exit-code`) are both a completed scan; only a higher code
        // (2 = scan failed, 64 = usage error) is this tool's problem.
        .exited => |code| if (code != 0 and code != 1) {
            std.debug.print("scan {s} {s} failed (exit {d}): {s}\n", .{ tar_path, mode_flag, code, out.stderr });
            std.process.exit(2);
        },
        else => {
            std.debug.print("scan {s} {s} did not exit normally: {any}\n{s}", .{ tar_path, mode_flag, out.term, out.stderr });
            std.process.exit(2);
        },
    }
    return std.json.parseFromSliceLeaky(JsonReport, arena, out.stdout, .{
        .ignore_unknown_fields = true,
    }) catch |err| {
        std.debug.print("scan {s} {s}: invalid JSON report: {t}\n{s}\n", .{ tar_path, mode_flag, err, out.stdout });
        std.process.exit(2);
    };
}

fn joinArgv(arena: std.mem.Allocator, argv: []const []const u8) ![]const u8 {
    return std.mem.join(arena, " ", argv);
}

fn parseArgs(args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--swivy")) {
            opts.swivy = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-dir")) {
            opts.db_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--images-dir")) {
            opts.images_dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--base-url")) {
            opts.base_url = try nextArg(args, &i);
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

// ---------------------------------------------------------------------
// Running child processes (modelled on bench/main.zig's `runMeasured`,
// minus the rusage/wall-time bookkeeping this tool has no use for).
// ---------------------------------------------------------------------

const RunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,
};

fn runCapture(gpa: std.mem.Allocator, io: Io, argv: []const []const u8) !RunOutcome {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var multi_reader_buffer: Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: Io.File.MultiReader = undefined;
    multi_reader.init(gpa, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();

    try multi_reader.fillRemaining(.none);
    try multi_reader.checkAnyError();

    const term = try child.wait(io);

    const stdout_slice = try multi_reader.toOwnedSlice(0);
    errdefer gpa.free(stdout_slice);
    const stderr_slice = try multi_reader.toOwnedSlice(1);
    errdefer gpa.free(stderr_slice);

    return .{ .term = term, .stdout = stdout_slice, .stderr = stderr_slice };
}
