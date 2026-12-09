//! trivydb-live — opt-in, network-required end-to-end verification of the
//! trivy-db ingestion path against the real `ghcr.io/aquasecurity/trivy-db:2`
//! artifact (spec 013 T015, quickstart.md's "Real-artifact check").
//!
//! `zig build trivydb-live` (never `zig build test`/`moon run ci` — mirrors
//! `verify-online`'s own split in `build.zig`'s doc comment): drives the
//! built `swivy` binary through its own CLI exactly the way a human operator
//! would (same child-process-and-capture plumbing `verify_online.zig`
//! already uses, copied here rather than shared, matching that file's own
//! "so this tool always exercises exactly what a real ... CLI invocation
//! would do" independence rationale):
//!
//!   1. `swivy db update --db-dir <dir> --source trivy-db` — a real fetch +
//!      full ingest of the real trivy-db artifact (~1.4 GB uncompressed,
//!      plan.md's Constraints).
//!   2. `swivy db verify --db-dir <dir>` — byte-level self-check of the
//!      generation `db update` just published.
//!   3. `swivy db status --db-dir <dir> --ecosystems` — asserts at least one
//!      of `"Red Hat"`/`"wolfi"` (real distro bucket names this wave
//!      confirmed against the real artifact, spec.md/research.md) shows a
//!      nonzero advisory count.
//!
//! Needs real network access to `ghcr.io`; there is no offline mode; this
//! is exactly why it is not part of `zig build test`/`moon run ci`
//! (Constitution IV).
//!
//! Usage:
//!   zig build trivydb-live -- [--swivy <path>] [--db-dir <dir>]
//!
//! Exit codes: 0 `db update --source trivy-db` + `db verify` succeed and
//! at least one of `"Red Hat"`/`"wolfi"` has a nonzero advisory count; 1
//! both are present but zero (an unexpected real-artifact regression); 2
//! an infrastructure failure (the `swivy` binary is missing, `db
//! update`/`db verify` failed outright, or neither ecosystem name appears
//! in `db status --ecosystems`'s output at all — a schema-drift signal
//! distinct from "present but empty").

const std = @import("std");
const Io = std.Io;

const usage =
    \\usage: trivydb-live [--swivy <path>] [--db-dir <dir>]
    \\
    \\  --swivy <path>  swivy binary to drive (default: zig-out/bin/swivy)
    \\  --db-dir <dir>  database directory `db update` builds into
    \\                  (default: .zig-cache/tmp/trivydb-live-db — a fresh
    \\                  directory, never the real $XDG_CACHE_HOME/swivy/db)
    \\  --help          this text
    \\
;

const default_swivy = "zig-out/bin/swivy";
const default_db_dir = ".zig-cache/tmp/trivydb-live-db";

/// Real trivy-db top-level bucket names this wave confirmed against the
/// live artifact (spec.md/research.md) that OSV.dev has no equivalent
/// for — the actual parity gap this wave closes. Present with a nonzero
/// count in `db status --ecosystems`'s "exact ecosystems:" section is the
/// signal that ingestion of the real artifact actually produced OS-distro
/// records, not just an empty/short-circuited run.
const expect_nonzero_one_of = [_][]const u8{ "Red Hat", "wolfi" };

const Options = struct {
    swivy: []const u8 = default_swivy,
    db_dir: []const u8 = default_db_dir,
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

    // Fail fast, clearly, if the binary this tool is supposed to drive
    // was never built (same rationale as `verify_online.zig`: this tool
    // never builds `swivy` itself; `zig build trivydb-live` depends on the
    // install step for exactly that reason, see build.zig).
    Io.Dir.cwd().access(io, opts.swivy, .{}) catch {
        std.debug.print("swivy binary not found: {s} (run `zig build` first, or pass --swivy)\n", .{opts.swivy});
        std.process.exit(2);
    };

    try stdout.print("trivydb-live: db-dir={s} swivy={s}\n", .{ opts.db_dir, opts.swivy });
    try stdout.flush();

    // --- Step 1: a real `db update --source trivy-db` -------------------
    {
        const argv = [_][]const u8{ opts.swivy, "db", "update", "--db-dir", opts.db_dir, "--source", "trivy-db", "--timings" };
        const out = try runCapture(gpa, io, &argv);
        defer gpa.free(out.stdout);
        defer gpa.free(out.stderr);
        try stdout.print("$ {s}\n{s}", .{ try joinArgv(arena, &argv), out.stderr });
        try stdout.flush();
        switch (out.term) {
            .exited => |code| if (code != 0 and code != 1) {
                std.debug.print("db update --source trivy-db failed (exit {d}) — likely no network access to ghcr.io in this environment\n", .{code});
                std.process.exit(2);
            },
            else => {
                std.debug.print("db update --source trivy-db did not exit normally: {any}\n", .{out.term});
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

    // --- Step 3: `db status --ecosystems`, real-count assertion ---------
    {
        const argv = [_][]const u8{ opts.swivy, "db", "status", "--db-dir", opts.db_dir, "--ecosystems" };
        const out = try runCapture(gpa, io, &argv);
        defer gpa.free(out.stdout);
        defer gpa.free(out.stderr);
        try stdout.print("$ {s}\n{s}", .{ try joinArgv(arena, &argv), out.stdout });
        try stdout.flush();
        switch (out.term) {
            .exited => |code| if (code != 0) {
                std.debug.print("db status --ecosystems failed (exit {d}): {s}\n", .{ code, out.stderr });
                std.process.exit(2);
            },
            else => {
                std.debug.print("db status --ecosystems did not exit normally: {any}\n", .{out.term});
                std.process.exit(2);
            },
        }

        var found_any = false;
        var found_nonzero = false;
        for (expect_nonzero_one_of) |name| {
            const count = ecosystemAdvisoryCount(out.stdout, name) orelse continue;
            found_any = true;
            try stdout.print("trivydb-live: {s} advisories={d}\n", .{ name, count });
            if (count > 0) found_nonzero = true;
        }
        try stdout.flush();

        if (!found_any) {
            std.debug.print(
                "trivydb-live: FAIL (none of {s} appear in `db status --ecosystems`'s output at all — schema drift? see the real bucket names in the output above)\n",
                .{joinNames(&expect_nonzero_one_of)},
            );
            std.process.exit(2);
        }
        if (!found_nonzero) {
            std.debug.print(
                "trivydb-live: FAIL (SC-002 violated — every one of {s} present but with a zero advisory count)\n",
                .{joinNames(&expect_nonzero_one_of)},
            );
            std.process.exit(1);
        }
    }

    try stdout.print("trivydb-live: PASS (db verify clean; at least one real-artifact-only ecosystem has a nonzero advisory count)\n", .{});
    try stdout.flush();
}

/// Finds `"  <name> (advisories=<n>)"` in `db status --ecosystems`'s
/// "exact ecosystems:" section and returns `<n>`, or `null` when `name`
/// doesn't appear in `text` at all (as opposed to appearing with a `0`
/// count — the caller distinguishes those two cases).
fn ecosystemAdvisoryCount(text: []const u8, name: []const u8) ?u64 {
    var buf: [128]u8 = undefined;
    const needle = std.fmt.bufPrint(&buf, "  {s} (advisories=", .{name}) catch return null;
    const at = std.mem.indexOf(u8, text, needle) orelse return null;
    const rest = text[at + needle.len ..];
    const close = std.mem.indexOfScalar(u8, rest, ')') orelse return null;
    return std.fmt.parseInt(u64, rest[0..close], 10) catch null;
}

fn joinNames(names: []const []const u8) []const u8 {
    // Small, fixed set (2 entries today); a static buffer is simpler than
    // threading an allocator through just for an error message.
    const S = struct {
        var buf: [256]u8 = undefined;
    };
    var w: std.Io.Writer = .fixed(&S.buf);
    for (names, 0..) |n, i| {
        if (i != 0) w.writeAll("/") catch {};
        w.writeAll(n) catch {};
    }
    return w.buffered();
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
// Running child processes (copied from `verify_online.zig`'s own copy,
// modelled on bench/main.zig's `runMeasured` minus the rusage/wall-time
// bookkeeping neither tool needs).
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
