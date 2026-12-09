//! db-mp-stress — opt-in multi-process concurrency stress test for
//! Strata's publish/GC/reader path (spec 004 T031, design.md §11 item 8).
//!
//! `zig build db-mp-stress` (never `zig build test`/`moon run ci`; see this
//! step's registration in `build.zig` for why): builds a real chain of
//! ~20 published generations of a tiny fixture database
//! (`db/testutil.zig`'s `buildFixtureDb`, the same on-disk-format fixture
//! builder `db/reader.zig`/`db/match.zig`'s own unit tests use), running
//! GC with `--gc-grace` effectively 0 after every publish, while several
//! **separate OS processes** — this same binary, re-invoked with a
//! `reader` role argument — each loop `Db.open -> match -> close` against
//! a fixed package inventory for about a second. The assertion is exactly
//! design.md's: no reader process ever observes a checksum failure, a
//! generation mismatch, or crashes — every open either succeeds with a
//! correct match result or fails with a well-known, already-handled race
//! error (`error.DbUnavailable`, per `reader.zig`'s own doc comment on
//! `Db.open`'s 8-round retry and design.md §7.4's "restarts from
//! `CURRENT`, at most 8 times").
//!
//! ## Why a dedicated binary instead of re-execing the `zig build test`
//! binary itself
//!
//! design.md §11's own framing puts this test inside "everything ... runs
//! offline inside `zig build test` in well under a minute" (only item 10,
//! the online one, is called out as the exception). A literal reading
//! would have `mod_tests`/`exe_tests` (the actual `zig build test`
//! binaries) re-exec themselves as the reader children. That does not
//! work out mechanically with Zig 0.16's built-in test runner: invoked
//! directly (not through `zig build`'s `--listen=-` protocol) a test
//! binary's `main` runs *every* test in the binary sequentially
//! (`lib/compiler/test_runner.zig`'s `mainTerminal`), so each reader
//! "child" would first re-run the whole ~330-test suite (measured at
//! ~10s on this machine) before ever reaching the one test that matters,
//! and doing that for every one of several concurrent readers would
//! multiply `zig build test`'s wall time several-fold — squarely
//! violating Constitution IV's "under a minute" budget, for a test whose
//! own useful work is ~1 second. There is no supported way to make a
//! `zig build`-driven test binary skip straight to one test without
//! either hacking a custom `test_runner` (a change to the `test` step's
//! behaviour, out of this task's file scope) or accepting that
//! multiplication.
//!
//! This tool sidesteps the problem entirely: it is its own small,
//! dedicated executable (paralleling `bench/main.zig`'s own binary),
//! wired to its own opt-in `zig build db-mp-stress` step that touches
//! nothing about `test`/`ci`. It still re-execs *itself* — the literal
//! mechanism design.md asks for — just not the unit-test binary, so a
//! run costs exactly the ~1-2s the stress work itself takes, every time.
//!
//! Usage:
//!   zig build db-mp-stress -- [--readers <n>] [--generations <n>]
//!                              [--duration-ms <n>] [--db-dir <dir>]
//!
//! Exit code: 0 every reader ran its full loop with no failure; 1 at
//! least one reader observed a failure (see its captured output above the
//! summary line) or exited abnormally.

const std = @import("std");
const Io = std.Io;
const swivy = @import("swivy");

const usage =
    \\usage: db-mp-stress [--readers <n>] [--generations <n>] [--duration-ms <n>]
    \\                     [--db-dir <dir>]
    \\
    \\  --readers <n>      concurrent reader child processes (default: 4)
    \\  --generations <n>  generations the parent publishes, each followed
    \\                     by a `--gc-grace 0` GC pass (default: 20)
    \\  --duration-ms <n>  how long each reader child loops
    \\                     open->match->close for (default: 1000)
    \\  --db-dir <dir>     fixture database directory, wiped and recreated
    \\                     on every run (default:
    \\                     .zig-cache/tmp/db-mp-stress-db)
    \\  --help             this text
    \\
;

const default_db_dir = ".zig-cache/tmp/db-mp-stress-db";
/// argv[1] a re-invocation of this same binary carries to select the
/// reader role instead of the default parent role (see the top doc
/// comment's "why a dedicated binary" section for why this is a plain
/// argv convention rather than an env var or a `zig build test` re-exec).
const reader_role_arg = "reader";

const Options = struct {
    readers: u32 = 4,
    generations: u64 = 20,
    duration_ms: u64 = 1000,
    db_dir: []const u8 = default_db_dir,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);

    if (args.len >= 4 and std.mem.eql(u8, args[1], reader_role_arg)) {
        const db_dir = args[2];
        const duration_ms = std.fmt.parseInt(u64, args[3], 10) catch {
            std.debug.print("reader: invalid duration_ms argument {s}\n", .{args[3]});
            std.process.exit(2);
        };
        std.process.exit(runReader(gpa, io, db_dir, duration_ms));
    }

    const opts = parseArgs(args) catch |err| switch (err) {
        error.Help => {
            std.debug.print("{s}", .{usage});
            return;
        },
        else => return err,
    };

    const code = try runParent(arena, gpa, io, opts);
    std.process.exit(code);
}

// ---------------------------------------------------------------------
// Fixed fixture content: one Debian base ecosystem, one package
// (`openssl`), one advisory fixing at "1.1.1n-1" — identical to
// `db/match.zig`'s own "dpkg, rpm/apk, and one language scheme" unit
// test's Debian case, so a passing reader iteration has a known-good
// oracle to compare against (exactly one finding, id "DSA-1111-1") at
// every one of the ~20 generations the parent publishes, since only the
// generation number and `previous_generation` change between them, never
// the advisory content itself.
// ---------------------------------------------------------------------

fn fixtureInput(generation: u64, previous_generation: u64, built_unix_ns: u64) swivy.db_testutil.FixtureDbInput {
    return .{
        .generation = generation,
        .previous_generation = previous_generation,
        .built_unix_ns = built_unix_ns,
        .base_ecos = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
            .packages = &.{.{
                .name = "openssl",
                .runs = &.{.{
                    .eco_id = 0,
                    .scheme = .dpkg,
                    .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }},
                }},
            }},
            .advisories = &.{.{ .id = "DSA-1111-1" }},
        }},
    };
}

const fixed_inventory = [_]swivy.types.Package{
    .{ .name = "openssl", .version = "1.1.1m-1", .ecosystem = .debian }, // vulnerable
    .{ .name = "openssl", .version = "1.1.1n-1", .ecosystem = .debian }, // fixed
};

fn nowNs(io: Io) u64 {
    return @intCast(Io.Clock.real.now(io).nanoseconds);
}

// ---------------------------------------------------------------------
// Reader child role
// ---------------------------------------------------------------------

/// Loops `Db.open -> match -> close` against `fixed_inventory` for
/// `duration_ms`, returning the process exit code (never lets an error
/// propagate as a panic — every failure is a caught, reported, ordinary
/// return so the parent can tell "the reader process crashed" (a bug in
/// this loop itself, or a real memory-safety fault) apart from "the
/// reader observed a database problem" (this function's own, deliberate,
/// exit-1 report).
fn runReader(gpa: std.mem.Allocator, io: Io, db_dir: []const u8, duration_ms: u64) u8 {
    const deadline = Io.Clock.awake.now(io).addDuration(.fromMilliseconds(@intCast(duration_ms)));
    var iterations: u64 = 0;
    var races: u64 = 0;

    while (Io.Clock.awake.now(io).durationTo(deadline).nanoseconds > 0) {
        iterations += 1;

        var db = swivy.db_reader.open(gpa, io, db_dir, .{}) catch |err| switch (err) {
            // design.md §7.4: a reader that loses two publishes in a row
            // inside its open window retries from `CURRENT`, up to 8
            // rounds, entirely inside `Db.open`; `error.DbUnavailable` is
            // what it returns having exhausted those — not itself a
            // checksum failure or a generation mismatch, so this loop
            // retries it exactly like design.md says a reader should,
            // rather than treating it as fatal.
            error.DbUnavailable => {
                races += 1;
                continue;
            },
            else => {
                std.debug.print(
                    "reader: Db.open failed on iteration {d} (after {d} DbUnavailable races): {t}\n",
                    .{ iterations, races, err },
                );
                return 1;
            },
        };
        const generation = db.generation;

        var arena_instance: std.heap.ArenaAllocator = .init(gpa);
        const match_result = swivy.db_match.match(arena_instance.allocator(), gpa, io, &db, &fixed_inventory, null, .{});
        db.close();

        const result = match_result catch |err| {
            arena_instance.deinit();
            std.debug.print(
                "reader: match failed at generation {d} (iteration {d}): {t}\n",
                .{ generation, iterations, err },
            );
            return 1;
        };

        const ok = result.findings.len == 1 and
            std.mem.eql(u8, result.findings[0].package.version, "1.1.1m-1") and
            result.findings[0].vulns.len == 1 and
            std.mem.eql(u8, result.findings[0].vulns[0].id, "DSA-1111-1") and
            result.stats.unresolved_ecosystems == 0 and
            result.stats.unparseable_versions == 0;
        arena_instance.deinit();

        if (!ok) {
            std.debug.print(
                "reader: WRONG match result at generation {d} (iteration {d}): {d} finding(s)\n",
                .{ generation, iterations, result.findings.len },
            );
            return 1;
        }
    }

    std.debug.print("reader: {d} iterations, all correct ({d} DbUnavailable races retried)\n", .{ iterations, races });
    return 0;
}

// ---------------------------------------------------------------------
// Parent role
// ---------------------------------------------------------------------

fn runParent(arena: std.mem.Allocator, gpa: std.mem.Allocator, io: Io, opts: Options) !u8 {
    Io.Dir.cwd().deleteTree(io, opts.db_dir) catch {};
    var db_dir = try Io.Dir.cwd().createDirPathOpen(io, opts.db_dir, .{ .open_options = .{ .iterate = true } });
    defer db_dir.close(io);

    const self_exe = try std.process.executablePathAlloc(io, arena);

    // Generation 1 is published *before* any reader starts: this test
    // covers races between concurrent readers and an actively
    // publishing/GCing writer, not "a reader started before any database
    // existed" (a different, already-covered scenario — see
    // `scanner.zig`'s db-unavailable tests).
    var prev_gen = try swivy.db_testutil.buildFixtureDb(gpa, io, db_dir, fixtureInput(1, 0, nowNs(io)));

    const children = try arena.alloc(std.process.Child, opts.readers);
    const duration_str = try std.fmt.allocPrint(arena, "{d}", .{opts.duration_ms});
    for (children) |*c| {
        c.* = try std.process.spawn(io, .{
            .argv = &.{ self_exe, reader_role_arg, opts.db_dir, duration_str },
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .pipe,
        });
    }
    errdefer for (children) |*c| c.kill(io);

    std.debug.print(
        "parent: {d} reader(s) spawned at generation {d}, publishing {d} more generation(s) with --gc-grace 0\n",
        .{ opts.readers, prev_gen, opts.generations -| 1 },
    );

    var gen: u64 = 2;
    while (gen <= opts.generations) : (gen += 1) {
        prev_gen = try swivy.db_testutil.buildFixtureDb(gpa, io, db_dir, fixtureInput(gen, prev_gen, nowNs(io)));
        try swivy.db_publish.gc(gpa, io, db_dir, .{ .grace_ns = 0 });
    }

    std.debug.print(
        "parent: publish loop done at generation {d}, waiting on reader(s) (~{d}ms budget each)\n",
        .{ prev_gen, opts.duration_ms },
    );

    var any_failed = false;
    for (children, 0..) |*c, i| {
        const collected = try collectChild(gpa, io, c);
        defer gpa.free(collected.stdout);
        defer gpa.free(collected.stderr);
        const ok = switch (collected.term) {
            .exited => |code| code == 0,
            else => false,
        };
        if (!ok) any_failed = true;
        std.debug.print("reader {d}: term={t} ok={} \n{s}{s}", .{ i, collected.term, ok, collected.stdout, collected.stderr });
    }

    if (any_failed) {
        std.debug.print("db-mp-stress: FAIL (at least one reader failed or exited abnormally, see output above)\n", .{});
        return 1;
    }
    std.debug.print(
        "db-mp-stress: PASS ({d} readers x ~{d}ms, {d} generations published, --gc-grace 0 GC after each)\n",
        .{ opts.readers, opts.duration_ms, opts.generations },
    );
    return 0;
}

const CollectedChild = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,
};

fn collectChild(gpa: std.mem.Allocator, io: Io, child: *std.process.Child) !CollectedChild {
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

fn parseArgs(args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--readers")) {
            const v = try nextArg(args, &i);
            opts.readers = std.fmt.parseInt(u32, v, 10) catch return fail("invalid --readers: {s}\n", .{v});
        } else if (std.mem.eql(u8, arg, "--generations")) {
            const v = try nextArg(args, &i);
            opts.generations = std.fmt.parseInt(u64, v, 10) catch return fail("invalid --generations: {s}\n", .{v});
            if (opts.generations == 0) return fail("--generations must be at least 1\n", .{});
        } else if (std.mem.eql(u8, arg, "--duration-ms")) {
            const v = try nextArg(args, &i);
            opts.duration_ms = std.fmt.parseInt(u64, v, 10) catch return fail("invalid --duration-ms: {s}\n", .{v});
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
