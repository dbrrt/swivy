//! fs-bench — opt-in synthetic-tree walk benchmark (spec 009 T011, SC-002).
//!
//! `zig build fs-bench` (never `zig build test`/`moon run ci`; same isolation
//! rationale as `verify-online`/`db-mp-stress`/`synth-corpus-bench` — see
//! those tools' own doc comments and this file's registration in
//! `build.zig`): generates a synthetic directory tree of ~500,000 files (a
//! mix of depths — every intermediate directory gets a handful of direct
//! files, not just the leaves — mostly plain files that cost only a
//! path-check to skip, plus a sprinkling of real `package-lock.json`
//! manifests so classification isn't trivially free, see `genSubtree`'s doc
//! comment), then walks it with `src/fswalk.zig`'s real `walkTree` — the
//! exact entry point `swivy scan --fs` drives, same `MetadataSink`
//! classifiers, no shortcut — in a freshly spawned **child process**, so
//! its peak RSS (via the child's `rusage`, mirroring `bench/main.zig`'s and
//! `tools/synth_corpus_bench.zig`'s own `runMeasured`/`rusageOf`/
//! `maxRssKb`) reflects only the walk, not this generator's own memory.
//! Reports wall time and peak RSS against spec 009's SC-002 (500k files, 8
//! cores, <2s, <200MB), honestly: if a target is unmet, this tool says so
//! with the real numbers and exits 1 — exactly like
//! `tools/synth_corpus_bench.zig`'s own SC checks, never fudged.
//!
//! Usage:
//!   zig build fs-bench -Doptimize=ReleaseFast -- [--files <n>] [--parallel <n>]
//!                                                [--dir <path>] [--keep]
//!
//!   --files <n>     total plain files to generate (default 500000)
//!   --parallel <n>  concurrent shard tasks for both tree generation (one
//!                   top-level directory per task, matching how
//!                   `fswalk.walkTree`'s own `partitionShards` shards the
//!                   root's immediate children) and the walk itself
//!                   (default 8, spec 009 SC-002's own figure)
//!   --dir <path>    where to build the tree (default
//!                   /tmp/swivy-fs-bench-<pid>, matching `main.zig`'s own
//!                   `/tmp/swivy-repo-<pid>-<tid>` scratch-directory idiom;
//!                   removed afterward)
//!   --keep          don't delete --dir when done (inspect the tree)
//!
//! Exit code: 0 the walk ran and every checked SC-002 target was met; 1 a
//! target was missed (the real numbers are still printed above the
//! verdict) or an operational failure (generation, spawn, walk error).

const std = @import("std");
const builtin = @import("builtin");

fn hostPid() i32 {
    if (comptime builtin.os.tag == .linux) return @intCast(std.os.linux.getpid());
    return std.c.getpid();
}
const Io = std.Io;
const swivy = @import("swivy");

const usage =
    \\usage: fs-bench [--files <n>] [--parallel <n>] [--dir <path>] [--keep]
    \\
    \\  --files <n>     total plain files to generate (default 500000)
    \\  --parallel <n>  concurrent shard tasks for generation and the walk
    \\                  (default 8)
    \\  --dir <path>    directory to build the synthetic tree in (default
    \\                  /tmp/swivy-fs-bench-<pid>, removed afterward)
    \\  --keep          don't delete --dir when done
    \\  --help          this text
    \\
;

/// argv[1] a re-invocation of this same binary carries to run only the
/// walk, in a fresh child process — mirrors `tools/db_mp_stress.zig`'s
/// identical `reader_role_arg` idiom, and for the same reason: the
/// measurement (here, peak RSS) must reflect only the role's own work, not
/// whatever the parent already did before spawning it.
const walk_role_arg = "walk";

const default_files: usize = 500_000;
const default_parallel: usize = 8;

/// Branching factor and depth *below* each top-level directory (the
/// top-level fan-out itself is `--parallel`, one directory per
/// concurrently-generated/walked shard — see `generateTree`). `8^4 = 4096`
/// leaf directories per top-level shard, each landing on the order of a
/// dozen files with the defaults (500000 files / 8 shards / 4096 leaves ≈
/// 15 files/leaf): a real "mix of depths" (every intermediate directory
/// also gets a handful of direct files — see `genSubtree`), not a flat
/// pile of files at one fixed depth.
const inner_branch: usize = 8;
const inner_depth: usize = 4;

/// One real npm lockfile manifest every this-many directories visited
/// during generation, counted per top-level shard task independently (not
/// a shared/atomic counter across the concurrent generation tasks —
/// Constitution II: no shared mutable state), so the exact total count
/// varies slightly by how a shard's budget happens to split, but every
/// shard always gets a real sprinkling, never zero and never dominant.
const manifest_every: usize = 64;
const manifest_content =
    \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
;

const Options = struct {
    files: usize = default_files,
    parallel: usize = default_parallel,
    dir: ?[]const u8 = null,
    keep: bool = false,
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    if (args.len >= 4 and std.mem.eql(u8, args[1], walk_role_arg)) {
        const dir_path = args[2];
        const parallel = std.fmt.parseInt(usize, args[3], 10) catch {
            std.debug.print("walk: invalid parallel argument {s}\n", .{args[3]});
            std.process.exit(2);
        };
        std.process.exit(runWalkChild(io, dir_path, parallel));
    }

    const opts = parseArgs(args) catch |err| switch (err) {
        error.Help => {
            std.debug.print("{s}", .{usage});
            return;
        },
        else => return err,
    };
    const code = try runParent(arena, io, opts);
    std.process.exit(code);
}

// ---------------------------------------------------------------------
// Parent role: generate the synthetic tree, then measure a child's walk.
// ---------------------------------------------------------------------

fn runParent(arena: std.mem.Allocator, io: Io, opts: Options) !u8 {
    const dir_path = opts.dir orelse try std.fmt.allocPrint(arena, "/tmp/swivy-fs-bench-{d}", .{hostPid()});

    std.debug.print(
        "fs-bench: generating ~{d} files under {s} ({d}-way parallel, {d}-deep x{d}-branch inner tree per shard)...\n",
        .{ opts.files, dir_path, opts.parallel, inner_depth, inner_branch },
    );

    Io.Dir.cwd().deleteTree(io, dir_path) catch {};
    defer if (!opts.keep) {
        Io.Dir.cwd().deleteTree(io, dir_path) catch |err| {
            std.log.warn("fs-bench: failed to clean up {s}: {t}", .{ dir_path, err });
        };
    };

    const gen_start = Io.Clock.awake.now(io);
    try generateTree(arena, io, dir_path, opts.files, opts.parallel);
    const gen_ns = nsSince(io, gen_start);
    std.debug.print(
        "fs-bench: tree generated in {d}ms (generation is not part of SC-002; only the walk below is measured)\n",
        .{gen_ns / std.time.ns_per_ms},
    );

    const self_exe = try std.process.executablePathAlloc(io, arena);
    const parallel_str = try std.fmt.allocPrint(arena, "{d}", .{opts.parallel});

    std.debug.print("fs-bench: walking {s} with --parallel {d} in a fresh child process...\n", .{ dir_path, opts.parallel });
    const out = try runMeasuredWalk(arena, io, self_exe, dir_path, parallel_str);

    const ok_exit = switch (out.term) {
        .exited => |code| code == 0,
        else => false,
    };
    std.debug.print("{s}{s}", .{ out.stdout, out.stderr });
    std.debug.print("fs-bench: child term={t} process_wall_ns={d}\n", .{ out.term, out.wall_ns });

    if (!ok_exit or out.walk_ns == null) {
        std.debug.print("fs-bench: FAIL (walk child did not complete cleanly; cannot check SC-002)\n", .{});
        return 1;
    }
    const walk_ns = out.walk_ns.?;
    const rss_kb = maxRssKb(out.rusage);

    std.debug.print("\n=== SC-002 (spec 009): ~{d}-file tree, {d} cores ===\n", .{ opts.files, opts.parallel });
    const sc002_time_ok = walk_ns < 2 * std.time.ns_per_s;
    std.debug.print(
        "SC-002 walk time < 2s: {d}ms -> {s}\n",
        .{ walk_ns / std.time.ns_per_ms, passFail(sc002_time_ok) },
    );
    var all_ok = sc002_time_ok;
    if (rss_kb) |kb| {
        const sc002_rss_ok = kb < 200 * 1024;
        std.debug.print("SC-002 peak RSS < 200MB: {d}kB -> {s}\n", .{ kb, passFail(sc002_rss_ok) });
        all_ok = all_ok and sc002_rss_ok;
    } else {
        std.debug.print("SC-002 peak RSS: rusage unavailable on this platform, cannot check\n", .{});
    }

    std.debug.print("\nfs-bench: {s}\n", .{if (all_ok) "ALL CHECKED TARGETS PASSED" else "AT LEAST ONE TARGET NOT MET (see above)"});
    return if (all_ok) 0 else 1;
}

fn nsSince(io: Io, start: Io.Timestamp) u64 {
    const elapsed = start.durationTo(Io.Clock.awake.now(io)).toNanoseconds();
    return @intCast(@max(elapsed, 0));
}

fn passFail(ok: bool) []const u8 {
    return if (ok) "PASS" else "FAIL";
}

// ---------------------------------------------------------------------
// Synthetic tree generation (parent-side; untimed against SC-002).
// ---------------------------------------------------------------------

const GenSlot = struct { err: ?anyerror = null };

/// Spawns `function` concurrently when the `Io` implementation supports
/// it, falling back to plain async otherwise. A duplicate of
/// `scanner.zig`'s/`fswalk.zig`'s identically-named private helper — not
/// worth sharing for a two-line function each file already copies.
fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Creates `root_path` and fills it with exactly `files` plain files (plus
/// a sprinkling of manifests, see `manifest_every`), split into
/// `max(parallel, 1)` top-level directories ("d0".."dN"), one concurrent
/// generation task per top-level directory — the same directory `root_path`
/// itself will later be walked with `--parallel <parallel>`, so the
/// generated shard count and the walk's own shard count match exactly.
/// Each task creates a *different* top-level child name under the same
/// shared `root` handle, which is safe for the same reason
/// `fswalk.WalkShard.parent` is safe to share read-only across concurrent
/// shard tasks (see that type's doc comment): these are directory-relative
/// lookups/creates, not iteration-cursor operations.
fn generateTree(arena: std.mem.Allocator, io: Io, root_path: []const u8, files: usize, parallel: usize) !void {
    var root = try Io.Dir.cwd().createDirPathOpen(io, root_path, .{});
    defer root.close(io);

    const top_branch = @max(parallel, 1);
    const per_top = files / top_branch;
    var extra = files % top_branch;

    const slots = try arena.alloc(GenSlot, top_branch);
    for (slots) |*s| s.* = .{};

    var group: Io.Group = .init;
    var i: usize = 0;
    while (i < top_branch) : (i += 1) {
        var budget = per_top;
        if (extra > 0) {
            budget += 1;
            extra -= 1;
        }
        spawn(&group, io, genTopTask, .{ io, root, i, budget, &slots[i] });
    }
    try group.await(io);

    for (slots) |s| if (s.err) |err| return err;
}

fn genTopTask(io: Io, root: Io.Dir, top_index: usize, budget: usize, slot: *GenSlot) void {
    genTop(io, root, top_index, budget) catch |err| {
        slot.err = err;
    };
}

fn genTop(io: Io, root: Io.Dir, top_index: usize, budget: usize) !void {
    var name_buf: [24]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "d{d}", .{top_index}) catch unreachable;
    var top_dir = try root.createDirPathOpen(io, name, .{});
    defer top_dir.close(io);

    var local_file_counter: usize = 0;
    var dirs_visited: usize = 0;
    try genSubtree(io, top_dir, budget, 1, 1 + inner_depth, top_index, &local_file_counter, &dirs_visited);
}

/// Recursively fills `dir` (already open, `depth` below the walk's root —
/// `depth == 1` is a top-level shard directory itself) with exactly
/// `budget` plain files, split evenly across `inner_branch`-way
/// subdirectories down to `max_depth`, plus up to four files placed
/// directly in *every* intermediate directory along the way ("mix of
/// depths": a real rootfs has files at every level, not only at the
/// leaves) — the even split at every level (not just once, at the top)
/// is what keeps leaf directories small and roughly equal-sized rather
/// than one deep path absorbing the whole budget before any sibling gets
/// a turn. Also writes one real, parseable `package-lock.json` (a single
/// "leftpad" dependency — the same fixture shape `fswalk.zig`'s and
/// `scanner.zig`'s own tests already use) every `manifest_every`
/// directories this call chain visits, so classification isn't trivially
/// free: the walk's classifier chain (`pkgdb.classify` then
/// `metadatasink.classifyLang`) must actually match, read, and dispatch to
/// `lang/npm.zig`'s parser for a real subset of entries, not just reject
/// everything by path alone.
fn genSubtree(
    io: Io,
    dir: Io.Dir,
    budget: usize,
    depth: usize,
    max_depth: usize,
    top_index: usize,
    local_file_counter: *usize,
    dirs_visited: *usize,
) !void {
    dirs_visited.* += 1;
    if (dirs_visited.* % manifest_every == 0) {
        dir.writeFile(io, .{ .sub_path = "package-lock.json", .data = manifest_content }) catch |err| {
            std.log.warn("fs-bench: failed to write a manifest fixture: {t}", .{err});
        };
    }
    if (budget == 0) return;

    const direct_here: usize = if (depth >= max_depth) budget else @min(budget, 4);
    try placeFiles(io, dir, direct_here, top_index, local_file_counter);
    const remaining = budget - direct_here;
    if (depth >= max_depth or remaining == 0) return;

    const per_child = remaining / inner_branch;
    var extra = remaining % inner_branch;
    var b: usize = 0;
    while (b < inner_branch) : (b += 1) {
        var child_budget = per_child;
        if (extra > 0) {
            child_budget += 1;
            extra -= 1;
        }
        if (child_budget == 0) continue;
        var name_buf: [24]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "d{d}", .{b}) catch unreachable;
        var sub = try dir.createDirPathOpen(io, name, .{});
        defer sub.close(io);
        try genSubtree(io, sub, child_budget, depth + 1, max_depth, top_index, local_file_counter, dirs_visited);
    }
}

/// Writes `count` empty plain files directly into `dir`, named so they
/// never collide across the concurrently-generating top-level shards
/// (`top_index` prefixes every name). Empty content is deliberate: a
/// plain file that no classifier recognises is never read at all (see
/// `fswalk.zig`'s `classifyRegularFile` — only a matched manifest, package
/// database, or executable-bit candidate is ever opened for its content),
/// so its size on disk has no bearing on what SC-002 measures; keeping
/// generation itself fast matters far more than realistic file sizes here.
fn placeFiles(io: Io, dir: Io.Dir, count: usize, top_index: usize, local_counter: *usize) !void {
    var i: usize = 0;
    while (i < count) : (i += 1) {
        local_counter.* += 1;
        var name_buf: [48]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "f{d}_{d}.dat", .{ top_index, local_counter.* }) catch unreachable;
        try dir.writeFile(io, .{ .sub_path = name, .data = "" });
    }
}

// ---------------------------------------------------------------------
// Walk child role: only this part is measured against SC-002.
// ---------------------------------------------------------------------

/// Runs the real `fswalk.walkTree` — the exact function `swivy scan --fs`
/// calls — against the pre-built tree and reports its own wall time
/// (`walk_ns=`, parsed by the parent) on stdout. Uses
/// `std.heap.smp_allocator`, not `std.process.Init.gpa`, because
/// `walkTree` spawns concurrent shard tasks that each build their own
/// arena from the allocator handed to it (Constitution II) — the same
/// requirement `src/main.zig`'s own `main` documents for exactly this
/// reason, and the same allocator a real `swivy scan --fs` invocation uses.
fn runWalkChild(io: Io, dir_path: []const u8, parallel: usize) u8 {
    const gpa = std.heap.smp_allocator;
    const start = Io.Clock.awake.now(io);
    const slots = swivy.fswalk.walkTree(gpa, io, dir_path, .{ .parallel = parallel }) catch |err| {
        std.debug.print("walk: failed: {t}\n", .{err});
        return 1;
    };
    const walk_ns = nsSince(io, start);
    defer {
        for (slots) |*slot| slot.arena.deinit();
        gpa.free(slots);
    }

    var lang_packages: usize = 0;
    var dbs: usize = 0;
    for (slots) |*slot| {
        lang_packages += slot.md.lang_packages.items.len;
        dbs += slot.md.dbs.items.len;
    }
    std.debug.print(
        "walk_ns={d} shards={d} lang_packages={d} dbs={d}\n",
        .{ walk_ns, slots.len, lang_packages, dbs },
    );
    return 0;
}

// ---------------------------------------------------------------------
// Measured child spawn (modelled on `bench/main.zig`'s and
// `tools/synth_corpus_bench.zig`'s own `runMeasured`/`rusageOf`/
// `maxRssKb`/timings-line parsing).
// ---------------------------------------------------------------------

const WalkRunOutcome = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,
    wall_ns: u64,
    rusage: ?std.posix.rusage,
    /// Parsed from the child's own `walk_ns=` stdout line — the precise
    /// time `fswalk.walkTree` itself took, excluding this process's own
    /// startup/spawn/teardown overhead (`wall_ns` above includes that
    /// too, and is printed alongside for transparency, but SC-002 is
    /// checked against this field).
    walk_ns: ?u64,
};

fn runMeasuredWalk(gpa: std.mem.Allocator, io: Io, self_exe: []const u8, dir_path: []const u8, parallel_str: []const u8) !WalkRunOutcome {
    const start = Io.Clock.awake.now(io);
    var child = try std.process.spawn(io, .{
        .argv = &.{ self_exe, walk_role_arg, dir_path, parallel_str },
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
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
    const wall_ns = nsSince(io, start);

    const stdout_slice = try multi_reader.toOwnedSlice(0);
    errdefer gpa.free(stdout_slice);
    const stderr_slice = try multi_reader.toOwnedSlice(1);
    errdefer gpa.free(stderr_slice);

    return .{
        .term = term,
        .stdout = stdout_slice,
        .stderr = stderr_slice,
        .wall_ns = wall_ns,
        .rusage = rusageOf(&child),
        // `runWalkChild` reports via `std.debug.print`, which always
        // targets stderr (never stdout) regardless of the child's own
        // `.stdout = .pipe` — the same reason `tools/synth_corpus_bench.zig`'s
        // own `parseTimings` call site checks `out.stderr` before
        // `out.stdout` for a child's `std.log`/`std.debug.print`-emitted
        // line. Checking stdout too costs nothing and keeps this
        // resilient if that ever changes.
        .walk_ns = parseWalkNs(stderr_slice) orelse parseWalkNs(stdout_slice),
    };
}

fn rusageOf(child: *const std.process.Child) ?std.posix.rusage {
    const R = @TypeOf(child.resource_usage_statistics.rusage);
    if (R == ?std.posix.rusage) return child.resource_usage_statistics.rusage;
    return null;
}

fn maxRssKb(ru: ?std.posix.rusage) ?u64 {
    const r = ru orelse return null;
    if (r.maxrss < 0) return null;
    return switch (builtin.os.tag) {
        .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => @as(u64, @intCast(r.maxrss)) / 1024,
        else => @intCast(r.maxrss),
    };
}

fn parseWalkNs(stdout: []const u8) ?u64 {
    const marker = "walk_ns=";
    const start = std.mem.indexOf(u8, stdout, marker) orelse return null;
    const rest = stdout[start + marker.len ..];
    const end = std.mem.indexOfAny(u8, rest, " \n") orelse rest.len;
    return std.fmt.parseInt(u64, rest[0..end], 10) catch null;
}

// ---------------------------------------------------------------------
// Argument parsing (mirrors `tools/db_mp_stress.zig`/
// `tools/synth_corpus_bench.zig`'s own style).
// ---------------------------------------------------------------------

fn parseArgs(args: []const [:0]const u8) !Options {
    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--files")) {
            const v = try nextArg(args, &i);
            opts.files = std.fmt.parseInt(usize, v, 10) catch return fail("invalid --files: {s}\n", .{v});
            if (opts.files == 0) return fail("--files must be at least 1\n", .{});
        } else if (std.mem.eql(u8, arg, "--parallel")) {
            const v = try nextArg(args, &i);
            opts.parallel = std.fmt.parseInt(usize, v, 10) catch return fail("invalid --parallel: {s}\n", .{v});
            if (opts.parallel == 0) return fail("--parallel must be at least 1\n", .{});
        } else if (std.mem.eql(u8, arg, "--dir")) {
            opts.dir = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--keep")) {
            opts.keep = true;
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

fn fail(comptime fmt: []const u8, fargs: anytype) error{Usage} {
    std.debug.print(fmt, fargs);
    return error.Usage;
}
