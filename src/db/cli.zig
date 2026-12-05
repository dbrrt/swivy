//! `swivy db update|status|verify|gc|rollback|keygen|pack` — the CLI surface
//! over `update.zig` (build/refresh), `mirror.zig` (spec 008: prebuilt
//! generations from a signed mirror, `update --mirror`, `pack`, `keygen`),
//! `publish.zig` (gc/rollback/locking) and `manifest.zig`/`current.zig`
//! (status/verify) — spec 004 T026, FR-009, FR-016. `main.zig` dispatches `swivy db <subcommand> [args...]` straight to
//! `run` below; every subcommand resolves its own `--db-dir` (default
//! `resolveDbDir`'s `$XDG_CACHE_HOME/swivy/db`, spec.md's Assumptions) rather
//! than `main.zig` parsing one shared flag, so this file stays a
//! self-contained, independently testable CLI module — the same shape
//! `main.zig`'s own `scan` argument parsing already has.
//!
//! Exit codes (FR-016, and this file's own choices for the subcommands
//! FR-016 doesn't cover): `update` is 0 when every ecosystem is fresh or
//! unchanged, 1 when any was carried forward after a failure, 75 when
//! another update holds `UPDATE.lock` (`--wait` blocks instead of failing
//! immediately). `update --mirror` is 0 when the mirror's generation was
//! installed (or already current), 1 when anything about the mirror fails
//! verification (nothing is published then), 75 for the lock as above.
//! `status`/`verify` are 0 when the database is present,
//! fresh (`status`) or byte-clean (`verify`), 1 otherwise — including "no
//! database at all", which is a reportable, non-zero-exit condition for a
//! health-check-style command rather than a hard error. `gc`/`rollback`
//! are 0 on success; a missing database is a no-op (0) for `gc` (nothing
//! to reclaim) and a real error for `rollback` (nothing to roll back to).

const std = @import("std");
const Io = std.Io;
const format = @import("format.zig");
const current_mod = @import("current.zig");
const manifest_mod = @import("manifest.zig");
const publish = @import("publish.zig");
const update = @import("update.zig");
const mirror = @import("mirror.zig");
const fetch = @import("fetch.zig");
const names_mod = @import("names.zig");
const trivydb_sidecar = @import("trivydb/sidecar.zig");

pub const usage =
    \\usage: swivy db update   [--db-dir <dir>] [--ecosystems <a,b,c>] [--base-url <url>]
    \\                          [--source osv|trivy-db|both]
    \\                          [--parallel <n>] [--shard-bytes <n>] [--gc-grace <seconds>]
    \\                          [--wait[=<seconds>]] [--timings]
    \\       swivy db update   --mirror <url|dir> [--mirror-key <hex> | --insecure-mirror]
    \\                          [--db-dir <dir>] [--parallel <n>] [--gc-grace <seconds>]
    \\                          [--wait[=<seconds>]] [--allow-mirror-rollback]
    \\                                                     (SWIVY_MIRROR_KEY is --mirror-key's fallback)
    \\       swivy db status   [--db-dir <dir>] [--db-max-age <seconds>] [--ecosystems]
    \\       swivy db verify   [--db-dir <dir>]
    \\       swivy db gc       [--db-dir <dir>] [--gc-grace <seconds>]
    \\       swivy db rollback [--db-dir <dir>]
    \\       swivy db keygen   --out <secret-key-file>
    \\       swivy db pack     --out <mirror-dir> --sign <secret-key-file> [--db-dir <dir>]
    \\
;

/// The default database location (spec.md's Assumptions):
/// `$XDG_CACHE_HOME/swivy/db`, falling back to `$HOME/.cache/swivy/db` — the
/// exact convention `layercache.resolveLayersDir` already established for
/// the layer-metadata cache, mirrored here so `--db-dir`'s absence behaves
/// identically to `--no-cache`'s absence.
pub fn resolveDbDir(arena: std.mem.Allocator, environ_map: *const std.process.Environ.Map) ![]const u8 {
    if (environ_map.get("XDG_CACHE_HOME")) |xdg| {
        if (xdg.len > 0) return std.fs.path.join(arena, &.{ xdg, "swivy", "db" });
    }
    const home = environ_map.get("HOME") orelse return error.NoHomeDir;
    return std.fs.path.join(arena, &.{ home, ".cache", "swivy", "db" });
}

/// Default freshness threshold (FR-010's `--db-max-age`), shared by `scan`
/// (`scanner.Options.db_max_age_ns`) and `db status`'s own freshness check.
pub const default_max_age_ns: u64 = 7 * std.time.ns_per_day;

/// Base ecosystems `db update` fetches when `--ecosystems` isn't given:
/// every ecosystem string `types.Ecosystem.osvName()` can produce today
/// (design.md §13 Q4's "default ecosystem scope" open question, resolved
/// here as "everything swivy can already inventory" now that wave 5 landed
/// every language-ecosystem analyzer this list needs).
pub const default_ecosystems = [_][]const u8{
    "Alpine", "Debian", "Red Hat", "npm", "PyPI", "Maven", "RubyGems", "Go", "crates.io",
};

/// Runs `swivy db <subcommand> [args...]`. `args` is the whole process
/// argument vector (`args[0]` the program name, `args[1] == "db"`,
/// `args[2]` the subcommand, `args[3..]` its own flags) — the same
/// convention `main.zig`'s `scan` argument loop uses. Returns the process
/// exit code; a usage/argument error is `error.Usage` after printing a
/// message on stderr, exactly like `main.zig`'s own `fail`, so `main.zig`
/// can `try` this call without any extra handling.
pub fn run(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    if (args.len < 3) return fail(usage, .{});
    const sub = args[2];
    const rest = args[3..];
    if (std.mem.eql(u8, sub, "update")) return runUpdate(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "status")) return runStatus(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "verify")) return runVerify(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "gc")) return runGc(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "rollback")) return runRollback(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "keygen")) return runKeygen(arena, io, rest, environ_map, stdout);
    if (std.mem.eql(u8, sub, "pack")) return runPack(arena, io, rest, environ_map, stdout);
    return fail("unknown db subcommand: {s}\n{s}", .{ sub, usage });
}

fn fail(comptime fmt: []const u8, fmt_args: anytype) error{Usage} {
    std.debug.print(fmt, fmt_args);
    return error.Usage;
}

fn nextArg(args: []const [:0]const u8, i: *usize) ![]const u8 {
    i.* += 1;
    if (i.* >= args.len) return fail("missing value for {s}\n", .{args[i.* - 1]});
    return args[i.*];
}

/// Splits a comma-separated flag value into an arena-owned slice of
/// non-empty entries, in argument order (mirrors `main.zig`'s
/// `splitList`, kept as its own small copy the way this codebase's other
/// per-file argument helpers already are — see `update.zig`'s `ecoSlug`
/// versus `reader.zig`'s `slugAlloc` for the established precedent).
fn splitCsv(arena: std.mem.Allocator, value: []const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, value, ',');
    while (it.next()) |tok| {
        if (tok.len == 0) continue;
        try list.append(arena, tok);
    }
    return list.toOwnedSlice(arena);
}

fn openOrCreateDbDir(io: Io, path: []const u8) !Io.Dir {
    return Io.Dir.cwd().createDirPathOpen(io, path, .{ .open_options = .{ .iterate = true } });
}

/// Every gen-directory read in this file needs 8-byte alignment before
/// `manifest_mod.parse`'s bounds/alignment-checked accessors touch it — a
/// generic allocator has no reason to over-align a plain `[]u8` request
/// (see `publish.zig`'s `readManifestBytes` doc comment for the full
/// story of the real bug this once caused).
fn readManifestBytes(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, generation: u64) ![]align(@alignOf(format.ManifestHeader)) u8 {
    var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&name_buf, generation);
    var gen_dir = try db_dir.openDir(io, gen_name, .{});
    defer gen_dir.close(io);
    return gen_dir.readFileAllocOptions(io, "MANIFEST.swivym", gpa, .unlimited, .of(format.ManifestHeader), null);
}

fn ecoSlug(buf: []u8, name: []const u8) []const u8 {
    for (name, 0..) |c, i| {
        buf[i] = switch (c) {
            ' ', ':', '/' => '_',
            else => c,
        };
    }
    return buf[0..name.len];
}

// ---------------------------------------------------------------------
// `swivy db update`
// ---------------------------------------------------------------------

fn runUpdate(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;
    var ecosystems: []const []const u8 = &default_ecosystems;
    var source: update.Source = .osv;
    var base_url: []const u8 = fetch.default_base_url;
    var parallel: u32 = 4;
    var shard_bytes: u64 = 16 * 1024 * 1024;
    var gc_grace_ns: u64 = 10 * std.time.ns_per_min;
    var timings = false;
    var wait = false;
    var wait_deadline: ?Io.Timestamp = null;
    var mirror_source: ?[]const u8 = null;
    var mirror_key_hex: ?[]const u8 = null;
    var insecure_mirror = false;
    var allow_mirror_rollback = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--mirror")) {
            mirror_source = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--mirror-key")) {
            mirror_key_hex = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--insecure-mirror")) {
            insecure_mirror = true;
        } else if (std.mem.eql(u8, arg, "--allow-mirror-rollback")) {
            allow_mirror_rollback = true;
        } else if (std.mem.eql(u8, arg, "--ecosystems")) {
            ecosystems = try splitCsv(arena, try nextArg(args, &i));
        } else if (std.mem.eql(u8, arg, "--source")) {
            const val = try nextArg(args, &i);
            source = if (std.mem.eql(u8, val, "osv"))
                .osv
            else if (std.mem.eql(u8, val, "trivy-db"))
                .trivy_db
            else if (std.mem.eql(u8, val, "both"))
                .both
            else
                return fail("invalid --source value (want osv|trivy-db|both): {s}\n", .{val});
        } else if (std.mem.eql(u8, arg, "--base-url")) {
            base_url = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--parallel")) {
            parallel = std.fmt.parseInt(u32, try nextArg(args, &i), 10) catch return fail("invalid --parallel value\n", .{});
        } else if (std.mem.eql(u8, arg, "--shard-bytes")) {
            shard_bytes = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --shard-bytes value\n", .{});
        } else if (std.mem.eql(u8, arg, "--gc-grace")) {
            const secs = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --gc-grace value\n", .{});
            gc_grace_ns = secs * std.time.ns_per_s;
        } else if (std.mem.eql(u8, arg, "--timings")) {
            timings = true;
        } else if (std.mem.eql(u8, arg, "--wait")) {
            wait = true;
        } else if (std.mem.startsWith(u8, arg, "--wait=")) {
            wait = true;
            const secs = std.fmt.parseInt(u64, arg["--wait=".len..], 10) catch return fail("invalid --wait value\n", .{});
            wait_deadline = Io.Clock.awake.now(io).addDuration(.fromSeconds(@intCast(secs)));
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = try openOrCreateDbDir(io, dir_path);
    defer db_dir.close(io);

    if (mirror_source) |mirror_src| {
        return runMirrorUpdate(io, environ_map, stdout, db_dir, mirror_src, mirror_key_hex, insecure_mirror, .{
            .parallel = parallel,
            .gc_grace_ns = gc_grace_ns,
            .allow_rollback = allow_mirror_rollback,
        }, wait, wait_deadline);
    }

    const opts: update.Options = .{
        .base_url = base_url,
        .ecosystems = ecosystems,
        .source = source,
        .db_dir_path = dir_path,
        .parallel = parallel,
        .shard_bytes = shard_bytes,
        .gc_grace_ns = gc_grace_ns,
        .timings = timings,
    };

    // Thread-safe allocator for `runUpdate`'s own concurrent task arenas
    // (mirrors `main.zig`'s `gpa` for the scan path).
    const gpa = std.heap.smp_allocator;

    // `--wait` is a CLI-level retry loop around `runUpdate` (its own doc
    // comment: it acquires `UPDATE.lock` itself, non-blocking, and maps
    // `error.AnotherUpdateRunning` to exit 75 when not waiting).
    const poll_interval: Io.Clock.Duration = .{ .raw = .fromMilliseconds(500), .clock = .awake };
    const result: update.Result = while (true) {
        const r = update.runUpdate(gpa, io, db_dir, opts) catch |err| {
            if (err != error.AnotherUpdateRunning) return err;
            if (!wait) return 75;
            if (wait_deadline) |dl| {
                // `Io.Timestamp` has no `.order`/`.compare` method (only
                // `Io.Clock.Timestamp`, a different type, does) — compare
                // the raw nanosecond counts directly.
                if (Io.Clock.awake.now(io).nanoseconds >= dl.nanoseconds) return 75;
            }
            try poll_interval.sleep(io);
            continue;
        };
        break r;
    };

    try stdout.print("generation {d} (previous {d})\n", .{ result.generation, if (result.generation > 0) result.generation - 1 else 0 });
    for (result.outcomes) |o| {
        try stdout.print("  {s:<14} status={s:<28} shards={d:<4} advisories={d}", .{ o.name, @tagName(o.status), o.shard_count, o.advisory_count });
        if (o.err_name) |name| try stdout.print(" error={s}", .{name});
        try stdout.writeByte('\n');
    }
    if (result.timings) |t| {
        try stdout.print(
            "timings: fetch={d}ms partition/shard-build={d}ms publish={d}ms ecosystem_tasks={d} shard_tasks={d}\n",
            .{
                t.fetch_ns / std.time.ns_per_ms,
                (t.partition_ns + t.shard_build_ns) / std.time.ns_per_ms,
                t.publish_ns / std.time.ns_per_ms,
                t.ecosystem_tasks,
                t.shard_tasks,
            },
        );
        // Spec 008 SC-002's counters: how much of the corpus this run
        // actually inflated and how many shards it rebuilt versus
        // hard-linked (the incremental path, `update.Work`).
        const w = result.work;
        try stdout.print(
            "work: zip_entries={d} entries_inflated={d} shards_rebuilt={d} shards_linked={d} shards_scanned={d} incremental_ecosystems={d}\n",
            .{ w.zip_entries, w.entries_inflated, w.shards_rebuilt, w.shards_linked, w.shards_scanned, w.incremental_ecosystems },
        );
    }
    try stdout.flush();
    return if (result.any_failed) 1 else 0;
}

// ---------------------------------------------------------------------
// `swivy db update --mirror` (spec 008 US1/US4)
// ---------------------------------------------------------------------

/// Resolves the mirror public key: `--mirror-key`, then `SWIVY_MIRROR_KEY`,
/// then the built-in default (spec 008 FR-003). `null` when none is
/// configured; the caller decides whether `--insecure-mirror` allows that.
fn resolveMirrorKey(flag: ?[]const u8, environ_map: *const std.process.Environ.Map) !?std.crypto.sign.Ed25519.PublicKey {
    const hex = flag orelse blk: {
        if (environ_map.get("SWIVY_MIRROR_KEY")) |v| {
            if (v.len > 0) break :blk v;
        }
        break :blk mirror.default_public_key_hex orelse return null;
    };
    return mirror.parsePublicKeyHex(hex) catch return fail("invalid mirror public key (expected 64 hex characters): {s}\n", .{hex});
}

fn runMirrorUpdate(
    io: Io,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
    db_dir: Io.Dir,
    source: []const u8,
    key_hex: ?[]const u8,
    insecure: bool,
    opts_in: mirror.InstallOptions,
    wait: bool,
    wait_deadline: ?Io.Timestamp,
) !u8 {
    const public_key = try resolveMirrorKey(key_hex, environ_map);
    if (public_key == null and !insecure) {
        return fail("--mirror needs a public key: pass --mirror-key <hex>, set SWIVY_MIRROR_KEY, or (unverified!) --insecure-mirror\n", .{});
    }
    var opts = opts_in;
    opts.insecure = insecure;

    const gpa = std.heap.smp_allocator;
    const poll_interval: Io.Clock.Duration = .{ .raw = .fromMilliseconds(500), .clock = .awake };
    const result: mirror.InstallResult = while (true) {
        const r = mirror.install(gpa, io, source, db_dir, public_key, opts) catch |err| switch (err) {
            error.AnotherUpdateRunning => {
                if (!wait) return 75;
                if (wait_deadline) |dl| {
                    if (Io.Clock.awake.now(io).nanoseconds >= dl.nanoseconds) return 75;
                }
                try poll_interval.sleep(io);
                continue;
            },
            error.MirrorUnreachable, error.MirrorFileMissing, error.MirrorFileTooLarge, error.IndexCorrupt => {
                std.debug.print("mirror {s} is unreachable or incomplete ({t}); nothing was published\n", .{ source, err });
                return 1;
            },
            error.NoCompatibleGeneration => {
                std.debug.print("mirror {s} lists no generation this swivy can read (database format major {d}); upgrade swivy or use `swivy db update` without --mirror\n", .{ source, format.format_major });
                return 1;
            },
            error.SignatureInvalid, error.ManifestMismatch, error.ShardMismatch, error.IncompatibleEncoding => {
                std.debug.print("mirror {s} rejected: {t}; nothing was published\n", .{ source, err });
                return 1;
            },
            error.MirrorRollbackRejected => {
                std.debug.print("mirror {s} offers a generation older than the last one ever installed from it; refusing (pass --allow-mirror-rollback to force)\n", .{source});
                return 1;
            },
            else => |e| return e,
        };
        break r;
    };

    if (result.skipped_newer_major) |seq| {
        try stdout.print("note: mirror generation {d} needs a newer swivy (format major > {d}) and was skipped\n", .{ seq, format.format_major });
    }
    switch (result.status) {
        .already_current => try stdout.print("generation {d} is already the mirror's newest (mirror generation {d}); nothing to do\n", .{ result.generation, result.mirror_generation }),
        .installed => try stdout.print(
            "generation {d} installed from {s} (mirror generation {d}): {d} shards, {d} downloaded ({d} bytes), {d} reused from the previous generation{s}\n",
            .{
                result.generation,        source,                  result.mirror_generation, result.shards_total,
                result.shards_downloaded, result.bytes_downloaded, result.shards_linked,     if (public_key == null) " [UNVERIFIED: --insecure-mirror]" else "",
            },
        ),
    }
    try stdout.flush();
    return 0;
}

// ---------------------------------------------------------------------
// `swivy db keygen` / `swivy db pack` (spec 008 US2)
// ---------------------------------------------------------------------

fn runKeygen(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    _ = arena;
    _ = environ_map;
    var out_path: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--out")) {
            out_path = try nextArg(args, &i);
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }
    const path = out_path orelse return fail("db keygen: --out <file> is required\n", .{});

    const key_pair = std.crypto.sign.Ed25519.KeyPair.generate(io);
    const encoded = mirror.encodeSecretKeyFile(key_pair);
    // Never overwrite a key file; the secret is only ever readable by its owner.
    const file = Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
        error.PathAlreadyExists => return fail("db keygen: {s} already exists; refusing to overwrite a key file\n", .{path}),
        else => |e| return e,
    };
    defer file.close(io);
    try file.writePositionalAll(io, &encoded, 0);
    try file.sync(io);

    try stdout.print("secret key written to {s}\npublic key: {s}\n", .{ path, &mirror.publicKeyHex(key_pair.public_key) });
    try stdout.flush();
    return 0;
}

fn loadSecretKey(arena: std.mem.Allocator, io: Io, path: []const u8) !std.crypto.sign.Ed25519.KeyPair {
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(4096)) catch |err| switch (err) {
        error.FileNotFound => return fail("db pack: secret key file {s} not found\n", .{path}),
        else => |e| return e,
    };
    return mirror.decodeSecretKeyFile(bytes) catch return fail("db pack: {s} is not a `swivy db keygen` key file\n", .{path});
}

fn runPack(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var key_path: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--out")) {
            out_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--sign")) {
            key_path = try nextArg(args, &i);
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }
    const out = out_path orelse return fail("db pack: --out <dir> is required\n", .{});
    const key_pair = try loadSecretKey(arena, io, key_path orelse return fail("db pack: --sign <secret-key-file> is required\n", .{}));

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return noDatabase(stdout, dir_path),
        else => |e| return e,
    };
    defer db_dir.close(io);
    var out_dir = try Io.Dir.cwd().createDirPathOpen(io, out, .{ .open_options = .{ .iterate = true } });
    defer out_dir.close(io);

    const result = mirror.pack(std.heap.smp_allocator, io, db_dir, out_dir, key_pair) catch |err| switch (err) {
        error.NoDatabase => return noDatabase(stdout, dir_path),
        error.CorruptShard, error.CorruptDb => {
            std.debug.print("db pack: the current generation at {s} fails verification; run `swivy db verify`\n", .{dir_path});
            return 1;
        },
        else => |e| return e,
    };
    try stdout.print(
        "packed generation {d} into {s}: {d} shards ({d} written, {d} already present), {d} bytes, public key {s}\n",
        .{ result.generation, out, result.shard_count, result.shards_written, result.shards_present, result.total_bytes, &mirror.publicKeyHex(key_pair.public_key) },
    );
    try stdout.flush();
    return 0;
}

// ---------------------------------------------------------------------
// `swivy db status`
// ---------------------------------------------------------------------

fn runStatus(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;
    var max_age_ns: u64 = default_max_age_ns;
    var show_ecosystems = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--db-max-age")) {
            const secs = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --db-max-age value\n", .{});
            max_age_ns = secs * std.time.ns_per_s;
        } else if (std.mem.eql(u8, arg, "--ecosystems")) {
            show_ecosystems = true;
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return noDatabase(stdout, dir_path),
        else => |e| return e,
    };
    defer db_dir.close(io);

    const current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => return noDatabase(stdout, dir_path),
        error.CorruptDb => {
            try stdout.print("CURRENT is corrupt at {s} - try `swivy db rollback`, or rebuild with `swivy db update`\n", .{dir_path});
            try stdout.flush();
            return 1;
        },
        else => |e| return e,
    };

    const bytes = try readManifestBytes(arena, io, db_dir, current.generation);
    const m = manifest_mod.parse(bytes) catch {
        try stdout.print("MANIFEST.swivym for generation {d} is corrupt - try `swivy db rollback`\n", .{current.generation});
        try stdout.flush();
        return 1;
    };

    const now_ns: u64 = @intCast(Io.Clock.real.now(io).nanoseconds);
    const age_ns = now_ns -| m.header.built_unix_ns;
    const fresh = age_ns <= max_age_ns;

    var age_buf: [32]u8 = undefined;
    var built_buf: [iso8601_len]u8 = undefined;
    try stdout.print("generation:  {d}\n", .{m.header.generation});
    try stdout.print("previous:    {d}\n", .{m.header.previous_generation});
    // `built:` is the absolute counterpart of the relative `age:` line
    // (spec 007 FR-003): a parity/benchmark report that records the
    // snapshot this database represents needs a date that still means
    // the same thing tomorrow.
    try stdout.print("built:       {s}\n", .{formatIso8601(&built_buf, m.header.built_unix_ns / std.time.ns_per_s)});
    try stdout.print("age:         {s} ago{s}\n", .{ formatAge(&age_buf, age_ns), if (fresh) "" else " (STALE)" });
    // Provenance (spec 008 FR-006): a mirror install leaves a `SOURCE`
    // sidecar beside its manifest; a local build has none.
    {
        var gen_name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gen_name_buf, current.generation), .{});
        defer gen_dir.close(io);
        if (try mirror.readSource(arena, io, gen_dir)) |src| {
            try stdout.print("source:      mirror {s} (mirror generation {d}, key {s})\n", .{ src.mirror, src.mirror_generation, src.key_id });
        } else {
            try stdout.print("source:      local build\n", .{});
        }
    }
    try stdout.print("ecosystems:\n", .{});
    // spec 013 US2/T017: per-source advisory totals, additive to the
    // per-base-ecosystem listing below, not a replacement for it — every
    // base ecosystem trivy-db ingests is grouped under one synthetic base
    // named `update.trivy_db_base_name` (`update.zig`'s own doc comment on
    // that constant explains why one aggregate base rather than one per
    // real distro/language bucket), so summing `advisory_count` over base
    // rows with that exact name gives the trivy-db total and everything
    // else gives the osv total — this is exact, not an approximation,
    // because `--source both` never routes a base ecosystem under both
    // names at once (FR-004/FR-005: trivy-db and OSV.dev records converge
    // on the same `AdvisoryRow` shape but never the same base row).
    var osv_advisories: u64 = 0;
    var trivy_db_advisories: u64 = 0;
    for (m.base_ecos) |row| {
        const name = try m.name(row.name_off);
        const status_name: []const u8 = if (format.baseEcoStatusOf(row.status)) |s| @tagName(s) else |_| "unknown";
        // `upstream=` is OSV.dev's `Last-Modified` for this ecosystem's
        // `all.zip` (the actual advisory snapshot date, which can be older
        // than `built:`), or `-` when the server sent none.
        var upstream_buf: [iso8601_len]u8 = undefined;
        const upstream: []const u8 = if (row.upstream_last_modified_unix > 0) formatIso8601(&upstream_buf, row.upstream_last_modified_unix) else "-";
        try stdout.print(
            "  {s:<14} status={s:<28} shards={d:<4} advisories={d:<6} packages={d:<7} ranges={d:<7} dropped_git_ranges={d:<4} raw_fallback_rows={d:<6} upstream={s}\n",
            .{ name, status_name, row.shard_count, row.advisory_count, row.package_count, row.range_count, row.dropped_git_ranges, row.raw_fallback_rows, upstream },
        );
        if (std.mem.eql(u8, name, update.trivy_db_base_name)) {
            trivy_db_advisories += row.advisory_count;
        } else {
            osv_advisories += row.advisory_count;
        }
    }
    try stdout.print("advisories:  osv={d} trivy_db={d}\n", .{ osv_advisories, trivy_db_advisories });
    // spec 013 US3/T019: trivy-db's own `metadata.json` freshness fields,
    // from the `TRIVYDB` sidecar (`trivydb/sidecar.zig`) — absent entirely
    // (contracts/cli.md) when the current generation has no trivy-db-
    // sourced data, exactly like `source:` above is "local build" rather
    // than a placeholder when there is no `SOURCE` sidecar.
    {
        var gen_name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gen_name_buf, current.generation), .{});
        defer gen_dir.close(io);
        if (try trivydb_sidecar.read(arena, io, gen_dir)) |td| {
            try stdout.print("trivy_db:\n", .{});
            try stdout.print("  version:      {d}\n", .{td.version});
            try stdout.print("  updated_at:   {s}\n", .{td.updated_at});
            try stdout.print("  next_update:  {s}\n", .{td.next_update});
        }
    }
    if (show_ecosystems) {
        try stdout.print("exact ecosystems:\n", .{});
        for (m.ecos) |eco| {
            const name = try m.name(eco.name_off);
            try stdout.print("  {s} (advisories={d})\n", .{ name, eco.advisory_count });
        }
    }
    try stdout.flush();
    return if (fresh) 0 else 1;
}

fn noDatabase(stdout: *Io.Writer, dir_path: []const u8) !u8 {
    try stdout.print("no database at {s} - run `swivy db update`\n", .{dir_path});
    try stdout.flush();
    return 1;
}

/// `"YYYY-MM-DDTHH:MM:SSZ"` is exactly 20 bytes.
const iso8601_len = 20;

/// Renders a Unix timestamp (seconds, UTC) as ISO-8601
/// `YYYY-MM-DDTHH:MM:SSZ` for `db status`'s `built:`/`upstream=` fields.
/// The same epoch-seconds breakdown `main.zig`'s `nowIso8601` uses for
/// CycloneDX; duplicated here because that helper lives in the executable
/// module (and formats "now"), while this one lives in the library and
/// formats a stored instant.
fn formatIso8601(buf: *[iso8601_len]u8, unix_secs: u64) []const u8 {
    const epoch_secs: std.time.epoch.EpochSeconds = .{ .secs = unix_secs };
    const year_day = epoch_secs.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_secs = epoch_secs.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        day_secs.getHoursIntoDay(),
        day_secs.getMinutesIntoHour(),
        day_secs.getSecondsIntoMinute(),
    }) catch unreachable;
}

test "formatIso8601: epoch, a leap day, and a late-2026 instant" {
    var buf: [iso8601_len]u8 = undefined;
    try std.testing.expectEqualStrings("1970-01-01T00:00:00Z", formatIso8601(&buf, 0));
    try std.testing.expectEqualStrings("2024-02-29T23:59:59Z", formatIso8601(&buf, 1709251199));
    try std.testing.expectEqualStrings("2026-09-25T11:27:01Z", formatIso8601(&buf, 1790335621));
}

/// Renders `ns` as a compact "‹n›d‹n›h" / "‹n›h‹n›m" / "‹n›m" / "‹n›s"
/// duration, coarsest non-zero unit first plus the next-finer one — just
/// enough precision for a human glancing at `db status`, not a general
/// duration formatter.
fn formatAge(buf: []u8, ns: u64) []const u8 {
    const secs = ns / std.time.ns_per_s;
    const days = secs / 86400;
    const hours = (secs % 86400) / 3600;
    const mins = (secs % 3600) / 60;
    const out = if (days > 0)
        std.fmt.bufPrint(buf, "{d}d{d}h", .{ days, hours })
    else if (hours > 0)
        std.fmt.bufPrint(buf, "{d}h{d}m", .{ hours, mins })
    else if (mins > 0)
        std.fmt.bufPrint(buf, "{d}m", .{mins})
    else
        std.fmt.bufPrint(buf, "{d}s", .{secs});
    return out catch "?";
}

// ---------------------------------------------------------------------
// `swivy db verify`
// ---------------------------------------------------------------------

fn runVerify(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return noDatabase(stdout, dir_path),
        else => |e| return e,
    };
    defer db_dir.close(io);

    const current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => return noDatabase(stdout, dir_path),
        error.CorruptDb => {
            try stdout.print("CURRENT is corrupt at {s}\n", .{dir_path});
            try stdout.flush();
            return 1;
        },
        else => |e| return e,
    };

    var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&name_buf, current.generation);
    var gen_dir = try db_dir.openDir(io, gen_name, .{});
    defer gen_dir.close(io);

    const bytes = gen_dir.readFileAllocOptions(io, "MANIFEST.swivym", arena, .unlimited, .of(format.ManifestHeader), null) catch {
        try stdout.print("MANIFEST.swivym for generation {d} is unreadable\n", .{current.generation});
        try stdout.flush();
        return 1;
    };
    // `CURRENT`'s own binding: length and whole-file BLAKE3 (design.md
    // §5.1 step 3), independent of the manifest's own trailer check below.
    if (bytes.len != current.manifest_len or !format.verifyBlake3(bytes, current.manifest_blake3)) {
        try stdout.print("MANIFEST.swivym for generation {d} does not match CURRENT's recorded length/BLAKE3\n", .{current.generation});
        try stdout.flush();
        return 1;
    }
    // `manifest_mod.parse` itself recomputes `header_crc32c` and the
    // trailing whole-body BLAKE3 (its own doc comment) — every call is a
    // real verification, not a cached/lazy one.
    const m = manifest_mod.parse(bytes) catch {
        try stdout.print("MANIFEST.swivym for generation {d} is corrupt\n", .{current.generation});
        try stdout.flush();
        return 1;
    };

    var checked: usize = 0;
    var bad: usize = 0;
    for (m.shards) |row| {
        checked += 1;
        var base_name: []const u8 = "?";
        for (m.base_ecos) |b| {
            if (b.base_eco_id == row.base_eco_id) {
                base_name = m.name(b.name_off) catch "?";
                break;
            }
        }
        const ok = verifyShard(arena, io, gen_dir, base_name, row) catch false;
        if (!ok) {
            bad += 1;
            try stdout.print("CORRUPT shard {s}/s{d:0>3}.swivys\n", .{ base_name, row.shard_index });
        }
    }
    try stdout.print("generation {d}: {d} shard(s) checked, {d} corrupt\n", .{ current.generation, checked, bad });
    try stdout.flush();
    return if (bad == 0) 0 else 1;
}

/// Recomputes every hash/CRC a normal `reader.zig` open trusts without
/// rehashing (design.md §5.1 step 4's "no rehash" note on `body_blake3`)
/// or checks only lazily on touch (`match.zig`'s `verifyPage`): the header
/// CRC, the body BLAKE3 over the *whole* body, the PAGE_CRC section's own
/// CRC, and every individual page's CRC-32C against its PAGE_CRC entry —
/// FR-009's "`swivy db verify` recomputes every body hash and page CRC".
fn verifyShard(arena: std.mem.Allocator, io: Io, gen_dir: Io.Dir, base_name: []const u8, row: format.ShardRow) !bool {
    if (base_name.len > names_mod.max_name_len) return false;
    var slug_buf: [names_mod.max_name_len]u8 = undefined;
    const slug = ecoSlug(slug_buf[0..base_name.len], base_name);
    var eco_dir = gen_dir.openDir(io, slug, .{}) catch return false;
    defer eco_dir.close(io);

    var file_buf: [16]u8 = undefined;
    const file_name = std.fmt.bufPrint(&file_buf, "s{d:0>3}.swivys", .{row.shard_index}) catch return false;
    const bytes = eco_dir.readFileAllocOptions(io, file_name, arena, .unlimited, .of(format.ShardHeader), null) catch return false;

    if (bytes.len < @sizeOf(format.ShardHeader)) return false;
    const header = std.mem.bytesToValue(format.ShardHeader, bytes[0..@sizeOf(format.ShardHeader)]);
    if (!std.mem.eql(u8, header.magic[0..3], "Z2S") or header.magic[3] != format.format_major) return false;
    if (header.header_len != @sizeOf(format.ShardHeader)) return false;
    if (header.byte_order != format.byte_order_marker) return false;
    if (!format.verifyCrc32c(bytes[0..160], header.header_crc32c)) return false;
    if (header.base_eco_id != row.base_eco_id or header.shard_index != row.shard_index) return false;
    if (header.file_len != bytes.len or header.file_len != row.file_len) return false;
    if (header.built_generation != row.built_generation) return false;
    if (!std.mem.eql(u8, &header.body_blake3, &row.body_blake3)) return false;
    if (header.page_crc_crc32c != row.page_crc_crc32c) return false;

    // The real rehash: recompute BLAKE3 over the whole body and compare —
    // unlike `reader.zig`'s open path, which only compares the header's
    // and the manifest row's *stored* copies of this hash to each other.
    if (!format.verifyBlake3(bytes[format.shard_body_off..], header.body_blake3)) return false;

    const section_table = std.mem.bytesToValue(
        [format.shard_section_count]format.SectionEntry,
        bytes[format.shard_section_table_off..][0 .. format.shard_section_count * @sizeOf(format.SectionEntry)],
    );
    const pc_entry = section_table[@intFromEnum(format.Section.page_crc)];
    const pc_off = std.math.cast(usize, pc_entry.off) orelse return false;
    const pc_len = std.math.cast(usize, pc_entry.len) orelse return false;
    if (pc_off > bytes.len or pc_len > bytes.len - pc_off) return false;
    const page_crc_bytes = bytes[pc_off .. pc_off + pc_len];
    if (!format.verifyCrc32c(page_crc_bytes, header.page_crc_crc32c)) return false;

    var p: u32 = 0;
    while (p < header.page_count) : (p += 1) {
        const start = format.shard_body_off + @as(u64, p) * format.shard_page_size;
        const end = start + format.shard_page_size;
        if (end > bytes.len) return false;
        const want_off = pc_off + @as(usize, p) * 4;
        if (want_off + 4 > bytes.len) return false;
        const want = std.mem.readInt(u32, bytes[want_off..][0..4], .little);
        const got = format.crc32c(bytes[@intCast(start)..@intCast(end)]);
        if (got != want) return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// `swivy db gc` / `swivy db rollback`
// ---------------------------------------------------------------------

fn runGc(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;
    var grace_ns: u64 = 10 * std.time.ns_per_min;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--gc-grace")) {
            const secs = std.fmt.parseInt(u64, try nextArg(args, &i), 10) catch return fail("invalid --gc-grace value\n", .{});
            grace_ns = secs * std.time.ns_per_s;
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => {
            try stdout.print("no database at {s}: nothing to reclaim\n", .{dir_path});
            try stdout.flush();
            return 0;
        },
        else => |e| return e,
    };
    defer db_dir.close(io);

    try publish.gc(std.heap.smp_allocator, io, db_dir, .{ .grace_ns = grace_ns });
    try stdout.print("gc complete\n", .{});
    try stdout.flush();
    return 0;
}

fn runRollback(
    arena: std.mem.Allocator,
    io: Io,
    args: []const [:0]const u8,
    environ_map: *const std.process.Environ.Map,
    stdout: *Io.Writer,
) !u8 {
    var db_dir_path: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db-dir")) {
            db_dir_path = try nextArg(args, &i);
        } else {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        }
    }

    const dir_path = db_dir_path orelse try resolveDbDir(arena, environ_map);
    var db_dir = Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return noDatabase(stdout, dir_path),
        else => |e| return e,
    };
    defer db_dir.close(io);

    publish.rollback(std.heap.smp_allocator, io, db_dir) catch |err| switch (err) {
        error.NoPreviousGeneration => {
            try stdout.print("no previous generation to roll back to\n", .{});
            try stdout.flush();
            return 1;
        },
        else => |e| return e,
    };
    try stdout.print("rolled back to the previous generation\n", .{});
    try stdout.flush();
    return 0;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const testutil = @import("testutil.zig");

fn testEnviron(pairs: []const [2][]const u8) !std.process.Environ.Map {
    var map: std.process.Environ.Map = .init(testing.allocator);
    for (pairs) |p| try map.put(p[0], p[1]);
    return map;
}

// --- `run(["db","update",...])` against a loopback fixture server ---------
//
// Exercises this file's own argument parsing / exit code / printed output
// for `update`, not just `update.zig`'s `runUpdate` directly (that's what
// `scanner.zig`'s T029 end-to-end tests already cover) — a tiny loopback
// server serving one ecosystem's `all.zip` built from the shared
// `testdata/osv-corpus/` fixtures, duplicated in miniature per this
// codebase's "every file keeps its own small test-only copy" convention
// (see `update.zig`'s own `TestServer`/`buildEcoZip`).

const zipcd = @import("zipcd.zig");

fn buildDebianZipFixture(gpa: std.mem.Allocator, io: Io) ![]u8 {
    const names_ = [_][]const u8{"DSA-1234-1.json"};
    const entries = try gpa.alloc(zipcd.ZipEntrySource, names_.len);
    defer gpa.free(entries);
    defer for (entries) |e| gpa.free(e.data);
    var path_buf: [256]u8 = undefined;
    for (entries, names_) |*e, n| {
        const path = try std.fmt.bufPrint(&path_buf, "testdata/osv-corpus/Debian/{s}", .{n});
        e.* = .{ .name = n, .data = try Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) };
    }
    return zipcd.buildZip(gpa, entries);
}

const UpdateServerSlot = struct { err: ?anyerror = null };

fn serveOneDebianZip(io: Io, server: *Io.net.Server, zip: []const u8, slot: *UpdateServerSlot) void {
    serveOneDebianZipFallible(io, server, zip) catch |err| {
        slot.err = err;
    };
}

fn serveOneDebianZipFallible(io: Io, server: *Io.net.Server, zip: []const u8) !void {
    var stream = try server.accept(io);
    defer stream.close(io);
    var recv_buffer: [8192]u8 = undefined;
    var send_buffer: [8192]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buffer);
    var conn_writer = stream.writer(io, &send_buffer);
    var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);
    var request = try http_server.receiveHead();
    try request.respond(zip, .{ .status = .ok, .extra_headers = &.{.{ .name = "ETag", .value = "\"v1\"" }} });
}

test "run: db update against a loopback fixture server builds a fresh generation (exit 0, printed status)" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const zip = try buildDebianZipFixture(gpa, io);
    defer gpa.free(zip);

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    var base_url_buf: [64]u8 = undefined;
    const base_url = try std.fmt.bufPrintZ(&base_url_buf, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});

    var slot: UpdateServerSlot = .{};
    var group: Io.Group = .init;
    group.concurrent(io, serveOneDebianZip, .{ io, &server, zip, &slot }) catch
        group.async(io, serveOneDebianZip, .{ io, &server, zip, &slot });

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var db_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_path = try std.fmt.bufPrintZ(&db_path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();

    var out_buf: [8192]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    const args = [_][:0]const u8{
        "swivy",    "db",         "update",
        "--db-dir", db_path,      "--ecosystems",
        "Debian",   "--base-url", base_url,
    };
    const code = try run(arena, io, &args, &map, &out);
    try group.await(io);
    server.deinit(io);
    if (slot.err) |err| return err;

    try testing.expectEqual(@as(u8, 0), code);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "generation 1") != null);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "Debian") != null);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "status=fresh") != null);
}

test "resolveDbDir: XDG_CACHE_HOME takes precedence over HOME" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var map = try testEnviron(&.{ .{ "XDG_CACHE_HOME", "/xdg" }, .{ "HOME", "/home/x" } });
    defer map.deinit();
    const dir = try resolveDbDir(arena, &map);
    try testing.expectEqualStrings("/xdg/swivy/db", dir);
}

test "resolveDbDir: falls back to HOME/.cache when XDG_CACHE_HOME is unset" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var map = try testEnviron(&.{.{ "HOME", "/home/x" }});
    defer map.deinit();
    const dir = try resolveDbDir(arena, &map);
    try testing.expectEqualStrings("/home/x/.cache/swivy/db", dir);
}

test "run: db status against a missing database prints a hint and exits 1" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_dir_path = try std.fmt.bufPrintZ(&path_buf, ".zig-cache/tmp/{s}/does-not-exist", .{tmp.sub_path});

    var out_buf: [4096]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);

    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();

    const args = [_][:0]const u8{ "swivy", "db", "status", "--db-dir", db_dir_path };
    const code = try run(arena, io, &args, &map, &out);
    try testing.expectEqual(@as(u8, 1), code);
    try testing.expect(std.mem.indexOf(u8, out.buffered(), "no database") != null);
}

test "run: db update then db status/verify against a real fixture db built via runUpdate" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_dir_path = try std.fmt.bufPrintZ(&path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    var db_dir = try tmp.dir.openDir(io, ".", .{ .iterate = true });
    defer db_dir.close(io);
    _ = try testutil.buildFixtureDb(testing.allocator, io, tmp.dir, .{
        .generation = 1,
        .base_ecos = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
            .packages = &.{.{
                .name = "openssl",
                .runs = &.{.{ .eco_id = 0, .scheme = .dpkg, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }} }},
            }},
            .advisories = &.{.{ .id = "DSA-1111-1" }},
        }},
    });

    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();

    {
        var out_buf: [8192]u8 = undefined;
        var out: Io.Writer = .fixed(&out_buf);
        // The fixture db's `built_unix_ns` is 0 (`testutil`'s default), so
        // a real-world `--db-max-age` would always report it stale; a huge
        // override here isolates this test to the printing/parsing this
        // subcommand is actually responsible for.
        const args = [_][:0]const u8{ "swivy", "db", "status", "--db-dir", db_dir_path, "--db-max-age", "10000000000" };
        const code = try run(arena, io, &args, &map, &out);
        try testing.expectEqual(@as(u8, 0), code);
        try testing.expect(std.mem.indexOf(u8, out.buffered(), "generation:  1") != null);
        // `built_unix_ns == 0` renders as the epoch; the fixture carries
        // no upstream Last-Modified, so `upstream=-`.
        try testing.expect(std.mem.indexOf(u8, out.buffered(), "built:       1970-01-01T00:00:00Z") != null);
        try testing.expect(std.mem.indexOf(u8, out.buffered(), "Debian") != null);
        try testing.expect(std.mem.indexOf(u8, out.buffered(), "upstream=-") != null);
    }
    {
        var out_buf: [8192]u8 = undefined;
        var out: Io.Writer = .fixed(&out_buf);
        const args = [_][:0]const u8{ "swivy", "db", "verify", "--db-dir", db_dir_path };
        const code = try run(arena, io, &args, &map, &out);
        try testing.expectEqual(@as(u8, 0), code);
        try testing.expect(std.mem.indexOf(u8, out.buffered(), "0 corrupt") != null);
    }
}

test "run: unknown db subcommand is error.Usage" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var out_buf: [512]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();

    const args = [_][:0]const u8{ "swivy", "db", "bogus" };
    try testing.expectError(error.Usage, run(arena, io, &args, &map, &out));
}

// --- `db keygen` / `db pack` / `db update --mirror` (spec 008 T007) -------

fn buildMirrorFixtureDb(io: Io, dir: Io.Dir) !void {
    _ = try testutil.buildFixtureDb(testing.allocator, io, dir, .{
        .generation = 1,
        .built_unix_ns = 1_700_000_000 * std.time.ns_per_s,
        .name_norm_version = format.current_name_norm_version,
        .encoders_version = format.current_encoders_version,
        .base_ecos = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
            .packages = &.{.{
                .name = "openssl",
                .runs = &.{.{ .eco_id = 0, .scheme = .dpkg, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }} }},
            }},
            .advisories = &.{.{ .id = "DSA-1111-1" }},
        }},
    });
}

fn runCli(arena: std.mem.Allocator, io: Io, args: []const [:0]const u8, map: *const std.process.Environ.Map, out_buf: []u8) !struct { code: u8, out: []const u8 } {
    var out: Io.Writer = .fixed(out_buf);
    const code = try run(arena, io, args, map, &out);
    return .{ .code = code, .out = out.buffered() };
}

test "run: db keygen, db pack, db update --mirror (flag and SWIVY_MIRROR_KEY), db status source, db verify" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var work_tmp = testing.tmpDir(.{});
    defer work_tmp.cleanup();
    try buildMirrorFixtureDb(io, src_tmp.dir);

    var src_buf: [std.fs.max_path_bytes]u8 = undefined;
    const src_path = try std.fmt.bufPrintZ(&src_buf, ".zig-cache/tmp/{s}", .{src_tmp.sub_path});
    var key_buf: [std.fs.max_path_bytes]u8 = undefined;
    const key_path = try std.fmt.bufPrintZ(&key_buf, ".zig-cache/tmp/{s}/mirror.key", .{work_tmp.sub_path});
    var mirror_buf: [std.fs.max_path_bytes]u8 = undefined;
    const mirror_path = try std.fmt.bufPrintZ(&mirror_buf, ".zig-cache/tmp/{s}/mirror", .{work_tmp.sub_path});
    var dst_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dst_path = try std.fmt.bufPrintZ(&dst_buf, ".zig-cache/tmp/{s}/db", .{work_tmp.sub_path});

    var map: std.process.Environ.Map = .init(testing.allocator);
    defer map.deinit();
    var out_buf: [8192]u8 = undefined;

    // keygen: writes the secret, prints the public key, never overwrites.
    const keygen = try runCli(arena, io, &.{ "swivy", "db", "keygen", "--out", key_path }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), keygen.code);
    const pk_line = std.mem.indexOf(u8, keygen.out, "public key: ") orelse return error.NoPublicKeyPrinted;
    const pk_hex = try arena.dupeZ(u8, std.mem.trimEnd(u8, keygen.out[pk_line + "public key: ".len ..], "\n"));
    try testing.expectEqual(@as(usize, 64), pk_hex.len);
    var scratch_out: Io.Writer = .fixed(&out_buf);
    try testing.expectError(error.Usage, run(arena, io, &.{ "swivy", "db", "keygen", "--out", key_path }, &map, &scratch_out));

    // pack from the fixture db.
    const packed_ = try runCli(arena, io, &.{ "swivy", "db", "pack", "--db-dir", src_path, "--out", mirror_path, "--sign", key_path }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), packed_.code);
    try testing.expect(std.mem.indexOf(u8, packed_.out, "packed generation 1") != null);
    try testing.expect(std.mem.indexOf(u8, packed_.out, "1 shards (1 written, 0 already present)") != null);

    // update --mirror without any key is refused (nothing published).
    try testing.expectError(error.Usage, run(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst_path, "--mirror", mirror_path }, &map, &scratch_out));
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, try std.fmt.allocPrint(arena, "{s}/CURRENT", .{dst_path}), .{}));

    // A wrong key is rejected with exit 1 and nothing published.
    const wrong = try runCli(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst_path, "--mirror", mirror_path, "--mirror-key", "00" ** 32 }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 1), wrong.code);
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, try std.fmt.allocPrint(arena, "{s}/CURRENT", .{dst_path}), .{}));

    // The right key via --mirror-key installs.
    const installed = try runCli(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst_path, "--mirror", mirror_path, "--mirror-key", pk_hex }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), installed.code);
    try testing.expect(std.mem.indexOf(u8, installed.out, "generation 1 installed from") != null);
    try testing.expect(std.mem.indexOf(u8, installed.out, "1 downloaded") != null);

    // status shows the source; verify is clean.
    const status = try runCli(arena, io, &.{ "swivy", "db", "status", "--db-dir", dst_path, "--db-max-age", "10000000000" }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), status.code);
    try testing.expect(std.mem.indexOf(u8, status.out, "source:      mirror ") != null);
    try testing.expect(std.mem.indexOf(u8, status.out, "(mirror generation 1, key ") != null);
    const verify = try runCli(arena, io, &.{ "swivy", "db", "verify", "--db-dir", dst_path }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), verify.code);
    try testing.expect(std.mem.indexOf(u8, verify.out, "1 shard(s) checked, 0 corrupt") != null);
    const src_status = try runCli(arena, io, &.{ "swivy", "db", "status", "--db-dir", src_path, "--db-max-age", "10000000000" }, &map, &out_buf);
    try testing.expect(std.mem.indexOf(u8, src_status.out, "source:      local build") != null);

    // SWIVY_MIRROR_KEY as the fallback; a second install is a no-op.
    try map.put("SWIVY_MIRROR_KEY", pk_hex);
    const again = try runCli(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst_path, "--mirror", mirror_path }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), again.code);
    try testing.expect(std.mem.indexOf(u8, again.out, "already the mirror's newest") != null);

    // --insecure-mirror installs into a fresh db without any key.
    try map.put("SWIVY_MIRROR_KEY", ""); // an empty value counts as unset
    var dst2_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dst2_path = try std.fmt.bufPrintZ(&dst2_buf, ".zig-cache/tmp/{s}/db2", .{work_tmp.sub_path});
    const insecure = try runCli(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst2_path, "--mirror", mirror_path, "--insecure-mirror" }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 0), insecure.code);
    try testing.expect(std.mem.indexOf(u8, insecure.out, "UNVERIFIED") != null);

    // An unreachable mirror is exit 1 with a message, nothing published.
    var dst3_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dst3_path = try std.fmt.bufPrintZ(&dst3_buf, ".zig-cache/tmp/{s}/db3", .{work_tmp.sub_path});
    const unreachable_ = try runCli(arena, io, &.{ "swivy", "db", "update", "--db-dir", dst3_path, "--mirror", "http://127.0.0.1:1/", "--mirror-key", pk_hex }, &map, &out_buf);
    try testing.expectEqual(@as(u8, 1), unreachable_.code);
    try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, try std.fmt.allocPrint(arena, "{s}/CURRENT", .{dst3_path}), .{}));
}
