//! Directory-tree scan target (spec 009 `--fs`/`--repo`): drives the same
//! classifiers `metadatasink.zig` runs against a `zocker.tarwalk.Entry`
//! (the os-release path check, `pkgdb.classify`, and the language chain
//! `metadatasink.classifyLang`/the executable-bit binary-candidate check)
//! against real `Io.Dir` entries instead. This file replaces only the
//! iteration mechanism (a real filesystem walk instead of a tar stream),
//! not the classification logic — the same discipline `metadatasink.zig`
//! itself documents for the tar-vs-`std.tar.Iterator` swap it made.
//!
//! One classifier from that chain is deliberately dropped: whiteout
//! marker detection (`image.classifyWhiteout`, `.wh.*`/`.wh..wh..opq`
//! names). Whiteouts exist to let a higher image layer delete a file a
//! lower layer contributed; a real directory tree has no layers and
//! nothing to un-delete, so a real file that happens to be named
//! `.wh.foo` is just a file named `.wh.foo`, not a deletion marker — this
//! file never calls `image.classifyWhiteout` at all.
//!
//! ## Sharding and merging
//!
//! `walkTree` partitions the root's immediate children round-robin into
//! `min(--parallel, entry count)` buckets ("shards"): with few entries
//! every one is its own shard (a first-level directory, or a lone
//! top-level file); with more entries than `--parallel` wants tasks,
//! several small entries land in the same bucket and are walked
//! sequentially by that bucket's one task — "overflow ... bucketed
//! together" per the plan. Every bucket owns disjoint subtrees by
//! construction (it is a partition of the root's immediate children), so
//! two shards can never contribute the same path — unlike image layers,
//! which can, and need the whiteout/"highest layer wins" merge rules in
//! `scanner.mergeAndScan` to resolve. Each shard still produces a
//! `scanner.LayerSlot` (own arena, own slot — Constitution II), so
//! `mergeAndScan`'s existing merge, which already treats a duplicate path
//! as "last one wins" and is a no-op when no duplicate ever occurs, needs
//! no new logic here: it is simply guaranteed never to see one.
//!
//! ## Symlinks
//!
//! A symlink is never followed into a directory (Edge Cases in spec.md):
//! `walkEntry` always stats a symlink itself first (`follow_symlinks =
//! false`) to recognise it as a symlink without resolving it, then, only
//! for a symlink, stats again with `follow_symlinks = true` to learn what
//! it points at. A symlink resolving to a directory is counted as skipped
//! and never opened as one. A symlink resolving to a regular file *is*
//! followed for classification purposes — `Io.Dir.openFile`'s default
//! `follow_symlinks = true` reads through it exactly like reading through
//! any other symlink to a regular file (e.g. `/usr/bin/python3` ->
//! `python3.11`), so a language-manifest symlink is inventoried under its
//! link path like any other file.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const pkgdb = @import("pkgdb.zig");
const metadatasink = @import("metadatasink.zig");
const lang_dispatch = @import("lang/dispatch.zig");
const scanner = @import("scanner.zig");

/// Mirrors the subset of `scanner.Options`/`metadatasink.MetadataSink` this
/// walk honours (FR-003: `--fs`/`--repo` honour `--scanners`,
/// `--skip-dirs`, `--skip-files`), plus the one option unique to a
/// directory walk: how many shard tasks to spawn.
pub const Options = struct {
    scanners: metadatasink.Scanners = metadatasink.Scanners.initFull(),
    /// Directory prefixes this walk never even opens: unlike
    /// `metadatasink.MetadataSink.skip_dirs` (which only gates language-
    /// manifest classification, never os-release/pkgdb — see that field's
    /// doc comment), a directory walk's `--skip-dirs`/`--skip-files` gate
    /// *every* classifier, os-release and pkgdb included, per this wave's
    /// tasks.md T001: "checking --skip-dirs and --skip-files FIRST
    /// (before any open or stat), then running the os-release path
    /// check, pkgdb.classify, and the language classifier chain". A real
    /// directory tree has no equivalent of "this layer's os-release
    /// happens to sit under a skipped prefix, but another layer's is the
    /// one that counts anyway" — there is exactly one filesystem here, so
    /// excluding a subtree from *everything* it might contain is the only
    /// coherent reading of "never opened".
    skip_dirs: []const []const u8 = &.{},
    skip_files: []const []const u8 = &.{},
    /// Number of concurrent shard tasks (`--parallel`); `0` (default)
    /// picks the CPU count, mirroring `main.zig`'s existing `--parallel`
    /// convention for registry worker concurrency.
    parallel: usize = 0,
};

/// One shard: the first-level entries this task owns (a mix of names,
/// each either a file or a directory to recurse into — see `walkEntry`),
/// all direct children of `parent`, reported with `base_path` as their
/// path prefix (always `""` for a top-level partition — every shard here
/// comes straight from the root's own immediate listing).
pub const WalkShard = struct {
    parent: Io.Dir,
    base_path: []const u8 = "",
    names: []const []const u8,
};

/// Test-only instrumentation (compiles to nothing outside `zig build
/// test`): counts every file this walk actually opens to read content,
/// so a test can prove `--skip-dirs` prevents even opening files under
/// an excluded subtree — not just that the result excludes their
/// packages, which could also happen if the file were opened and its
/// content merely discarded afterward.
var test_opens: if (builtin.is_test) std.atomic.Value(usize) else void =
    if (builtin.is_test) .init(0) else {};

fn noteOpen() void {
    if (builtin.is_test) _ = test_opens.fetchAdd(1, .monotonic);
}

/// Spawns `function` concurrently when the `Io` implementation supports
/// it, falling back to plain async otherwise. A duplicate of
/// `scanner.zig`'s identically-named private helper (that one isn't
/// `pub`, and isn't worth exporting for a two-line function used by
/// exactly one other caller so far).
fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Walks `root_path`, sharded across `options.parallel` concurrent tasks,
/// and returns one `scanner.LayerSlot` per shard — the exact shape
/// `scanner.mergeAndScan` already merges (`slots: []const LayerSlot`), so
/// a caller (`main.zig`'s `--fs`, spec 009 T004; a test, meanwhile) hands
/// this straight to `mergeAndScan` with no adapter in between. Each slot
/// owns its own arena (`slot.arena`, backed by `gpa`); the caller frees
/// them (`slot.arena.deinit()`) after merging, exactly as
/// `scanImageTar`/`scanImageOciLayout` already do for image layers, and
/// frees the returned slice itself (`gpa.free`).
pub fn walkTree(gpa: std.mem.Allocator, io: Io, root_path: []const u8, options: Options) ![]scanner.LayerSlot {
    var root_dir = try Io.Dir.cwd().openDir(io, root_path, .{ .iterate = true });
    defer root_dir.close(io);

    const shards = try partitionShards(gpa, io, root_dir, options);
    defer {
        for (shards) |shard| {
            for (shard.names) |name| gpa.free(name);
            gpa.free(shard.names);
        }
        gpa.free(shards);
    }

    const slots = try gpa.alloc(scanner.LayerSlot, shards.len);
    for (slots) |*slot| slot.* = .{ .arena = .init(gpa) };
    errdefer for (slots) |*slot| slot.arena.deinit();

    var group: Io.Group = .init;
    for (shards, slots, 0..) |shard, *slot, shard_index| {
        spawn(&group, io, walkShardTask, .{ io, shard, shard_index, options, slot });
    }
    try group.await(io);

    for (slots) |*slot| {
        if (slot.err) |err| return err;
    }
    return slots;
}

/// Single top-level listing pass over `root`, then a round-robin
/// partition of the surviving entry names into `min(--parallel, entry
/// count)` shards: with `entry count <= --parallel`, every entry (file or
/// directory alike) lands in its own shard ("every first-level entry is
/// its own shard" / "a single top-level file also becomes its own tiny
/// shard"); with more entries than that, round-robin naturally buckets
/// the overflow into the same fixed number of shards instead of growing
/// task count unboundedly ("overflow ... bucketed together into extra
/// shards so work is roughly balanced" — this file's own version of
/// "roughly": it balances entry *count* per shard, not measured subtree
/// size, since sizing every first-level subtree upfront would cost a
/// full stat pass before any real work starts).
fn partitionShards(gpa: std.mem.Allocator, io: Io, root: Io.Dir, options: Options) ![]WalkShard {
    var names: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }

    var it = root.iterate();
    while (try it.next(io)) |entry| {
        if (isPathSkipped(entry.name, options.skip_dirs, options.skip_files)) continue;
        try names.append(gpa, try gpa.dupe(u8, entry.name));
    }

    if (names.items.len == 0) {
        names.deinit(gpa);
        return &.{};
    }

    const cpu_count = std.Thread.getCpuCount() catch 1;
    const target = if (options.parallel > 0) options.parallel else cpu_count;
    const num_buckets = @min(@max(target, 1), names.items.len);

    var buckets = try gpa.alloc(std.ArrayList([]const u8), num_buckets);
    defer gpa.free(buckets);
    for (buckets) |*b| b.* = .empty;

    for (names.items, 0..) |name, i| {
        try buckets[i % num_buckets].append(gpa, name);
    }
    names.deinit(gpa); // ownership of every name moved into a bucket above.

    const shards = try gpa.alloc(WalkShard, num_buckets);
    for (buckets, shards) |*b, *shard| {
        shard.* = .{ .parent = root, .names = try b.toOwnedSlice(gpa) };
    }
    return shards;
}

/// Concurrent task: walks every entry `shard` owns (its first-level
/// names, recursing into any that are directories), collecting os-
/// release/package-db/language-ecosystem finds into `slot.md`. Writes
/// only to `slot` (Constitution II).
fn walkShardTask(io: Io, shard: WalkShard, shard_index: usize, options: Options, slot: *scanner.LayerSlot) void {
    walkShard(io, shard, shard_index, options, slot) catch |err| {
        slot.err = err;
    };
}

fn walkShard(io: Io, shard: WalkShard, shard_index: usize, options: Options, slot: *scanner.LayerSlot) !void {
    const gpa = slot.arena.allocator();

    // Spec 005 T013's dispatch, reused as-is: a per-shard `Ctx` (this
    // walk's equivalent of `scanner.scanLayer`'s per-layer `lc`) merges
    // npm's lockfile-vs-node_modules preference across every entry this
    // shard sees, then flushes it into `slot.md.lang_packages` once this
    // shard's own walk finishes — see `lang_dispatch.Ctx`'s doc comment.
    var lc: lang_dispatch.Ctx = .{};
    const dispatch = lc.dispatch();

    for (shard.names) |name| {
        try walkEntry(io, shard.parent, name, name, shard_index, options, dispatch, gpa, &slot.md);
    }

    if (dispatch.finish) |finish| try finish(dispatch.ctx, gpa, &slot.md);
}

/// Recurses into every entry of an already-open directory `dir`, whose
/// own path (relative to the walk's root) is `base_path`.
fn walkDirRecursive(
    io: Io,
    dir: Io.Dir,
    base_path: []const u8,
    shard_index: usize,
    options: Options,
    dispatch: metadatasink.LangDispatch,
    gpa: std.mem.Allocator,
    md: *metadatasink.LayerSlot,
) anyerror!void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        const full_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ base_path, entry.name });
        try walkEntry(io, dir, entry.name, full_path, shard_index, options, dispatch, gpa, md);
    }
}

/// Classifies one entry named `name` inside `parent`, whose path relative
/// to the walk's root is `full_path` — the same string every classifier
/// below and every reported finding sees. Mirrors
/// `metadatasink.MetadataSink.onEntry`/`onStreamed`'s decide-from-the-
/// path-first split: `--skip-dirs`/`--skip-files` are checked before any
/// open or stat at all (T001); a directory is then only opened (and
/// recursed into) once it survives that check; a symlink is stat'd twice
/// (see this file's top doc comment) to decide whether it is a directory
/// (skip, never followed) or a regular file (classify like any other).
fn walkEntry(
    io: Io,
    parent: Io.Dir,
    name: []const u8,
    full_path: []const u8,
    shard_index: usize,
    options: Options,
    dispatch: metadatasink.LangDispatch,
    gpa: std.mem.Allocator,
    md: *metadatasink.LayerSlot,
) anyerror!void {
    if (isPathSkipped(full_path, options.skip_dirs, options.skip_files)) return;

    const st = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return, // raced away between listing and stat.
        else => {
            std.log.warn("fswalk: failed to stat \"{s}\": {t}", .{ full_path, err });
            return;
        },
    };

    switch (st.kind) {
        .directory => {
            var sub = try parent.openDir(io, name, .{ .iterate = true });
            defer sub.close(io);
            try walkDirRecursive(io, sub, full_path, shard_index, options, dispatch, gpa, md);
        },
        .sym_link => {
            // Never follow a symlink into a directory (spec.md Edge
            // Cases); a broken link or a loop is tolerated, counted as
            // skipped, not fatal (Constitution IV).
            const resolved = parent.statFile(io, name, .{ .follow_symlinks = true }) catch return;
            if (resolved.kind != .file) return;
            try classifyRegularFile(io, parent, name, full_path, resolved, shard_index, options, dispatch, gpa, md);
        },
        .file => try classifyRegularFile(io, parent, name, full_path, st, shard_index, options, dispatch, gpa, md),
        else => {}, // device/pipe/socket/etc: never classifiable.
    }
}

/// The same three-classifier chain `metadatasink.MetadataSink.onEntry`/
/// `onStreamed` runs (os-release, `pkgdb.classify`, the language chain),
/// minus whiteout detection (this file's top doc comment) — decided from
/// `full_path` alone first, touching `name`'s content (one whole-file
/// read; there is no streaming decompressor here to feed incrementally,
/// unlike a tar entry) only once a classifier actually wants it.
fn classifyRegularFile(
    io: Io,
    parent: Io.Dir,
    name: []const u8,
    full_path: []const u8,
    st: Io.Dir.Stat,
    shard_index: usize,
    options: Options,
    dispatch: metadatasink.LangDispatch,
    gpa: std.mem.Allocator,
    md: *metadatasink.LayerSlot,
) !void {
    if (isWantedOsRelease(full_path, md.os_release_data != null)) {
        if (try readWhole(io, parent, name, full_path, gpa)) |data| md.os_release_data = data;
        return;
    }

    if (pkgdb.classify(full_path)) |kind| {
        if (try readWhole(io, parent, name, full_path, gpa)) |data| {
            try md.dbs.append(gpa, .{
                .kind = kind,
                .path = try gpa.dupe(u8, full_path),
                .data = data,
                .layer_index = shard_index,
            });
        }
        return;
    }

    if (classifyLangWanted(full_path, options)) |kind| {
        if (try readWhole(io, parent, name, full_path, gpa)) |data|
            try dispatchLang(dispatch, gpa, kind, full_path, data, md);
        return;
    }

    if (isBinaryCandidate(st, options)) {
        if (try readWhole(io, parent, name, full_path, gpa)) |data| {
            if (looksLikeElfOrMachO(data)) {
                if (options.scanners.contains(.go)) try dispatchLang(dispatch, gpa, .go_binary, full_path, data, md);
                if (options.scanners.contains(.cargo)) try dispatchLang(dispatch, gpa, .cargo_binary, full_path, data, md);
            }
        }
    }
}

/// Reads the whole content of `name` inside `parent` into `gpa`
/// (`slot.arena`-owned, exactly like a streamed tar entry's buffered
/// content). Tolerates the entry having disappeared or become unreadable
/// between the listing/stat and this read (common on a live, real
/// filesystem in a way it never is for a tar stream already fully
/// buffered on disk) by returning `null` and logging, rather than failing
/// the whole shard over one file (Constitution IV).
fn readWhole(io: Io, parent: Io.Dir, name: []const u8, full_path: []const u8, gpa: std.mem.Allocator) !?[]const u8 {
    noteOpen();
    return parent.readFileAlloc(io, name, gpa, .unlimited) catch |err| switch (err) {
        error.FileNotFound, error.AccessDenied, error.PermissionDenied, error.IsDir => {
            std.log.warn("fswalk: failed to read \"{s}\": {t}", .{ full_path, err });
            return null;
        },
        else => |e| return e,
    };
}

fn dispatchLang(
    dispatch: metadatasink.LangDispatch,
    gpa: std.mem.Allocator,
    kind: metadatasink.LangKind,
    path: []const u8,
    data: []const u8,
    md: *metadatasink.LayerSlot,
) !void {
    const pkgs = try dispatch.call(dispatch.ctx, kind, path, gpa, data);
    try md.lang_packages.appendSlice(gpa, pkgs);
}

/// Same rule `metadatasink.zig`'s private `isWantedOsRelease` applies
/// (not `pub`, so this is a one-line copy, not a new rule): `etc/os-
/// release` always wins; `usr/lib/os-release` only counts while nothing
/// has claimed the slot yet.
fn isWantedOsRelease(path: []const u8, already_have: bool) bool {
    if (std.mem.eql(u8, path, "etc/os-release")) return true;
    if (std.mem.eql(u8, path, "usr/lib/os-release") and !already_have) return true;
    return false;
}

/// `metadatasink.classifyLang`, gated by `--scanners` exactly like
/// `metadatasink.MetadataSink.wantsLang` gates it (`scannerFor` below is
/// a copy of that file's private identically-named helper).
fn classifyLangWanted(path: []const u8, options: Options) ?metadatasink.LangKind {
    const kind = metadatasink.classifyLang(path) orelse return null;
    if (!options.scanners.contains(scannerFor(kind))) return null;
    return kind;
}

fn scannerFor(kind: metadatasink.LangKind) metadatasink.Scanner {
    return switch (kind) {
        .npm_lockfile, .npm_package_json => .npm,
        .pypi_dist_info, .pypi_requirements => .pypi,
        .go_binary => .go,
        .jar => .maven,
        .gemfile_lock, .gemspec => .rubygems,
        .cargo_binary => .cargo,
    };
}

/// A regular file not recognised as a language manifest by path alone is
/// still a Go/Rust binary candidate when it carries an executable
/// permission bit and at least one of the two binary-producing scanners
/// is enabled — the same rule `metadatasink.MetadataSink.wantsLang`
/// applies for a tar entry's `mode`, applied here to `Stat.permissions`.
fn isBinaryCandidate(st: Io.Dir.Stat, options: Options) bool {
    const mode = st.permissions.toMode();
    return mode & 0o111 != 0 and (options.scanners.contains(.go) or options.scanners.contains(.cargo));
}

/// A copy of `metadatasink.MetadataSink`'s private `looksLikeElfOrMachO`
/// (not `pub`): sniffs the leading bytes of a fully-read candidate file
/// for an ELF or Mach-O magic number.
fn looksLikeElfOrMachO(data: []const u8) bool {
    if (data.len < 4) return false;
    if (std.mem.eql(u8, data[0..4], "\x7fELF")) return true;
    const magics = [_][4]u8{
        .{ 0xFE, 0xED, 0xFA, 0xCE }, // Mach-O 32-bit, big-endian
        .{ 0xCE, 0xFA, 0xED, 0xFE }, // Mach-O 32-bit, little-endian
        .{ 0xFE, 0xED, 0xFA, 0xCF }, // Mach-O 64-bit, big-endian
        .{ 0xCF, 0xFA, 0xED, 0xFE }, // Mach-O 64-bit, little-endian
        .{ 0xCA, 0xFE, 0xBA, 0xBE }, // Mach-O universal ("fat") binary, big-endian
        .{ 0xBE, 0xBA, 0xFE, 0xCA }, // Mach-O universal ("fat") binary, little-endian
    };
    for (magics) |m| if (std.mem.eql(u8, data[0..4], &m)) return true;
    return false;
}

/// `--skip-dirs`/`--skip-files` (FR-003), checked from `path` alone
/// before any open or stat — see `Options.skip_dirs`'s doc comment for
/// why this gates every classifier here, unlike
/// `metadatasink.MetadataSink.skip_dirs`/`skip_files`, which only gate
/// language classification. A copy of that file's private
/// `isLangPathSkipped`/`matchesNamedFile` matching rules (not `pub`),
/// applied more broadly here.
fn isPathSkipped(path: []const u8, skip_dirs: []const []const u8, skip_files: []const []const u8) bool {
    for (skip_dirs) |raw_dir| {
        var dir = raw_dir;
        if (std.mem.startsWith(u8, dir, "/")) dir = dir[1..];
        while (std.mem.endsWith(u8, dir, "/")) dir = dir[0 .. dir.len - 1];
        if (dir.len == 0) continue;
        if (std.mem.eql(u8, path, dir)) return true;
        if (std.mem.startsWith(u8, path, dir) and path.len > dir.len and path[dir.len] == '/') return true;
    }
    for (skip_files) |raw_file| {
        const file = if (std.mem.startsWith(u8, raw_file, "/")) raw_file[1..] else raw_file;
        if (file.len == 0) continue;
        if (matchesNamedFile(path, file)) return true;
    }
    return false;
}

/// True when `p` is exactly `name` or ends with `"/" ++ name` — "any
/// depth", matching `metadatasink.zig`'s private identically-named
/// helper.
fn matchesNamedFile(p: []const u8, name: []const u8) bool {
    if (std.mem.eql(u8, p, name)) return true;
    if (p.len > name.len and std.mem.endsWith(u8, p, name) and p[p.len - name.len - 1] == '/') return true;
    return false;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn makeThreadedIo(gpa: std.mem.Allocator) std.Io.Threaded {
    return .init(gpa, .{});
}

fn expectSamePackageSet(gpa: std.mem.Allocator, a: []const @import("types.zig").Package, b: []const @import("types.zig").Package) !void {
    try testing.expectEqual(a.len, b.len);
    const Key = struct { name: []const u8, version: []const u8 };
    var seen: std.ArrayList(Key) = .empty;
    defer seen.deinit(gpa);
    for (a) |pkg| try seen.append(gpa, .{ .name = pkg.name, .version = pkg.version });
    for (b) |pkg| {
        var found = false;
        for (seen.items, 0..) |k, i| {
            if (std.mem.eql(u8, k.name, pkg.name) and std.mem.eql(u8, k.version, pkg.version)) {
                _ = seen.swapRemove(i);
                found = true;
                break;
            }
        }
        try testing.expect(found);
    }
    try testing.expectEqual(@as(usize, 0), seen.items.len);
}

fn realPathOf(dir: Io.Dir, io: Io, gpa: std.mem.Allocator) ![]const u8 {
    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(io, &buf);
    return gpa.dupe(u8, buf[0..n]);
}

test "walkTree matches scanImageTar on identical content (fs vs image parity, SC-001)" {
    const gpa = testing.allocator;
    var threaded = makeThreadedIo(gpa);
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "etc");
    try tmp.dir.writeFile(io, .{ .sub_path = "etc/os-release", .data = "ID=debian\n" });
    try tmp.dir.createDirPath(io, "var/lib/dpkg");
    try tmp.dir.writeFile(io, .{
        .sub_path = "var/lib/dpkg/status",
        .data = "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n",
    });
    try tmp.dir.writeFile(io, .{
        .sub_path = "package-lock.json",
        .data =
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        ,
    });

    const root_path = try realPathOf(tmp.dir, io, gpa);
    defer gpa.free(root_path);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const slots = try walkTree(gpa, io, root_path, .{});
    defer {
        for (slots) |*slot| slot.arena.deinit();
        gpa.free(slots);
    }
    const fs_result = try scanner.mergeAndScan(arena, gpa, io, slots, .{ .offline = true }, null, .zero);

    // The equivalent content, scanned the existing (image) way.
    var image_layer_tar: Io.Writer.Allocating = .init(gpa);
    defer image_layer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &image_layer_tar.writer };
        try tw.writeFileBytes("etc/os-release", "ID=debian\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n\n", .{ .mode = 0o644 });
        try tw.writeFileBytes("package-lock.json",
            \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        , .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    var outer_tar: Io.Writer.Allocating = .init(gpa);
    defer outer_tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &outer_tar.writer };
        try tw.writeFileBytes("manifest.json",
            \\[{"Config":"config.json","RepoTags":["fs-parity:latest"],"Layers":["layer0/layer.tar"]}]
        , .{ .mode = 0o644 });
        try tw.writeFileBytes("config.json", "{}", .{ .mode = 0o644 });
        try tw.writeFileBytes("layer0/layer.tar", image_layer_tar.writer.buffered(), .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    var image_tmp = testing.tmpDir(.{});
    defer image_tmp.cleanup();
    try image_tmp.dir.writeFile(io, .{ .sub_path = "image.tar", .data = outer_tar.writer.buffered() });
    const tar_path = try image_tmp.dir.realPathFileAlloc(io, "image.tar", gpa);
    defer gpa.free(tar_path);

    const image_result = try scanner.scanImageTar(arena, gpa, io, tar_path, .{ .offline = true });

    try expectSamePackageSet(gpa, fs_result.packages, image_result.packages);
    try testing.expect(fs_result.os_release != null);
    try testing.expect(image_result.os_release != null);
    try testing.expectEqualStrings(image_result.os_release.?.family, fs_result.os_release.?.family);
}

test "walkTree reports language-manifest packages with their real filesystem path, no OS section" {
    const gpa = testing.allocator;
    var threaded = makeThreadedIo(gpa);
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "app");
    try tmp.dir.writeFile(io, .{
        .sub_path = "app/package-lock.json",
        .data =
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        ,
    });

    const root_path = try realPathOf(tmp.dir, io, gpa);
    defer gpa.free(root_path);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const slots = try walkTree(gpa, io, root_path, .{});
    defer {
        for (slots) |*slot| slot.arena.deinit();
        gpa.free(slots);
    }
    const result = try scanner.mergeAndScan(arena, gpa, io, slots, .{ .offline = true }, null, .zero);

    try testing.expectEqual(@as(usize, 1), result.packages.len);
    try testing.expectEqualStrings("leftpad", result.packages[0].name);
    try testing.expectEqualStrings("app/package-lock.json", result.packages[0].path);
    try testing.expect(result.os_release == null);
}

test "--skip-dirs prevents even opening files under the excluded subtree" {
    const gpa = testing.allocator;
    var threaded = makeThreadedIo(gpa);
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "vendor");
    try tmp.dir.writeFile(io, .{
        .sub_path = "vendor/package-lock.json",
        .data =
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        ,
    });

    const root_path = try realPathOf(tmp.dir, io, gpa);
    defer gpa.free(root_path);

    // Without the exclusion: the file is opened (and its package found).
    test_opens.store(0, .monotonic);
    {
        const slots = try walkTree(gpa, io, root_path, .{});
        defer {
            for (slots) |*slot| slot.arena.deinit();
            gpa.free(slots);
        }
        var found = false;
        for (slots) |*slot| if (slot.md.lang_packages.items.len > 0) {
            found = true;
        };
        try testing.expect(found);
    }
    try testing.expect(test_opens.load(.monotonic) > 0);

    // With --skip-dirs vendor: never opened at all, not just excluded
    // from the result.
    test_opens.store(0, .monotonic);
    {
        const slots = try walkTree(gpa, io, root_path, .{ .skip_dirs = &.{"vendor"} });
        defer {
            for (slots) |*slot| slot.arena.deinit();
            gpa.free(slots);
        }
        for (slots) |*slot| try testing.expectEqual(@as(usize, 0), slot.md.lang_packages.items.len);
    }
    try testing.expectEqual(@as(usize, 0), test_opens.load(.monotonic));
}

test "a symlink is never followed into a directory" {
    const gpa = testing.allocator;
    var threaded = makeThreadedIo(gpa);
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "real");
    try tmp.dir.writeFile(io, .{
        .sub_path = "real/package-lock.json",
        .data =
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
        ,
    });
    try tmp.dir.symLink(io, "real", "link-to-dir", .{ .is_directory = true });

    const root_path = try realPathOf(tmp.dir, io, gpa);
    defer gpa.free(root_path);

    const slots = try walkTree(gpa, io, root_path, .{});
    defer {
        for (slots) |*slot| slot.arena.deinit();
        gpa.free(slots);
    }

    // The real directory's package is found once (via "real"); the
    // symlink to that same directory contributes nothing extra.
    var total: usize = 0;
    for (slots) |*slot| total += slot.md.lang_packages.items.len;
    try testing.expectEqual(@as(usize, 1), total);
}
