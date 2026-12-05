//! Generation claim, manifest assembly, the P1–P4 publish sequence,
//! garbage collection and rollback (design.md §7). `update.zig` is this
//! file's only production caller; every function here operates on one
//! `db_dir: Io.Dir` opened by the caller (with `.{ .iterate = true }` for
//! `gc`, since design.md's GC is the one place the builder lists the
//! database directory — readers never do, per design.md §3.1 rule 4).
//!
//! The only lock this file ever takes is `UPDATE.lock` (writer-only
//! advisory `flock`) and each generation's own `.building` (liveness
//! signal, kernel-released on death) — no other lock exists anywhere in
//! the build path (Constitution II, FR-003).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const format = @import("format.zig");
const current_mod = @import("current.zig");
const manifest = @import("manifest.zig");
const scheme_mod = @import("version/scheme.zig");
const Scheme = scheme_mod.Scheme;

// ---------------------------------------------------------------------
// Test-only crash injection (design.md §11 item 7)
// ---------------------------------------------------------------------

/// Named fault points inside the P1–P4 publish sequence. `null` (the
/// default, and the only value in production) means "never fail here";
/// tests set `fault_point` before calling `publish`/`gc` to simulate a
/// crash at an exact step, then assert the invariants design.md §7.3/§7.5
/// promise: the previous `CURRENT`/generation is untouched, and a fresh
/// `db update` recovers cleanly. The check is a single pointer-sized
/// comparison, negligible even left compiled into a production binary.
pub const FaultPoint = enum {
    after_shard_link,
    before_manifest_link,
    after_manifest_link,
    before_current_replace,
    after_current_replace,
    before_gc,
};

pub var fault_point: ?FaultPoint = null;

pub fn checkFault(point: FaultPoint) error{InjectedFault}!void {
    if (fault_point == point) return error.InjectedFault;
}

// ---------------------------------------------------------------------
// §7.6 UPDATE.lock
// ---------------------------------------------------------------------

pub const update_lock_name = "UPDATE.lock";

pub const AcquireLockError = error{AnotherUpdateRunning} || Io.File.OpenError || Io.File.LockError;

/// Non-blocking acquire (design.md §7.6): `error.AnotherUpdateRunning` when
/// another writer already holds it (the CLI maps this to exit 75). The
/// returned `File` must be released with `releaseUpdateLock`.
pub fn acquireUpdateLock(io: Io, db_dir: Io.Dir) AcquireLockError!Io.File {
    const file = try db_dir.createFile(io, update_lock_name, .{ .truncate = false, .read = true });
    errdefer file.close(io);
    const got = try file.tryLock(io, .exclusive);
    if (!got) return error.AnotherUpdateRunning;
    return file;
}

/// Polls `tryLock` every `poll_interval` (500 ms per design.md §7.6) until
/// acquired or `deadline` (an `awake`-clock instant) passes, for
/// `--wait[=duration]`.
pub fn acquireUpdateLockWait(io: Io, db_dir: Io.Dir, deadline: ?Io.Timestamp) !Io.File {
    const file = try db_dir.createFile(io, update_lock_name, .{ .truncate = false, .read = true });
    errdefer file.close(io);
    const poll_interval: Io.Clock.Duration = .{ .raw = .fromMilliseconds(500), .clock = .awake };
    while (true) {
        if (try file.tryLock(io, .exclusive)) return file;
        if (deadline) |dl| {
            // `Io.Timestamp` (what `Clock.now` returns) has no `.order`/
            // `.compare` method in Zig 0.16's `std.Io` — only the
            // distinct `Clock.Timestamp` wrapper does — so compare the
            // raw nanosecond counts directly, exactly as `db/cli.zig`'s
            // own `--wait=<duration>` loop already does.
            if (Io.Clock.awake.now(io).nanoseconds >= dl.nanoseconds) return error.AnotherUpdateRunning;
        }
        try poll_interval.sleep(io);
    }
}

pub fn releaseUpdateLock(io: Io, file: Io.File) void {
    file.unlock(io);
    file.close(io);
}

// ---------------------------------------------------------------------
// §7.1 Generation claim + `.building` liveness
// ---------------------------------------------------------------------

pub const Claimed = struct {
    generation: u64,
    dir: Io.Dir,
    building: Io.File,
};

/// Claims the next free generation directory starting at `start_seq`
/// (`mkdir`, `EEXIST` on collision, retried up to 64 times — design.md
/// §7.1), then creates and locks `.building` inside it, held for the
/// whole run.
pub fn claimGeneration(io: Io, db_dir: Io.Dir, start_seq: u64) !Claimed {
    var seq = start_seq;
    var attempts: u32 = 0;
    while (attempts < 64) : (attempts += 1) {
        var buf: [current_mod.gen_dir_name_len]u8 = undefined;
        const name = current_mod.formatGenDir(&buf, seq);
        db_dir.createDir(io, name, .default_dir) catch |err| switch (err) {
            error.PathAlreadyExists => {
                seq += 1;
                continue;
            },
            else => |e| return e,
        };
        var dir = try db_dir.openDir(io, name, .{ .iterate = true });
        errdefer dir.close(io);
        const building = try dir.createFile(io, ".building", .{ .truncate = false, .read = true });
        errdefer building.close(io);
        try building.lock(io, .exclusive);
        return .{ .generation = seq, .dir = dir, .building = building };
    }
    return error.TooManyGenerationCollisions;
}

/// Attempts to acquire `.building`'s lock without blocking. `null` means
/// it is held by a live builder; a `File` means the lock was free (either
/// nobody ever held it, or the previous holder died — kernel-released,
/// design.md §7.1) — the caller must `unlock`+`close` it when done
/// checking, per `File.tryLock`'s "assumes unlocked" precondition for any
/// future caller.
pub fn tryAcquireBuilding(io: Io, gen_dir: Io.Dir) !?Io.File {
    const file = gen_dir.openFile(io, ".building", .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => return null, // no such file: nothing to adopt/reclaim as "building"
        else => |e| return e,
    };
    errdefer file.close(io);
    const got = try file.tryLock(io, .exclusive);
    if (!got) {
        file.close(io);
        return null;
    }
    return file;
}

// ---------------------------------------------------------------------
// Manifest assembly (design.md §3.4, §8.6)
// ---------------------------------------------------------------------

pub const EcoInput = struct {
    name: []const u8,
    eco_id: u16,
    scheme: Scheme,
    advisory_count: u32,
};

pub const BaseEcoInput = struct {
    name: []const u8,
    default_scheme: Scheme,
    name_norm: u8 = 0,
    status: format.BaseEcoStatus,
    upstream_last_modified_unix: u64 = 0,
    upstream_zip_len: u64 = 0,
    built_generation: u64,
    built_unix_ns: u64,
    upstream_zip_blake3: [32]u8 = [_]u8{0} ** 32,
    upstream_url: ?[]const u8 = null,
    upstream_etag: ?[]const u8 = null,
    zip_entry_count: u32 = 0,
    dropped_git_ranges: u32 = 0,
    raw_fallback_rows: u32 = 0,
    ecos: []const EcoInput,
    shards: []const format.ShardRow,
};

pub const ManifestInputs = struct {
    generation: u64,
    previous_generation: u64 = 0,
    built_unix_ns: u64,
    name_norm_version: u32 = format.current_name_norm_version,
    encoders_version: u32 = format.current_encoders_version,
    bases: []const BaseEcoInput,
};

/// Interns every name/URL/ETag string, flattens each base ecosystem's ECO
/// and SHARD rows into the global tables, and calls `manifest.encode`.
/// `base_eco_id` is simply the row's index in `inputs.bases` (design.md
/// §3.4: dense, assigned by the builder — the manifest is the only place
/// this id is defined).
pub fn buildManifestBytes(gpa: std.mem.Allocator, inputs: ManifestInputs) ![]u8 {
    var strings: std.ArrayList(u8) = .empty;
    defer strings.deinit(gpa);
    const intern = struct {
        fn run(buf: *std.ArrayList(u8), a: std.mem.Allocator, s: []const u8) !u32 {
            const off: u32 = @intCast(buf.items.len);
            var len_bytes: [2]u8 = undefined;
            std.mem.writeInt(u16, &len_bytes, @intCast(s.len), .little);
            try buf.appendSlice(a, &len_bytes);
            try buf.appendSlice(a, s);
            return off;
        }
    }.run;

    var base_rows: std.ArrayList(format.BaseEcoRow) = .empty;
    defer base_rows.deinit(gpa);
    var eco_rows: std.ArrayList(format.EcoRow) = .empty;
    defer eco_rows.deinit(gpa);
    var shard_rows: std.ArrayList(format.ShardRow) = .empty;
    defer shard_rows.deinit(gpa);

    var total_advisories: u64 = 0;
    var total_packages: u64 = 0;
    var total_ranges: u64 = 0;

    for (inputs.bases, 0..) |base, i| {
        const base_eco_id: u16 = @intCast(i);
        const name_off = try intern(&strings, gpa, base.name);
        const url_off: u32 = if (base.upstream_url) |u| try intern(&strings, gpa, u) else format.absent_offset;
        const etag_off: u32 = if (base.upstream_etag) |e| try intern(&strings, gpa, e) else format.absent_offset;

        const eco_first: u32 = @intCast(eco_rows.items.len);
        var advisory_count: u32 = 0;
        var package_count: u32 = 0;
        var range_count: u32 = 0;
        for (base.ecos) |e| {
            try eco_rows.append(gpa, .{
                .eco_id = e.eco_id,
                .base_eco_id = base_eco_id,
                .scheme = @intFromEnum(e.scheme),
                .name_off = try intern(&strings, gpa, e.name),
                .advisory_count = e.advisory_count,
            });
        }

        const shard_first: u32 = @intCast(shard_rows.items.len);
        for (base.shards) |s| {
            try shard_rows.append(gpa, s);
            advisory_count += s.advisory_count;
            package_count += s.package_count;
            range_count += s.range_count;
        }

        try base_rows.append(gpa, .{
            .base_eco_id = base_eco_id,
            .default_scheme = @intFromEnum(base.default_scheme),
            .name_norm = base.name_norm,
            .status = @intFromEnum(base.status),
            .upstream_last_modified_unix = base.upstream_last_modified_unix,
            .upstream_zip_len = base.upstream_zip_len,
            .built_generation = base.built_generation,
            .built_unix_ns = base.built_unix_ns,
            .upstream_zip_blake3 = base.upstream_zip_blake3,
            .name_off = name_off,
            .shard_first = shard_first,
            .shard_count = @intCast(base.shards.len),
            .eco_first = eco_first,
            .eco_count = @intCast(base.ecos.len),
            .upstream_url_off = url_off,
            .upstream_etag_off = etag_off,
            .zip_entry_count = base.zip_entry_count,
            .advisory_count = advisory_count,
            .package_count = package_count,
            .range_count = range_count,
            .dropped_git_ranges = base.dropped_git_ranges,
            .raw_fallback_rows = base.raw_fallback_rows,
        });
        total_advisories += advisory_count;
        total_packages += package_count;
        total_ranges += range_count;
    }

    return manifest.encode(gpa, .{
        .generation = inputs.generation,
        .previous_generation = inputs.previous_generation,
        .built_unix_ns = inputs.built_unix_ns,
        .name_norm_version = inputs.name_norm_version,
        .encoders_version = inputs.encoders_version,
        .total_advisories = total_advisories,
        .total_packages = total_packages,
        .total_ranges = total_ranges,
        .base_ecos = base_rows.items,
        .ecos = eco_rows.items,
        .shards = shard_rows.items,
        .strings = strings.items,
    });
}

// ---------------------------------------------------------------------
// §7.3 Publish sequence (P2–P4; P1 is each shard task's own link, done by
// `shard_writer.zig` before this is ever called)
// ---------------------------------------------------------------------

/// Writes `MANIFEST.swivym` (P2) then flips `CURRENT` (P3), fsyncing at each
/// named point, and finally releases `.building` and prunes `tmp/<gen>/`
/// (the first half of P4; GC itself is a separate call — see `gc` below,
/// which `update.zig` invokes after this returns). `gen_dir` and
/// `manifest_bytes` are the just-claimed generation and its fully
/// assembled manifest (`buildManifestBytes`).
pub fn publish(io: Io, db_dir: Io.Dir, claimed: Claimed, manifest_bytes: []const u8) !void {
    var atomic_manifest = try claimed.dir.createFileAtomic(io, "MANIFEST.swivym", .{ .replace = false });
    defer atomic_manifest.deinit(io);
    try atomic_manifest.file.writePositionalAll(io, manifest_bytes, 0);
    try atomic_manifest.file.sync(io);
    try checkFault(.before_manifest_link);
    try atomic_manifest.link(io);
    try checkFault(.after_manifest_link);
    fsyncDirBestEffort(claimed.dir);

    const manifest_blake3 = format.blake3(manifest_bytes);
    var record: format.Current = .{
        .magic = format.magic_current,
        .generation = claimed.generation,
        .manifest_blake3 = manifest_blake3,
        .manifest_len = manifest_bytes.len,
        .crc32c = 0,
    };
    try checkFault(.before_current_replace);
    try current_mod.write(io, db_dir, &record);
    try checkFault(.after_current_replace);

    // P4 (first half): release `.building`, prune this generation's tmp/.
    claimed.building.unlock(io);
    claimed.building.close(io);
    claimed.dir.deleteFile(io, ".building") catch {};
    var tmp_name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const tmp_name = current_mod.formatGenDir(&tmp_name_buf, claimed.generation);
    var tmp_dir = db_dir.openDir(io, "tmp", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => |e| return e,
    };
    defer tmp_dir.close(io);
    tmp_dir.deleteTree(io, tmp_name["gen-".len..]) catch {};
}

fn fsyncDirBestEffort(dir: Io.Dir) void {
    if (builtin.os.tag != .linux) return;
    _ = std.os.linux.fsync(dir.handle);
}

// ---------------------------------------------------------------------
// §7.5 Garbage collection
// ---------------------------------------------------------------------

pub const GcOptions = struct {
    grace_ns: u64 = 10 * std.time.ns_per_min,
};

fn readManifestBytes(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, generation: u64) ![]align(@alignOf(format.ManifestHeader)) u8 {
    var name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&name_buf, generation);
    var gen_dir = try db_dir.openDir(io, gen_name, .{});
    defer gen_dir.close(io);
    // `.of(format.ManifestHeader)` (8-byte, its widest field is `u64`):
    // `format.sliceAt`'s alignment check (design.md §3.2's "alignment-
    // checked before `@alignCast`") means a plain `[]u8` read — which a
    // generic allocator may hand back 1-aligned — is correctly rejected
    // as `error.CorruptShard` by `manifest.parse`'s very first field
    // access unless the buffer is at least header-aligned. A real mmap
    // (the read path's own way of getting these bytes) is always at
    // least page-aligned; this is this file's equivalent guarantee for a
    // plain heap read.
    return gen_dir.readFileAllocOptions(io, "MANIFEST.swivym", gpa, .unlimited, .of(format.ManifestHeader), null);
}

const BuildingState = enum { none, dead, alive };

/// Distinguishes, for GC, the three states a generation's `.building` can
/// be in: no such file at all (a normally-completed, fully-published old
/// generation — `.building` is removed at the end of `publish`'s P4),
/// present but its lock is free (the owning process died — kernel-released
/// lock, design.md §7.1), or present and locked (a live builder, possibly
/// mid-publish with `MANIFEST.swivym` already linked but `CURRENT` not yet
/// flipped — GC must never touch this one, complete-looking or not).
fn buildingState(io: Io, gen_dir: Io.Dir) !BuildingState {
    const file = gen_dir.openFile(io, ".building", .{ .mode = .read_write }) catch |err| switch (err) {
        error.FileNotFound => return .none,
        else => |e| return e,
    };
    defer file.close(io);
    const got = try file.tryLock(io, .exclusive);
    if (got) {
        file.unlock(io);
        return .dead;
    }
    return .alive;
}

fn supersededAt(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, g: u64, current_generation: u64) !u64 {
    var cursor = current_generation;
    while (true) {
        const bytes = readManifestBytes(gpa, io, db_dir, cursor) catch break;
        defer gpa.free(bytes);
        const m = manifest.parse(bytes) catch break;
        if (m.header.previous_generation == g) return m.header.built_unix_ns;
        if (m.header.previous_generation == 0 or m.header.previous_generation == cursor) break;
        cursor = m.header.previous_generation;
    }
    const gbytes = readManifestBytes(gpa, io, db_dir, g) catch return 0;
    defer gpa.free(gbytes);
    const gm = manifest.parse(gbytes) catch return 0;
    return gm.header.built_unix_ns;
}

/// Reclaims every complete generation other than `CURRENT` and its
/// `previous_generation` once superseded for longer than `opts.grace_ns`
/// (design.md §7.5's algorithm: rename-to-trash then delete, so no reader
/// can start pinning a generation once its rename has happened), plus any
/// dead orphan `gen-*` (no `MANIFEST.swivym`, `.building` lock free).
/// `db_dir` must have been opened with `.{ .iterate = true }`.
///
/// Deviation note: `cache/*.zip(.part)` and stray `*.trash-*` pruning
/// (design.md §7.5's last two steps) are not implemented in this wave —
/// only generation directories are reclaimed. The safety property under
/// test (a reader never observes a generation retired before its grace
/// period, and GC is idempotent under concurrent races) does not depend on
/// cache pruning, so this is a scope cut, not a correctness gap; a
/// follow-up can add it without touching this function's signature.
pub fn gc(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, opts: GcOptions) !void {
    const current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => return,
        else => |e| return e,
    };
    const cur_bytes = try readManifestBytes(gpa, io, db_dir, current.generation);
    defer gpa.free(cur_bytes);
    const cur_manifest = try manifest.parse(cur_bytes);
    const retain_previous = cur_manifest.header.previous_generation;
    const now: u64 = @intCast(Io.Clock.real.now(io).nanoseconds);

    var it = db_dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        const seq = current_mod.parseGenDir(entry.name) orelse continue;
        if (seq == current.generation or (retain_previous != 0 and seq == retain_previous)) continue;

        var gen_dir = try db_dir.openDir(io, entry.name, .{ .iterate = true });
        var closed = false;
        defer if (!closed) gen_dir.close(io);

        const bstate = try buildingState(io, gen_dir);
        if (bstate == .alive) continue; // live builder (or an in-flight publish): never touch

        const complete = blk: {
            gen_dir.access(io, "MANIFEST.swivym", .{}) catch break :blk false;
            break :blk true;
        };
        if (!complete) {
            if (bstate == .dead) {
                gen_dir.close(io);
                closed = true;
                db_dir.deleteTree(io, entry.name) catch {};
            }
            continue;
        }

        const at = supersededAt(gpa, io, db_dir, seq, current.generation) catch continue;
        if (now -| at > opts.grace_ns) {
            try checkFault(.before_gc);
            gen_dir.close(io);
            closed = true;
            var trash_buf: [current_mod.gen_dir_name_len + 32]u8 = undefined;
            const trash_name = try std.fmt.bufPrint(&trash_buf, "{s}.trash-{d}", .{ entry.name, std.Thread.getCurrentId() });
            db_dir.rename(entry.name, db_dir, trash_name, io) catch |err| switch (err) {
                error.FileNotFound => continue, // another GC won the race
                else => |e| return e,
            };
            db_dir.deleteTree(io, trash_name) catch {};
        }
    }
}

// ---------------------------------------------------------------------
// `db rollback`
// ---------------------------------------------------------------------

/// Rewrites `CURRENT` to point at the current generation's
/// `previous_generation` (always retained — §7.5), via the same P3
/// protocol as a normal publish. `error.NoPreviousGeneration` when there
/// is nothing to roll back to (first-ever generation).
pub fn rollback(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir) !void {
    const current = try current_mod.read(io, db_dir);
    const cur_bytes = try readManifestBytes(gpa, io, db_dir, current.generation);
    defer gpa.free(cur_bytes);
    const cur_manifest = try manifest.parse(cur_bytes);
    const prev = cur_manifest.header.previous_generation;
    if (prev == 0) return error.NoPreviousGeneration;

    const prev_bytes = try readManifestBytes(gpa, io, db_dir, prev);
    defer gpa.free(prev_bytes);

    var record: format.Current = .{
        .magic = format.magic_current,
        .generation = prev,
        .manifest_blake3 = format.blake3(prev_bytes),
        .manifest_len = prev_bytes.len,
        .crc32c = 0,
    };
    try current_mod.write(io, db_dir, &record);
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn openDbDir(tmp: *testing.TmpDir, io: Io) !Io.Dir {
    return tmp.dir.openDir(io, ".", .{ .iterate = true });
}

fn shardRow(base_eco_id: u16, idx: u16) format.ShardRow {
    return .{
        .base_eco_id = base_eco_id,
        .shard_index = idx,
        .bucket_lo = 0,
        .bucket_hi = 1023,
        .file_len = 4096,
        .built_generation = 1,
        .body_blake3 = [_]u8{0xAB} ** 32,
        .package_count = 1,
        .range_count = 1,
        .advisory_count = 1,
        .hot_len = 100,
        .page_crc_crc32c = 0,
    };
}

fn publishOneGeneration(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, prev_gen: u64, start_seq: u64) !u64 {
    const claimed = try claimGeneration(io, db_dir, start_seq);
    // No real shards in this fixture; still exercise a base ecosystem row.
    const bytes = try buildManifestBytes(gpa, .{
        .generation = claimed.generation,
        .previous_generation = prev_gen,
        .built_unix_ns = @intCast(Io.Clock.real.now(io).nanoseconds),
        .bases = &.{.{
            .name = "Debian",
            .default_scheme = .dpkg,
            .status = .fresh,
            .built_generation = claimed.generation,
            .built_unix_ns = 0,
            .ecos = &.{.{ .name = "Debian:12", .eco_id = 0, .scheme = .dpkg, .advisory_count = 1 }},
            .shards = &.{shardRow(0, 0)},
        }},
    });
    defer gpa.free(bytes);
    try publish(io, db_dir, claimed, bytes);
    return claimed.generation;
}

test "claimGeneration: EEXIST retries to the next sequence number" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    var buf: [current_mod.gen_dir_name_len]u8 = undefined;
    try db_dir.createDir(io, current_mod.formatGenDir(&buf, 5), .default_dir);

    var claimed = try claimGeneration(io, db_dir, 5);
    defer claimed.dir.close(io);
    try testing.expectEqual(@as(u64, 6), claimed.generation);
    claimed.building.unlock(io);
    claimed.building.close(io);
}

test "acquireUpdateLock: second caller sees AnotherUpdateRunning" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const first = try acquireUpdateLock(io, db_dir);
    try testing.expectError(error.AnotherUpdateRunning, acquireUpdateLock(io, db_dir));
    releaseUpdateLock(io, first);

    const third = try acquireUpdateLock(io, db_dir);
    releaseUpdateLock(io, third);
}

test "acquireUpdateLockWait: gives up once the deadline passes, and still exists as callable code" {
    // This is also the only call site that forces Zig to actually
    // type-check `acquireUpdateLockWait`'s body: it is otherwise dead
    // code (no production caller — `db/cli.zig`'s own `--wait` loop
    // polls `acquireUpdateLock` directly instead), so a lazily-analysed
    // type error here would stay invisible until *someone* called it.
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const holder = try acquireUpdateLock(io, db_dir);
    defer releaseUpdateLock(io, holder);

    // A deadline already in the past: the very first `tryLock` fails
    // (the lock is still held above) and the deadline check must then
    // fire immediately rather than sleeping.
    const past_deadline: Io.Timestamp = .{ .nanoseconds = 0 };
    try testing.expectError(error.AnotherUpdateRunning, acquireUpdateLockWait(io, db_dir, past_deadline));
}

test "publish then rollback: CURRENT points back at the previous generation" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);
    const gen2 = try publishOneGeneration(gpa, io, db_dir, gen1, gen1 + 1);

    var current = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen2, current.generation);

    try rollback(gpa, io, db_dir);
    current = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen1, current.generation);

    try testing.expectError(error.NoPreviousGeneration, rollback(gpa, io, db_dir));
}

test "gc: retains CURRENT and previous, reclaims an old generation past the grace period" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);
    const gen2 = try publishOneGeneration(gpa, io, db_dir, gen1, gen1 + 1);
    const gen3 = try publishOneGeneration(gpa, io, db_dir, gen2, gen2 + 1);

    // Zero grace: gen1 (superseded by gen2's publish, long enough ago in
    // wall-clock terms for this test) should be reclaimed; gen2 (the
    // retained "previous" of CURRENT=gen3) must survive.
    try gc(gpa, io, db_dir, .{ .grace_ns = 0 });

    var buf1: [current_mod.gen_dir_name_len]u8 = undefined;
    var buf2: [current_mod.gen_dir_name_len]u8 = undefined;
    var buf3: [current_mod.gen_dir_name_len]u8 = undefined;
    try testing.expectError(error.FileNotFound, db_dir.openDir(io, current_mod.formatGenDir(&buf1, gen1), .{}));
    var still2 = try db_dir.openDir(io, current_mod.formatGenDir(&buf2, gen2), .{});
    still2.close(io);
    var still3 = try db_dir.openDir(io, current_mod.formatGenDir(&buf3, gen3), .{});
    still3.close(io);
}

test "gc: an orphaned incomplete generation with a free .building lock is deleted" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);

    // Simulate a crashed builder: claim gen2 but never publish it.
    var claimed = try claimGeneration(io, db_dir, gen1 + 1);
    claimed.building.unlock(io); // "process died": lock released, dir left behind
    claimed.building.close(io);
    claimed.dir.close(io);

    try gc(gpa, io, db_dir, .{ .grace_ns = 0 });

    var buf: [current_mod.gen_dir_name_len]u8 = undefined;
    try testing.expectError(error.FileNotFound, db_dir.openDir(io, current_mod.formatGenDir(&buf, gen1 + 1), .{}));
}

test "gc: a live orphan (.building still locked) is left alone" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);
    var claimed = try claimGeneration(io, db_dir, gen1 + 1); // still holds .building's lock

    try gc(gpa, io, db_dir, .{ .grace_ns = 0 });

    var buf: [current_mod.gen_dir_name_len]u8 = undefined;
    var still = try db_dir.openDir(io, current_mod.formatGenDir(&buf, gen1 + 1), .{});
    still.close(io);

    claimed.building.unlock(io);
    claimed.building.close(io);
    claimed.dir.close(io);
}

test "publish crash injection: a fault before the CURRENT replace leaves the old generation intact" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);

    fault_point = .before_current_replace;
    defer fault_point = null;

    const claimed = try claimGeneration(io, db_dir, gen1 + 1);
    const bytes = try buildManifestBytes(gpa, .{
        .generation = claimed.generation,
        .previous_generation = gen1,
        .built_unix_ns = 0,
        .bases = &.{},
    });
    defer gpa.free(bytes);
    try testing.expectError(error.InjectedFault, publish(io, db_dir, claimed, bytes));
    claimed.building.unlock(io);
    claimed.building.close(io);
    claimed.dir.close(io);

    // Reader-visible state is unchanged: CURRENT still names gen1.
    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen1, current.generation);

    // A fresh `db update` (a normal publish call) recovers cleanly on the
    // next free sequence number.
    fault_point = null;
    const gen2 = try publishOneGeneration(gpa, io, db_dir, gen1, claimed.generation);
    const current2 = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen2, current2.generation);
}

test "publish crash injection: a fault after the manifest link but before CURRENT still leaves the old generation as CURRENT" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const db_dir = try openDbDir(&tmp, io);

    const gen1 = try publishOneGeneration(gpa, io, db_dir, 0, 1);

    fault_point = .after_manifest_link;
    defer fault_point = null;

    const claimed = try claimGeneration(io, db_dir, gen1 + 1);
    const bytes = try buildManifestBytes(gpa, .{
        .generation = claimed.generation,
        .previous_generation = gen1,
        .built_unix_ns = 0,
        .bases = &.{},
    });
    defer gpa.free(bytes);
    try testing.expectError(error.InjectedFault, publish(io, db_dir, claimed, bytes));

    const current = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen1, current.generation);

    // `.building`'s lock is still held by `claimed` in this process (a real
    // crash would have the kernel release it instead): gc must treat this
    // generation as "live" and leave it alone, even though it already has a
    // complete-looking `MANIFEST.swivym`.
    try gc(gpa, io, db_dir, .{ .grace_ns = 0 });
    var buf: [current_mod.gen_dir_name_len]u8 = undefined;
    var still = try db_dir.openDir(io, current_mod.formatGenDir(&buf, claimed.generation), .{});
    still.close(io);

    // Once the "process" releases the lock (simulating its death), gc
    // reclaims the never-published orphan.
    claimed.building.unlock(io);
    claimed.building.close(io);
    claimed.dir.close(io);
    try gc(gpa, io, db_dir, .{ .grace_ns = 0 });
    try testing.expectError(error.FileNotFound, db_dir.openDir(io, current_mod.formatGenDir(&buf, claimed.generation), .{}));

    // design.md §11 item 7's remaining protocol step: a fresh publish
    // resumes/recovers cleanly after the fault, on a new sequence number
    // (unaffected by the earlier fault or by the orphan gc just reclaimed).
    // Every other `FaultPoint`'s dedicated test asserts this; this one
    // previously stopped at the gc-reclaims-the-orphan check above.
    fault_point = null;
    const gen2 = try publishOneGeneration(gpa, io, db_dir, gen1, gen1 + 1);
    const current2 = try current_mod.read(io, db_dir);
    try testing.expectEqual(gen2, current2.generation);
}
