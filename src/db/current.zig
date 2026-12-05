//! `CURRENT` record read/write and generation directory naming
//! (design.md §3.3, §7.1, §7.3 P3).
//!
//! `read` and `write` are the only functions in this wave that touch the
//! filesystem for `CURRENT` itself; `publish.zig` (Phase 4, not this
//! wave) is the only caller of `write` outside tests — every other writer
//! path builds a whole generation first and calls this exactly once, at
//! P3.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const format = @import("format.zig");

/// The fixed file name inside the database directory.
pub const current_path = "CURRENT";

/// `error.NoDatabase`: no `CURRENT` file at all (fresh machine, or
/// `--db-dir` pointing somewhere that was never built) — online fallback
/// plus a `swivy db update` hint (FR-010), or fatal under `--db-only`.
/// `error.CorruptDb`: `CURRENT` exists but fails its magic/major/CRC
/// check (design.md §5.1 step 6) — online fallback unless `--db-only`.
pub const ReadError = error{ NoDatabase, CorruptDb } || Io.File.OpenError || Io.File.ReadPositionalError;

/// Reads and verifies the 64-byte `CURRENT` record from `db_dir`
/// (design.md §3.3, §5.1 step 1). A single `pread` is atomic with
/// respect to the one `rename(2)` that ever replaces this file, so the
/// bytes are always the whole old record or the whole new one, never a
/// mix.
pub fn read(io: Io, db_dir: Io.Dir) ReadError!format.Current {
    const file = db_dir.openFile(io, current_path, .{ .mode = .read_only }) catch |err| switch (err) {
        error.FileNotFound => return error.NoDatabase,
        else => |e| return e,
    };
    defer file.close(io);

    var buf: [@sizeOf(format.Current)]u8 = undefined;
    const n = try file.readPositionalAll(io, &buf, 0);
    if (n != buf.len) return error.CorruptDb;

    const record = std.mem.bytesToValue(format.Current, &buf);
    format.verifyCurrent(&record) catch return error.CorruptDb;
    return record;
}

/// Publishes `record` as the new `CURRENT`, per design.md §7.3 P3:
/// write the 64 bytes to a private temp file in `db_dir`, `sync` it,
/// then `rename(2)` it over the old `CURRENT` in one atomic step
/// (`File.Atomic.replace`), then best-effort `fsync` the directory so the
/// rename itself is durable.
///
/// `record.crc32c` is computed here (overwriting whatever the caller set)
/// so callers never forget `format.finishCurrent`.
pub fn write(io: Io, db_dir: Io.Dir, record: *format.Current) !void {
    format.finishCurrent(record);
    const bytes = std.mem.toBytes(record.*);

    var atomic_file = try db_dir.createFileAtomic(io, current_path, .{ .replace = true });
    defer atomic_file.deinit(io);
    try atomic_file.file.writePositionalAll(io, &bytes, 0);
    try atomic_file.file.sync(io);
    try atomic_file.replace(io);

    fsyncDirBestEffort(db_dir);
}

/// Directory `fsync` after the `CURRENT` rename (design.md §7.3 P3, §7.5.
/// Deviation note (per the task's "say so explicitly" instruction): the
/// design cites this as "`Io.Dir` has no sync" / a Complexity Tracking
/// item, meaning `std.Io` genuinely has no directory-fsync call in Zig
/// 0.16 — there is no `Io.Dir.sync`. `std.posix` does not expose one
/// either (unlike `File.sync`, which the read path above uses). The
/// closest faithful equivalent, and the one this codebase already uses
/// elsewhere for a raw syscall `std.Io` doesn't wrap
/// (`layercache.zig`'s `std.os.linux.getpid()`), is `std.os.linux.fsync`
/// directly. This is Linux-only; on non-Linux (macOS, "best effort" per
/// the constitution and design.md §13 Q8) this is a silent no-op rather
/// than a build error, since a missed directory fsync only risks
/// resurrecting the *previous* `CURRENT` after a power loss between the
/// rename and the fsync — never a torn or corrupt one (design.md §7.3).
fn fsyncDirBestEffort(dir: Io.Dir) void {
    if (builtin.os.tag != .linux) return;
    _ = std.os.linux.fsync(dir.handle);
}

/// Formats a generation directory name (`gen-%016x`, design.md §3.1,
/// §7.1) into `buf`, which must be at least `gen_dir_name_len` bytes.
pub const gen_dir_name_len = "gen-".len + 16;

pub fn formatGenDir(buf: *[gen_dir_name_len]u8, generation: u64) []const u8 {
    return std.fmt.bufPrint(buf, "gen-{x:0>16}", .{generation}) catch unreachable;
}

/// Parses a `gen-%016x` directory name back to its generation number.
/// Returns `null` for anything else (a stray `tmp`/`cache` entry, a
/// malformed name) rather than erroring — callers that list the database
/// directory (only the builder ever does; readers never list
/// directories, design.md §3.1 rule 4) skip non-matches.
pub fn parseGenDir(name: []const u8) ?u64 {
    const prefix = "gen-";
    if (!std.mem.startsWith(u8, name, prefix)) return null;
    const hex = name[prefix.len..];
    if (hex.len != 16) return null;
    return std.fmt.parseInt(u64, hex, 16) catch null;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

test "formatGenDir / parseGenDir round-trip" {
    var buf: [gen_dir_name_len]u8 = undefined;
    try testing.expectEqualStrings("gen-0000000000000042", formatGenDir(&buf, 0x42));
    try testing.expectEqual(@as(u64, 0x42), parseGenDir("gen-0000000000000042").?);

    try testing.expectEqualStrings("gen-ffffffffffffffff", formatGenDir(&buf, std.math.maxInt(u64)));
    try testing.expectEqual(std.math.maxInt(u64), parseGenDir("gen-ffffffffffffffff").?);

    try testing.expectEqual(@as(?u64, null), parseGenDir("tmp"));
    try testing.expectEqual(@as(?u64, null), parseGenDir("cache"));
    try testing.expectEqual(@as(?u64, null), parseGenDir("gen-notahexvalue"));
    try testing.expectEqual(@as(?u64, null), parseGenDir("gen-42"));
}

test "read: no CURRENT file is error.NoDatabase" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    try testing.expectError(error.NoDatabase, read(io, tmp.dir));
}

test "write then read round-trips CURRENT (P3: temp + rename)" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var record = format.Current{
        .magic = format.magic_current,
        .generation = 7,
        .manifest_blake3 = [_]u8{0xAB} ** 32,
        .manifest_len = 1234,
        .crc32c = 0, // stamped by write()
    };
    try write(io, tmp.dir, &record);

    const back = try read(io, tmp.dir);
    try testing.expectEqual(@as(u64, 7), back.generation);
    try testing.expectEqualSlices(u8, &record.manifest_blake3, &back.manifest_blake3);
    try testing.expectEqual(@as(u64, 1234), back.manifest_len);
}

test "write replaces an existing CURRENT atomically" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var first = format.Current{
        .magic = format.magic_current,
        .generation = 1,
        .manifest_blake3 = [_]u8{0x01} ** 32,
        .manifest_len = 10,
        .crc32c = 0,
    };
    try write(io, tmp.dir, &first);

    var second = format.Current{
        .magic = format.magic_current,
        .generation = 2,
        .manifest_blake3 = [_]u8{0x02} ** 32,
        .manifest_len = 20,
        .crc32c = 0,
    };
    try write(io, tmp.dir, &second);

    const back = try read(io, tmp.dir);
    try testing.expectEqual(@as(u64, 2), back.generation);
}

test "read: a corrupted CURRENT is error.CorruptDb" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var record = format.Current{
        .magic = format.magic_current,
        .generation = 1,
        .manifest_blake3 = [_]u8{0x01} ** 32,
        .manifest_len = 10,
        .crc32c = 0,
    };
    try write(io, tmp.dir, &record);

    // Flip a byte directly on disk, bypassing write()'s CRC stamping.
    const file = try tmp.dir.openFile(io, current_path, .{ .mode = .read_write });
    defer file.close(io);
    var byte: [1]u8 = undefined;
    _ = try file.readPositionalAll(io, &byte, 20);
    byte[0] ^= 0xFF;
    try file.writePositionalAll(io, &byte, 20);

    try testing.expectError(error.CorruptDb, read(io, tmp.dir));
}
