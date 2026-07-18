//! z2 — scan a Docker image for known vulnerabilities.
//!
//! Usage:
//!   z2 scan <image-ref> [options]     export via `docker save`, then scan
//!   z2 scan --tar <path> [options]    scan an existing `docker save` tarball
//!
//! Options:
//!   --format table|json   output format (default: table)
//!   --chunk <n>           packages per OSV.dev request (default: 100)
//!   --offline             inventory packages only, skip OSV.dev

const std = @import("std");
const Io = std.Io;
const z2 = @import("z2");

const usage =
    \\usage: z2 scan (<image-ref> | --tar <path>) [--format table|json] [--chunk <n>] [--offline]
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

    var image_ref: ?[]const u8 = null;
    var tar_path: ?[]const u8 = null;
    var format: z2.report.Format = .table;
    var options: z2.scanner.Options = .{};

    if (args.len < 2 or !std.mem.eql(u8, args[1], "scan")) return fail(usage, .{});
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--tar")) {
            tar_path = try nextArg(args, &i);
        } else if (std.mem.eql(u8, arg, "--format")) {
            const value = try nextArg(args, &i);
            format = std.meta.stringToEnum(z2.report.Format, value) orelse
                return fail("unknown format: {s}\n", .{value});
        } else if (std.mem.eql(u8, arg, "--chunk")) {
            options.osv_chunk_size = try std.fmt.parseInt(usize, try nextArg(args, &i), 10);
        } else if (std.mem.eql(u8, arg, "--offline")) {
            options.offline = true;
        } else if (std.mem.startsWith(u8, arg, "--")) {
            return fail("unknown option: {s}\n{s}", .{ arg, usage });
        } else {
            image_ref = arg;
        }
    }

    const path = tar_path orelse blk: {
        const ref = image_ref orelse return fail(usage, .{});
        const dest = try std.fmt.allocPrint(arena, "/tmp/z2-{s}.tar", .{sanitize(arena, ref) catch ref});
        std.log.info("exporting {s} with docker save...", .{ref});
        try z2.image.save(arena, io, ref, dest);
        break :blk dest;
    };
    defer if (tar_path == null) Io.Dir.cwd().deleteFile(io, path) catch {};

    std.log.info("scanning {s}...", .{path});
    const result = try z2.scanner.scanImageTar(arena, gpa, io, path, options);

    try z2.report.write(stdout, result, format);
    try stdout.flush();

    if (result.findings.len > 0) std.process.exit(1);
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
    _ = z2;
}
