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
//!   --timings             print a per-stage timing breakdown on stderr and
//!                         include a `timings` object in the JSON report

const std = @import("std");
const Io = std.Io;
const z2 = @import("z2");

const usage =
    \\usage: z2 scan (<image-ref> | --tar <path>) [--format table|json] [--chunk <n>] [--offline] [--timings]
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
        } else if (std.mem.eql(u8, arg, "--timings")) {
            options.timings = true;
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

    // The report stage is timed here rather than in the scanner because the
    // scanner never sees the writer; it is only measured with --timings.
    var report_start: Io.Timestamp = .zero;
    if (options.timings) report_start = Io.Clock.awake.now(io);
    try z2.report.write(stdout, result, format);
    try stdout.flush();
    if (result.timings) |t| {
        const report_ns: u64 = @intCast(@max(report_start.durationTo(Io.Clock.awake.now(io)).toNanoseconds(), 0));
        printTimings(t, report_ns);
    }

    if (result.findings.len > 0) std.process.exit(1);
}

/// Prints the `--timings` breakdown to stderr: one line per stage with wall
/// time in milliseconds (one decimal), the number of concurrent tasks the
/// stage spawned ("-" for serial stages), and the bytes it processed.
fn printTimings(t: z2.scanner.Timings, report_ns: u64) void {
    const total_ns = t.manifest_ns + t.layers_ns + t.inventory_ns + t.match_ns + report_ns;
    std.debug.print("timings:\n  {s:<10} {s:>10} {s:>6} {s:>12}\n", .{ "stage", "ms", "tasks", "bytes" });
    printStage("manifest", t.manifest_ns, null, null);
    printStage("layers", t.layers_ns, t.layer_tasks, t.bytes_extracted);
    printStage("inventory", t.inventory_ns, null, null);
    printStage("match", t.match_ns, t.osv_tasks, null);
    printStage("report", report_ns, null, null);
    printStage("total", total_ns, null, null);
    std.debug.print("  arena bytes allocated: {d}\n", .{t.alloc_bytes});
}

fn printStage(name: []const u8, ns: u64, tasks: ?usize, bytes: ?u64) void {
    const ms = @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
    std.debug.print("  {s:<10} {d:>10.1} ", .{ name, ms });
    if (tasks) |n| std.debug.print("{d:>6} ", .{n}) else std.debug.print("{s:>6} ", .{"-"});
    if (bytes) |n| std.debug.print("{d:>12}\n", .{n}) else std.debug.print("{s:>12}\n", .{"-"});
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
