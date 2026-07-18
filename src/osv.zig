//! Client for the OSV.dev vulnerability database (https://osv.dev).

const std = @import("std");
const Io = std.Io;
const types = @import("types.zig");

pub const querybatch_url = "https://api.osv.dev/v1/querybatch";

const Query = struct {
    package: struct {
        name: []const u8,
        ecosystem: []const u8,
    },
    version: []const u8,
};

const Payload = struct { queries: []const Query };

const VulnRef = struct {
    id: []const u8 = "",
    modified: []const u8 = "",
};

const QueryResult = struct {
    vulns: ?[]const VulnRef = null,
    next_page_token: ?[]const u8 = null,
};

const BatchResponse = struct { results: []const QueryResult };

/// Queries OSV.dev for all `packages` in a single querybatch request and
/// returns findings for packages with at least one known vulnerability.
/// All results are allocated from `arena`. Threadsafe as long as each caller
/// passes its own arena.
pub fn queryBatch(
    arena: std.mem.Allocator,
    io: Io,
    packages: []const types.Package,
) ![]types.Finding {
    if (packages.len == 0) return &.{};

    const queries = try arena.alloc(Query, packages.len);
    for (packages, queries) |pkg, *q| {
        q.* = .{
            .package = .{ .name = pkg.name, .ecosystem = pkg.ecosystem.osvName() },
            .version = pkg.version,
        };
    }
    const body = try std.json.Stringify.valueAlloc(arena, Payload{ .queries = queries }, .{});

    var client: std.http.Client = .{ .allocator = arena, .io = io };
    defer client.deinit();

    var response: Io.Writer.Allocating = .init(arena);
    const result = try client.fetch(.{
        .location = .{ .url = querybatch_url },
        .method = .POST,
        .payload = body,
        .headers = .{ .content_type = .{ .override = "application/json" } },
        .response_writer = &response.writer,
    });
    if (result.status != .ok) {
        std.log.err("OSV querybatch returned {d}: {s}", .{
            @intFromEnum(result.status),
            response.written(),
        });
        return error.OsvRequestFailed;
    }

    const parsed = try std.json.parseFromSliceLeaky(BatchResponse, arena, response.written(), .{
        .ignore_unknown_fields = true,
    });
    if (parsed.results.len != packages.len) return error.OsvResultCountMismatch;

    var findings: std.ArrayList(types.Finding) = .empty;
    for (packages, parsed.results) |pkg, res| {
        const vulns = res.vulns orelse continue;
        if (vulns.len == 0) continue;
        // TODO: follow next_page_token for packages with many vulnerabilities.
        const out = try arena.alloc(types.Vulnerability, vulns.len);
        for (vulns, out) |v, *o| o.* = .{ .id = v.id, .modified = v.modified };
        try findings.append(arena, .{ .package = pkg, .vulns = out });
    }
    return findings.toOwnedSlice(arena);
}
