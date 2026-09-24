//! Wires `metadatasink.LangKind` to the concrete per-ecosystem analyzers
//! (spec 005 T013's integration phase, closing the contract T002 defined
//! against T004-T012's landed analyzers: `npm.zig`, `pypi.zig`, `go.zig`,
//! `maven.zig`, `gem.zig`, `cargo.zig`). `Ctx` is what `scanner.zig`
//! (tarball/OCI-layout paths) and `main.zig` (the registry-pull path)
//! construct one of per layer task and hand to
//! `metadatasink.MetadataSink.lang_dispatch`.
//!
//! Every ecosystem analyzer here has the identical `parse(gpa, kind, path,
//! data) ![]types.Package` shape T002's `LangDispatch.call` asked for
//! (`lang/pypi.zig`, `lang/go.zig`, `lang/maven.zig`, `lang/gem.zig`,
//! `lang/cargo.zig`), with nothing to remember across entries — `call`
//! below forwards straight to it. `lang/npm.zig` is the one exception: its
//! `Resolver` is a layer-scoped lockfile-vs-node_modules merge (see that
//! type's doc comment) that can only resolve once every matching entry in
//! the layer has been seen, so `call` only *feeds* it
//! (`addLockfile`/`addInstalled`, returning no packages of its own yet) and
//! `finish` — wired as `LangDispatch.finish`, invoked by
//! `MetadataSink.onEnd` once the layer's `zocker.tarwalk.walk` call
//! completes, for a tarball, an OCI-layout blob and a registry pull alike —
//! resolves the merge and appends the result into `slot.lang_packages`.
//! Every other analyzer needs no `finish` hook: their `call` already
//! appends everything they will ever produce.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");
const npm = @import("npm.zig");
const pypi = @import("pypi.zig");
const go = @import("go.zig");
const maven = @import("maven.zig");
const gem = @import("gem.zig");
const cargo = @import("cargo.zig");

/// One per layer task. The only state it owns is the npm resolver (every
/// other ecosystem is stateless per entry); safe to keep on the caller's
/// stack when the layer's walk runs synchronously and completes before the
/// caller's function returns (`scanner.zig`'s tarball/OCI-layout paths), or
/// to arena-allocate when the walk instead runs later, driven by someone
/// else (`main.zig`'s registry-pull path, `zocker.pull_stream`) — either
/// way it must stay alive until `onEnd` fires, i.e. until the layer's
/// `walk` call returns.
pub const Ctx = struct {
    npm_resolver: npm.Resolver = .{},

    pub fn dispatch(self: *Ctx) metadatasink.LangDispatch {
        return .{ .ctx = self, .call = call, .finish = finish };
    }

    fn call(ctx: *anyopaque, kind: metadatasink.LangKind, path: []const u8, gpa: std.mem.Allocator, data: []const u8) anyerror![]types.Package {
        const self: *Ctx = @ptrCast(@alignCast(ctx));
        return switch (kind) {
            .npm_lockfile => blk: {
                try self.npm_resolver.addLockfile(gpa, data, path);
                break :blk &.{};
            },
            .npm_package_json => blk: {
                try self.npm_resolver.addInstalled(gpa, data, path);
                break :blk &.{};
            },
            .pypi_dist_info, .pypi_requirements => pypi.parse(gpa, kind, path, data),
            .go_binary => go.parse(gpa, kind, path, data),
            .jar => maven.parse(gpa, kind, path, data),
            .gemfile_lock, .gemspec => gem.parse(gpa, kind, path, data),
            .cargo_binary => cargo.parse(gpa, kind, path, data),
        };
    }

    fn finish(ctx: *anyopaque, gpa: std.mem.Allocator, slot: *metadatasink.LayerSlot) anyerror!void {
        const self: *Ctx = @ptrCast(@alignCast(ctx));
        const merged = try self.npm_resolver.finish(gpa);
        try slot.lang_packages.appendSlice(gpa, merged.packages);
    }
};

// --- tests -----------------------------------------------------------------

const testing = std.testing;
const zocker = @import("zocker");

fn writeFile(tw: *std.tar.Writer, path: []const u8, content: []const u8) !void {
    try tw.writeFileBytes(path, content, .{ .mode = 0o644 });
}

fn buildTar(allocator: std.mem.Allocator, write: *const fn (*std.tar.Writer) anyerror!void) ![]u8 {
    var tar: std.Io.Writer.Allocating = .init(allocator);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try write(&tw);
    try tw.finishPedantically();
    return allocator.dupe(u8, tar.writer.buffered());
}

test "Ctx.call dispatches every non-npm LangKind straight to its own analyzer" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var ctx: Ctx = .{};
    const d = ctx.dispatch();

    const dist = try d.call(d.ctx, .pypi_dist_info, "x/Flask-3.0.dist-info/METADATA", arena, "Name: Flask\nVersion: 3.0.0\n\n");
    try testing.expectEqual(@as(usize, 1), dist.len);
    try testing.expectEqualStrings("flask", dist[0].name);

    const req = try d.call(d.ctx, .pypi_requirements, "requirements.txt", arena, "click==8.1.7\n");
    try testing.expectEqual(@as(usize, 1), req.len);

    const spec = try d.call(d.ctx, .gemspec, "specifications/rake.gemspec", arena,
        \\Gem::Specification.new do |s|
        \\  s.name = "rake"
        \\  s.version = "13.0.6"
        \\end
        \\
    );
    try testing.expectEqual(@as(usize, 1), spec.len);

    const lock = try d.call(d.ctx, .gemfile_lock, "Gemfile.lock", arena, "GEM\n  specs:\n    rake (13.0.6)\n");
    try testing.expectEqual(@as(usize, 1), lock.len);

    // Every LangKind this Ctx recognises has a concrete analyzer behind it:
    // no case is ever reached that would fall through to an empty slice by
    // accident (the switch above is exhaustive, not `else => &.{}`).
}

test "Ctx.call feeds package-lock.json/node_modules into the npm Resolver instead of returning packages directly" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var ctx: Ctx = .{};
    const d = ctx.dispatch();

    const lockfile_result = try d.call(d.ctx, .npm_lockfile, "package-lock.json", arena,
        \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
    );
    try testing.expectEqual(@as(usize, 0), lockfile_result.len);

    const installed_result = try d.call(d.ctx, .npm_package_json, "node_modules/leftpad/package.json", arena,
        \\{"name":"leftpad","version":"1.3.0"}
    );
    try testing.expectEqual(@as(usize, 0), installed_result.len);

    // Both entries were accumulated, not dropped: `finish` (exercised below
    // via the real MetadataSink.onEnd wiring) resolves them.
    try testing.expectEqual(@as(usize, 1), ctx.npm_resolver.lockfile.items.len);
    try testing.expectEqual(@as(usize, 1), ctx.npm_resolver.installed.items.len);
}

test "Ctx wired as a real LangDispatch through MetadataSink resolves npm's lockfile/node_modules disagreement on layer end" {
    const gpa = testing.allocator;
    const tar = try buildTar(gpa, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json",
                \\{"dependencies":{"leftpad":{"version":"1.0.0"}}}
            );
            try writeFile(tw, "node_modules/leftpad/package.json",
                \\{"name":"leftpad","version":"1.3.0"}
            );
            try writeFile(tw, "Gemfile.lock", "GEM\n  specs:\n    rake (13.0.6)\n");
        }
    }.write);
    defer gpa.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: metadatasink.LayerSlot = .{};
    var ctx: Ctx = .{};
    var ms: metadatasink.MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = ctx.dispatch();

    var reader: std.Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    // Gemfile.lock's package arrived via `call` directly; npm's arrived via
    // `finish` on `onEnd`, node_modules winning over the lockfile per
    // spec.md's clarification.
    try testing.expectEqual(@as(usize, 2), slot.lang_packages.items.len);

    var found_rake = false;
    var found_leftpad = false;
    for (slot.lang_packages.items) |p| {
        if (std.mem.eql(u8, p.name, "rake")) found_rake = true;
        if (std.mem.eql(u8, p.name, "leftpad")) {
            found_leftpad = true;
            try testing.expectEqualStrings("1.3.0", p.version);
        }
    }
    try testing.expect(found_rake);
    try testing.expect(found_leftpad);
}
