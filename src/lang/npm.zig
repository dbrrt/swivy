//! npm ecosystem analyzer (spec 005 T004): `package-lock.json` (v1, v2, v3)
//! and `node_modules/<name>/package.json` (the installed-package fallback
//! when no lockfile is present in the layer). Each parse function here is a
//! pure function of one entry's bytes, tolerant of malformed records,
//! exactly like `pkgdb.zig`'s `parseApkInstalled`/`parseDpkgStatus`.
//!
//! ## `parse` — the `metadatasink.LangDispatch`-shaped entry point
//!
//! `parse(gpa, kind, path, data)` matches one file at a time, which is all
//! `LangDispatch.call` ever gives an analyzer (one entry, streamed, no
//! memory of any other entry in the layer). That is enough for
//! `.npm_lockfile` and `.npm_package_json` individually, but spec.md's
//! clarification on lockfile-vs-`node_modules` disagreement ("prefer
//! `node_modules`, report both counts") is a cross-entry decision: it can
//! only be made once every `package-lock.json` *and* every
//! `node_modules/*/package.json` in the layer has been seen. `parse` alone
//! cannot do that — see `Resolver` below, which is the piece a future
//! integration phase (this wave's T014, wiring `lang_packages` into
//! `scanner.zig`'s merged inventory) will drive instead of calling `parse`
//! directly for npm, e.g. as the `ctx` behind a per-layer `LangDispatch`.
//!
//! ## `Resolver` — the cross-entry lockfile/node_modules merge
//!
//! `Resolver` accumulates every lockfile-resolved and node_modules-installed
//! package added during one layer's walk (`addLockfile`/`addInstalled`,
//! called once per matching entry as it streams), then `finish` merges them:
//! for any package name `node_modules` actually installed, its installed
//! version(s) win (kept exactly as found, each with its own path — spec.md's
//! "vendored copies at different paths and versions" edge case); a lockfile
//! entry only contributes when `node_modules` has nothing under that name at
//! all (e.g. a pruned dev dependency). `Resolver.Merged`'s two count fields
//! are the "report both counts" side channel the clarification asks for —
//! a return struct field, inspectable directly by a test (see this file's
//! "disagreement" test below) without needing to reverse-engineer which
//! packages in the merged list came from which source.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// `node_modules/<name>/package.json` or `node_modules/@scope/<name>/package.json`,
/// possibly nested (`node_modules/a/node_modules/b/...`) — the innermost
/// `node_modules/` wins, same rule `metadatasink.isNodeModulesPackageJson`
/// already applies when *classifying* the path; `packages` object keys in a
/// v2/v3 lockfile use the identical shape, minus the trailing
/// `/package.json`, so this is reused for both.
/// FR-005: npm names are normalised to lower-case before matching. The
/// registry itself enforces all-lowercase names (including the `@scope/`
/// part) at publish time, so a well-formed lockfile/`package.json` is
/// already lower-case in practice — this is a defensive normalisation for
/// the rest (a hand-edited file, an old/private registry that didn't
/// enforce it) so a casing mismatch can never silently miss a match
/// against OSV.dev's (lower-case) npm ecosystem names.
fn normalizeName(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, name.len);
    for (name, 0..) |c, i| out[i] = std.ascii.toLower(c);
    return out;
}

fn lastNodeModulesSegment(key: []const u8) ?[]const u8 {
    const marker = "node_modules/";
    const idx = std.mem.lastIndexOf(u8, key, marker) orelse return null;
    const rest = key[idx + marker.len ..];
    if (rest.len == 0) return null;
    return rest;
}

/// Parses `package-lock.json` (v1's nested `dependencies` object, or v2/v3's
/// flat `packages` object keyed by `node_modules/<path>`) into resolved
/// packages. A structurally invalid document (bad JSON, wrong top-level
/// shape) yields an empty list rather than an error — tolerant of malformed
/// records, matching `pkgdb.zig`'s parsers. `manifest_path` is used as every
/// v1 package's `Package.path` (v1's nested `dependencies` object carries no
/// per-package location of its own); v2/v3 packages use their own
/// `packages` key instead, which is more precise (FR-006).
pub fn parseLockfile(gpa: std.mem.Allocator, data: []const u8, manifest_path: []const u8) ![]types.Package {
    var parsed = std.json.parseFromSlice(std.json.Value, gpa, data, .{}) catch return &.{};
    defer parsed.deinit();
    if (parsed.value != .object) return &.{};

    var out: std.ArrayList(types.Package) = .empty;
    errdefer out.deinit(gpa);

    if (parsed.value.object.get("packages")) |packages_val| {
        if (packages_val == .object) {
            var it = packages_val.object.iterator();
            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                if (key.len == 0) continue; // the root package itself, not a dependency
                const name = lastNodeModulesSegment(key) orelse continue;
                if (entry.value_ptr.* != .object) continue;
                if (isDevDependency(entry.value_ptr.*.object)) continue;
                const version_val = entry.value_ptr.*.object.get("version") orelse continue;
                if (version_val != .string) continue;
                try out.append(gpa, .{
                    .name = try normalizeName(gpa, name),
                    .version = try gpa.dupe(u8, version_val.string),
                    .ecosystem = .npm,
                    .path = try gpa.dupe(u8, key),
                });
            }
            return out.toOwnedSlice(gpa);
        }
    }

    if (parsed.value.object.get("dependencies")) |deps_val| {
        try walkV1Dependencies(gpa, deps_val, manifest_path, &out);
    }
    return out.toOwnedSlice(gpa);
}

/// v1 lockfiles nest a sub-dependency's own resolution under its parent's
/// `dependencies` object (recursively, to whatever depth npm flattened or
/// didn't) — walked fully so a version pinned only at a nested level isn't
/// missed.
fn walkV1Dependencies(
    gpa: std.mem.Allocator,
    deps_val: std.json.Value,
    manifest_path: []const u8,
    out: *std.ArrayList(types.Package),
) !void {
    if (deps_val != .object) return;
    var it = deps_val.object.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (entry.value_ptr.* != .object) continue;
        const obj = entry.value_ptr.*.object;
        if (isDevDependency(obj)) continue;
        if (obj.get("version")) |version_val| {
            if (version_val == .string) {
                try out.append(gpa, .{
                    .name = try normalizeName(gpa, name),
                    .version = try gpa.dupe(u8, version_val.string),
                    .ecosystem = .npm,
                    .path = try gpa.dupe(u8, manifest_path),
                });
            }
        }
        if (obj.get("dependencies")) |nested| try walkV1Dependencies(gpa, nested, manifest_path, out);
    }
}

/// `"dev": true` marks a lockfile entry (v1 `dependencies` and v2/v3
/// `packages` alike) as reachable only through `devDependencies`. Such a
/// package is not part of what the lockfile installs for production
/// (`npm ci --omit=dev`) and Trivy skips it by default too (its
/// `--include-dev-deps` opt-in is the only way to see one); spec 007 T005
/// found a vendored `package-lock.json` inside the golang image turning
/// 116 webpack build-tool entries into swivy-only packages. `devOptional`
/// (dev *or* optional) is kept: it may well be installed.
fn isDevDependency(obj: std.json.ObjectMap) bool {
    const dev = obj.get("dev") orelse return false;
    return dev == .bool and dev.bool;
}

/// Parses one `node_modules/<name>/package.json`'s declared `name`+`version`.
/// `null` for anything missing either field or not a JSON object — an
/// installed package directory without a usable manifest is silently
/// dropped, not an error.
pub fn parsePackageJson(gpa: std.mem.Allocator, data: []const u8) !?types.Package {
    var parsed = std.json.parseFromSlice(std.json.Value, gpa, data, .{}) catch return null;
    defer parsed.deinit();
    if (parsed.value != .object) return null;
    const name_val = parsed.value.object.get("name") orelse return null;
    const version_val = parsed.value.object.get("version") orelse return null;
    if (name_val != .string or version_val != .string) return null;
    if (name_val.string.len == 0 or version_val.string.len == 0) return null;
    return .{
        .name = try normalizeName(gpa, name_val.string),
        .version = try gpa.dupe(u8, version_val.string),
        .ecosystem = .npm,
    };
}

/// The `metadatasink.LangDispatch`-shaped entry point for a single entry.
/// See this file's top doc comment for why the lockfile-vs-node_modules
/// merge (`Resolver`) is a separate, stateful piece this function does not
/// (and structurally cannot) perform by itself.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .npm_lockfile => parseLockfile(gpa, data, path),
        .npm_package_json => blk: {
            var pkg = try parsePackageJson(gpa, data) orelse break :blk &.{};
            pkg.path = try gpa.dupe(u8, path);
            const out = try gpa.alloc(types.Package, 1);
            out[0] = pkg;
            break :blk out;
        },
        else => &.{},
    };
}

/// Accumulates a layer's npm findings across every `package-lock.json` and
/// `node_modules/*/package.json` entry seen, then resolves the
/// lockfile-vs-`node_modules` preference (spec.md's clarification) in one
/// place. See this file's top doc comment.
pub const Resolver = struct {
    lockfile: std.ArrayList(types.Package) = .empty,
    installed: std.ArrayList(types.Package) = .empty,

    /// Call once per `package-lock.json` entry found in the layer (normally
    /// just one, but a monorepo image could have more than one at different
    /// paths — each contributes independently).
    pub fn addLockfile(self: *Resolver, gpa: std.mem.Allocator, data: []const u8, manifest_path: []const u8) !void {
        const pkgs = try parseLockfile(gpa, data, manifest_path);
        defer gpa.free(pkgs); // container only — elements are copied by value below, keeping their strings alive
        try self.lockfile.appendSlice(gpa, pkgs);
    }

    /// Call once per `node_modules/<name>/package.json` entry found in the
    /// layer.
    pub fn addInstalled(self: *Resolver, gpa: std.mem.Allocator, data: []const u8, entry_path: []const u8) !void {
        var pkg = try parsePackageJson(gpa, data) orelse return;
        pkg.path = try gpa.dupe(u8, entry_path);
        try self.installed.append(gpa, pkg);
    }

    pub const Merged = struct {
        packages: []types.Package,
        /// How many packages `addLockfile` resolved in total, before the
        /// node_modules-preference merge — spec.md's clarification's "report
        /// both counts", first half.
        lockfile_resolved_count: usize,
        /// How many packages `addInstalled` found actually installed under
        /// `node_modules/` — second half of "report both counts".
        node_modules_installed_count: usize,
    };

    /// Merges everything added so far. Every `node_modules`-installed
    /// package is kept as-is (including more than one path for the same
    /// name, e.g. nested/vendored copies — spec.md's separate "vendored
    /// copies at different paths" edge case, which is not the same thing as
    /// a lockfile/node_modules disagreement and must not be collapsed by
    /// this merge). A lockfile-resolved package is included only when
    /// `node_modules` had no installed copy at all under that name — when
    /// both exist, `node_modules`'s installed version(s) win, exactly as
    /// spec.md's clarification requires, while `lockfile_resolved_count`
    /// still reports how many the lockfile alone would have produced, so
    /// the disagreement is never silently invisible.
    ///
    /// Consumes the resolver's accumulated state: a superseded
    /// lockfile-resolved package (one `node_modules` also covers) is freed
    /// here rather than carried into `Merged.packages`, since nothing else
    /// will ever reach it — call `finish` at most once per `Resolver`.
    pub fn finish(self: *Resolver, gpa: std.mem.Allocator) !Merged {
        var installed_names: std.StringHashMap(void) = .init(gpa);
        defer installed_names.deinit();
        for (self.installed.items) |pkg| try installed_names.put(pkg.name, {});

        var out: std.ArrayList(types.Package) = .empty;
        errdefer out.deinit(gpa);
        try out.appendSlice(gpa, self.installed.items);
        for (self.lockfile.items) |pkg| {
            if (installed_names.contains(pkg.name)) {
                gpa.free(pkg.name);
                gpa.free(pkg.version);
                if (pkg.path.len > 0) gpa.free(pkg.path);
                continue;
            }
            try out.append(gpa, pkg);
        }

        return .{
            .packages = try out.toOwnedSlice(gpa),
            .lockfile_resolved_count = self.lockfile.items.len,
            .node_modules_installed_count = self.installed.items.len,
        };
    }
};

// --- tests ---------------------------------------------------------------

const testing = std.testing;

fn readFixture(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    return gpa.dupe(u8, out.written());
}

fn freePkgs(gpa: std.mem.Allocator, pkgs: []types.Package) void {
    for (pkgs) |p| {
        gpa.free(p.name);
        gpa.free(p.version);
        if (p.path.len > 0) gpa.free(p.path);
    }
    gpa.free(pkgs);
}

test "parseLockfile v1 resolves nested dependencies" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/npm/lockfile-v1/package-lock.json");
    defer gpa.free(data);

    const pkgs = try parseLockfile(gpa, data, "package-lock.json");
    defer freePkgs(gpa, pkgs);

    try testing.expectEqual(@as(usize, 3), pkgs.len);
    var found_lodash = false;
    var found_wrap_ansi = false;
    var found_ansi_styles = false;
    for (pkgs) |p| {
        try testing.expectEqual(types.Ecosystem.npm, p.ecosystem);
        if (std.mem.eql(u8, p.name, "lodash")) {
            found_lodash = true;
            try testing.expectEqualStrings("4.17.21", p.version);
        }
        if (std.mem.eql(u8, p.name, "wrap-ansi")) {
            found_wrap_ansi = true;
            try testing.expectEqualStrings("7.0.0", p.version);
        }
        if (std.mem.eql(u8, p.name, "ansi-styles")) {
            found_ansi_styles = true;
            try testing.expectEqualStrings("4.3.0", p.version);
        }
    }
    try testing.expect(found_lodash and found_wrap_ansi and found_ansi_styles);
}

test "parseLockfile v2/v3 resolves the packages object, including scoped names" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/npm/lockfile-v2/package-lock.json");
    defer gpa.free(data);

    const pkgs = try parseLockfile(gpa, data, "package-lock.json");
    defer freePkgs(gpa, pkgs);

    try testing.expectEqual(@as(usize, 2), pkgs.len);
    var found_lodash = false;
    var found_babel = false;
    for (pkgs) |p| {
        if (std.mem.eql(u8, p.name, "lodash")) {
            found_lodash = true;
            try testing.expectEqualStrings("4.17.21", p.version);
            try testing.expectEqualStrings("node_modules/lodash", p.path);
        }
        if (std.mem.eql(u8, p.name, "@babel/core")) {
            found_babel = true;
            try testing.expectEqualStrings("7.24.0", p.version);
            try testing.expectEqualStrings("node_modules/@babel/core", p.path);
        }
    }
    try testing.expect(found_lodash and found_babel);
}

test "parseLockfile skips dev-only entries in v1 and v2/v3 shapes (spec 007 T005)" {
    const gpa = testing.allocator;

    const v1 =
        \\{ "lockfileVersion": 1, "dependencies": {
        \\    "d3-color": { "version": "1.4.1" },
        \\    "webpack": { "version": "5.65.0", "dev": true,
        \\                 "dependencies": { "acorn": { "version": "8.6.0", "dev": true } } },
        \\    "optional-thing": { "version": "1.0.0", "dev": false }
        \\} }
    ;
    const v1_pkgs = try parseLockfile(gpa, v1, "package-lock.json");
    defer freePkgs(gpa, v1_pkgs);
    try testing.expectEqual(@as(usize, 2), v1_pkgs.len);
    for (v1_pkgs) |p| try testing.expect(!std.mem.eql(u8, p.name, "webpack") and !std.mem.eql(u8, p.name, "acorn"));

    const v2 =
        \\{ "lockfileVersion": 2, "packages": {
        \\    "": { "name": "root", "version": "0.0.0" },
        \\    "node_modules/d3-color": { "version": "1.4.1" },
        \\    "node_modules/webpack": { "version": "5.65.0", "dev": true },
        \\    "node_modules/fsevents": { "version": "2.3.2", "devOptional": true }
        \\} }
    ;
    const v2_pkgs = try parseLockfile(gpa, v2, "package-lock.json");
    defer freePkgs(gpa, v2_pkgs);
    try testing.expectEqual(@as(usize, 2), v2_pkgs.len);
    var found_fsevents = false;
    for (v2_pkgs) |p| {
        try testing.expect(!std.mem.eql(u8, p.name, "webpack"));
        if (std.mem.eql(u8, p.name, "fsevents")) found_fsevents = true;
    }
    try testing.expect(found_fsevents);
}

test "parseLockfile tolerates malformed JSON" {
    const gpa = testing.allocator;
    const pkgs = try parseLockfile(gpa, "{ not valid json", "package-lock.json");
    defer gpa.free(pkgs);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parsePackageJson reads name and version" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/npm/node-modules-only/node_modules/lodash/package.json");
    defer gpa.free(data);

    const pkg = (try parsePackageJson(gpa, data)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    try testing.expectEqualStrings("lodash", pkg.name);
    try testing.expectEqualStrings("4.17.21", pkg.version);
    try testing.expectEqual(types.Ecosystem.npm, pkg.ecosystem);
}

test "parsePackageJson reads a scoped package name" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const data = try readFixture(gpa, io, "testdata/lang/npm/node-modules-only/node_modules/@scope/pkg/package.json");
    defer gpa.free(data);

    const pkg = (try parsePackageJson(gpa, data)).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    try testing.expectEqualStrings("@scope/pkg", pkg.name);
    try testing.expectEqualStrings("2.0.0", pkg.version);
}

test "parsePackageJson lower-cases a mixed-case name (FR-005)" {
    const gpa = testing.allocator;
    const pkg = (try parsePackageJson(gpa, "{\"name\": \"@Scope/MyPackage\", \"version\": \"1.0.0\"}")).?;
    defer gpa.free(pkg.name);
    defer gpa.free(pkg.version);
    try testing.expectEqualStrings("@scope/mypackage", pkg.name);
}

test "parseLockfile lower-cases names from both v1 and v2/v3 shapes (FR-005)" {
    const gpa = testing.allocator;
    {
        const pkgs = try parseLockfile(gpa, "{\"dependencies\":{\"Foo-Bar\":{\"version\":\"1.0.0\"}}}", "package-lock.json");
        defer freePkgs(gpa, pkgs);
        try testing.expectEqualStrings("foo-bar", pkgs[0].name);
    }
    {
        const pkgs = try parseLockfile(gpa,
            \\{"packages":{"node_modules/@Scope/Thing":{"version":"1.0.0"}}}
        , "package-lock.json");
        defer freePkgs(gpa, pkgs);
        try testing.expectEqualStrings("@scope/thing", pkgs[0].name);
    }
}

test "parsePackageJson returns null when version is missing" {
    const gpa = testing.allocator;
    const pkg = try parsePackageJson(gpa, "{\"name\": \"incomplete\"}");
    try testing.expectEqual(@as(?types.Package, null), pkg);
}

test "parse dispatches by LangKind" {
    const gpa = testing.allocator;

    const lockfile_pkgs = try parse(gpa, .npm_lockfile, "package-lock.json", "{\"dependencies\":{\"foo\":{\"version\":\"1.0.0\"}}}");
    defer freePkgs(gpa, lockfile_pkgs);
    try testing.expectEqual(@as(usize, 1), lockfile_pkgs.len);
    try testing.expectEqualStrings("foo", lockfile_pkgs[0].name);
    try testing.expectEqualStrings("package-lock.json", lockfile_pkgs[0].path);

    const pj_pkgs = try parse(gpa, .npm_package_json, "node_modules/bar/package.json", "{\"name\":\"bar\",\"version\":\"2.0.0\"}");
    defer freePkgs(gpa, pj_pkgs);
    try testing.expectEqual(@as(usize, 1), pj_pkgs.len);
    try testing.expectEqualStrings("bar", pj_pkgs[0].name);
    try testing.expectEqualStrings("node_modules/bar/package.json", pj_pkgs[0].path);

    const other = try parse(gpa, .pypi_dist_info, "x", "y");
    try testing.expectEqual(@as(usize, 0), other.len);
}

test "Resolver prefers node_modules over the lockfile and reports both counts" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const lockfile_data = try readFixture(gpa, io, "testdata/lang/npm/disagreement/package-lock.json");
    defer gpa.free(lockfile_data);
    const installed_data = try readFixture(gpa, io, "testdata/lang/npm/disagreement/node_modules/leftpad/package.json");
    defer gpa.free(installed_data);

    var resolver: Resolver = .{};
    defer resolver.lockfile.deinit(gpa);
    defer resolver.installed.deinit(gpa);

    try resolver.addLockfile(gpa, lockfile_data, "package-lock.json");
    try resolver.addInstalled(gpa, installed_data, "node_modules/leftpad/package.json");

    const merged = try resolver.finish(gpa);
    defer freePkgs(gpa, merged.packages);

    // The lockfile says 1.0.0; node_modules actually has 1.3.0 installed —
    // node_modules wins.
    try testing.expectEqual(@as(usize, 1), merged.packages.len);
    try testing.expectEqualStrings("leftpad", merged.packages[0].name);
    try testing.expectEqualStrings("1.3.0", merged.packages[0].version);

    // Both counts are still visible even though only one package survived
    // the merge — the disagreement is never silently invisible.
    try testing.expectEqual(@as(usize, 1), merged.lockfile_resolved_count);
    try testing.expectEqual(@as(usize, 1), merged.node_modules_installed_count);
}

test "Resolver falls back to the lockfile for a name node_modules never installed" {
    const gpa = testing.allocator;
    var resolver: Resolver = .{};
    defer resolver.lockfile.deinit(gpa);
    defer resolver.installed.deinit(gpa);

    try resolver.addLockfile(gpa, "{\"dependencies\":{\"devtool\":{\"version\":\"9.9.9\"}}}", "package-lock.json");
    // No addInstalled call at all: node_modules had nothing for this layer
    // (e.g. a production install that pruned dev dependencies).

    const merged = try resolver.finish(gpa);
    defer freePkgs(gpa, merged.packages);

    try testing.expectEqual(@as(usize, 1), merged.packages.len);
    try testing.expectEqualStrings("devtool", merged.packages[0].name);
    try testing.expectEqualStrings("9.9.9", merged.packages[0].version);
    try testing.expectEqual(@as(usize, 1), merged.lockfile_resolved_count);
    try testing.expectEqual(@as(usize, 0), merged.node_modules_installed_count);
}
