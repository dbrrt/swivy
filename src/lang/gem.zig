//! RubyGems ecosystem analyzer (spec 005 T010): `Gemfile.lock`'s `GEM`
//! source block (the `specs:` list) and `specifications/*.gemspec` (a
//! Ruby-syntax file installed alongside every gem, read for its
//! `Gem::Specification.new` name/version assignments). Each parse function
//! here is a pure function of one entry's bytes, tolerant of malformed
//! records, exactly like `pkgdb.zig`'s `parseApkInstalled`/`parseDpkgStatus`
//! and `lang/npm.zig`'s `parseLockfile`/`parsePackageJson`.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// `parse(gpa, kind, path, data)` — the `metadatasink.LangDispatch`-shaped
/// entry point a future integration phase (this wave's T014) wires up as
/// `LangDispatch.call` for `.gemfile_lock`/`.gemspec`. Every other `LangKind`
/// yields an empty slice: this file only ever gets called with one of the
/// two it classifies, but the switch stays exhaustive-by-`else` so it keeps
/// compiling if `LangKind` grows further kinds this analyzer doesn't own.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .gemfile_lock => parseGemfileLock(gpa, path, data),
        .gemspec => blk: {
            const pkg = try parseGemspec(gpa, path, data) orelse break :blk &.{};
            const out = try gpa.alloc(types.Package, 1);
            out[0] = pkg;
            break :blk out;
        },
        else => &.{},
    };
}

/// Parses a `Gemfile.lock`'s `GEM` (or `GIT`/`PATH`) source block's
/// `specs:` list: every line at exactly `specs:`'s own indent + 2 spaces is
/// a resolved gem, formatted `name (version)`; every more-deeply-indented
/// line beneath it is that gem's *own* dependency listing (bundler prints
/// these directly under the gem they belong to, not as separate specs) and
/// MUST NOT be counted as a package in its own right — this is the exact
/// case spec.md's fixture note asks for. A blank line ends the current
/// `specs:` block (there can be more than one — `GEM`, `GIT` and `PATH`
/// sources each get their own — so parsing isn't anchored to a single `GEM`
/// header, just to indentation under whichever `specs:` line it's under).
///
/// Tolerant of malformed records: a `specs:`-indent line that isn't
/// `name (version)` shaped (no `(`, or doesn't end in `)`) is skipped, not
/// an error — the rest of the file still parses.
pub fn parseGemfileLock(gpa: std.mem.Allocator, path: []const u8, data: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var specs_indent: ?usize = null;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");

        var indent: usize = 0;
        while (indent < line.len and line[indent] == ' ') : (indent += 1) {}
        if (indent == line.len) {
            // Blank (or all-whitespace) line: ends whatever specs: block
            // was open, per bundler's own formatting (each source block is
            // blank-line separated).
            specs_indent = null;
            continue;
        }
        const stripped = line[indent..];

        if (specs_indent) |si| {
            if (indent < si) specs_indent = null;
        }

        if (specs_indent == null) {
            if (std.mem.eql(u8, stripped, "specs:")) specs_indent = indent + 2;
            continue;
        }

        if (indent > specs_indent.?) continue; // a nested dependency line, not a package.

        // indent == specs_indent.?: a "name (version)" spec entry.
        const spec = parseSpecLine(stripped) orelse continue;
        try packages.append(gpa, .{
            .name = try gpa.dupe(u8, spec.name),
            .version = try gpa.dupe(u8, spec.version),
            .ecosystem = .rubygems,
            .path = try gpa.dupe(u8, path),
        });
    }

    return packages.toOwnedSlice(gpa);
}

/// Splits a `specs:`-indent line `"name (version)"` into its two parts.
/// Returns `null` for anything that doesn't have that shape (no `(`, or
/// doesn't end in `)`, or either side is empty) — the caller treats that as
/// a skippable malformed record, not an error. `version` is returned as-is,
/// including any platform suffix bundler appends (e.g.
/// `"1.15.4-x86_64-linux"`) — this parser doesn't attempt to strip it.
fn parseSpecLine(s: []const u8) ?struct { name: []const u8, version: []const u8 } {
    if (!std.mem.endsWith(u8, s, ")")) return null;
    const open = std.mem.indexOfScalar(u8, s, '(') orelse return null;
    const name = std.mem.trimEnd(u8, s[0..open], " ");
    if (name.len == 0) return null;
    const version = s[open + 1 .. s.len - 1];
    if (version.len == 0) return null;
    return .{ .name = name, .version = version };
}

/// Parses a `specifications/<name>.gemspec` file for its
/// `Gem::Specification.new`'s `name =`/`version =` assignments. This is
/// deliberately not a Ruby parser (per this wave's plan — a targeted scan
/// for the common assignment forms, not a full grammar): it looks for
/// `.name = "<value>"`/`.version = "<value>"` anywhere in the file,
/// regardless of which local variable the spec block binds to (`s`, `spec`,
/// `gem`, ... all show up in real-world gemspecs), and regardless of a
/// trailing `.freeze` (`"rake".freeze` — the quote scan stops at the closing
/// quote, before `.freeze`, so it's transparent to this parser). Returns
/// `null` — a skippable "not a recognised gemspec", not an error — when
/// either assignment isn't found in this exact string-literal form, e.g. a
/// version built from `Gem::Version.new(...)` or a name computed from a
/// variable instead of a literal; per this wave's plan, those forms are
/// left for a follow-up rather than a full Ruby evaluator.
pub fn parseGemspec(gpa: std.mem.Allocator, path: []const u8, data: []const u8) !?types.Package {
    const name = extractAssignedString(data, "name") orelse return null;
    const version = extractAssignedString(data, "version") orelse return null;
    return .{
        .name = try gpa.dupe(u8, name),
        .version = try gpa.dupe(u8, version),
        .ecosystem = .rubygems,
        .path = try gpa.dupe(u8, path),
    };
}

/// Scans `data` for the first `.<key> = "<value>"` (or `'<value>'`)
/// assignment — e.g. `.name = "rake"` inside `s.name = "rake".freeze` — and
/// returns `<value>`. Requires the key to be immediately preceded by `.`
/// (so `required_ruby_version = ...` doesn't false-match `key = "version"`:
/// the char right before `version` there is `_`, not `.`) and immediately
/// followed by optional whitespace, a single `=` (not `==`, so an `if`
/// comparison elsewhere in the file can't be mistaken for an assignment),
/// optional whitespace, then a quote. Returns `null` if no match at all, or
/// every candidate match is shaped some other way (a non-literal RHS, a
/// `==` comparison, ...) — never an error, per this parser's "pattern-match
/// the common forms, skip gracefully on anything else" mandate.
fn extractAssignedString(data: []const u8, key: []const u8) ?[]const u8 {
    var search_from: usize = 0;
    while (std.mem.indexOfPos(u8, data, search_from, key)) |idx| {
        search_from = idx + key.len;
        if (idx == 0 or data[idx - 1] != '.') continue;

        var i = idx + key.len;
        while (i < data.len and (data[i] == ' ' or data[i] == '\t')) : (i += 1) {}
        if (i >= data.len or data[i] != '=') continue;
        i += 1;
        if (i < data.len and data[i] == '=') continue; // "==" comparison, not an assignment.
        while (i < data.len and (data[i] == ' ' or data[i] == '\t')) : (i += 1) {}
        if (i >= data.len) continue;

        const quote = data[i];
        if (quote != '"' and quote != '\'') continue;
        i += 1;
        const start = i;
        while (i < data.len and data[i] != quote) : (i += 1) {}
        if (i >= data.len) continue; // unterminated string on this candidate; try the next occurrence.
        return data[start..i];
    }
    return null;
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;

test "parseGemfileLock: GEM specs list, nested dependency lines not counted as packages" {
    const data =
        \\GEM
        \\  remote: https://rubygems.org/
        \\  specs:
        \\    activesupport (7.0.8)
        \\      concurrent-ruby (~> 1.0, >= 1.0.2)
        \\      i18n (>= 1.6, < 2)
        \\      minitest (>= 5.1)
        \\      tzinfo (~> 2.0)
        \\    concurrent-ruby (1.2.2)
        \\    tzinfo (2.0.6)
        \\      concurrent-ruby (~> 1.0)
        \\
        \\PLATFORMS
        \\  x86_64-linux
        \\
        \\DEPENDENCIES
        \\  activesupport
        \\
        \\BUNDLED WITH
        \\   2.4.6
        \\
    ;

    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGemfileLock(arena, "Gemfile.lock", data);

    try testing.expectEqual(@as(usize, 3), pkgs.len);
    try testing.expectEqualStrings("activesupport", pkgs[0].name);
    try testing.expectEqualStrings("7.0.8", pkgs[0].version);
    try testing.expectEqual(types.Ecosystem.rubygems, pkgs[0].ecosystem);
    try testing.expectEqualStrings("Gemfile.lock", pkgs[0].path);
    try testing.expectEqualStrings("concurrent-ruby", pkgs[1].name);
    try testing.expectEqualStrings("1.2.2", pkgs[1].version);
    try testing.expectEqualStrings("tzinfo", pkgs[2].name);
    try testing.expectEqualStrings("2.0.6", pkgs[2].version);
}

test "parseGemfileLock: platform-suffixed version and malformed spec lines are handled" {
    const data =
        \\GEM
        \\  specs:
        \\    nokogiri (1.15.4-x86_64-linux)
        \\    not a spec line at all
        \\    another-gem (2.0.0)
        \\
    ;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGemfileLock(arena, "Gemfile.lock", data);

    try testing.expectEqual(@as(usize, 2), pkgs.len);
    try testing.expectEqualStrings("nokogiri", pkgs[0].name);
    try testing.expectEqualStrings("1.15.4-x86_64-linux", pkgs[0].version);
    try testing.expectEqualStrings("another-gem", pkgs[1].name);
}

test "parseGemfileLock: empty/no specs section yields no packages, not an error" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGemfileLock(arena, "Gemfile.lock", "not a Gemfile.lock at all\n");
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parseGemspec: s.name/s.version with .freeze suffix" {
    const data =
        \\# -*- encoding: utf-8 -*-
        \\Gem::Specification.new do |s|
        \\  s.name = "rake".freeze
        \\  s.version = "13.0.6".freeze
        \\
        \\  s.required_ruby_version = Gem::Requirement.new(">= 2.3".freeze) if s.respond_to? :required_ruby_version=
        \\  s.summary = "Rake is a Make-like program".freeze
        \\end
        \\
    ;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkg = (try parseGemspec(arena, "specifications/rake-13.0.6.gemspec", data)).?;
    try testing.expectEqualStrings("rake", pkg.name);
    try testing.expectEqualStrings("13.0.6", pkg.version);
    try testing.expectEqual(types.Ecosystem.rubygems, pkg.ecosystem);
    try testing.expectEqualStrings("specifications/rake-13.0.6.gemspec", pkg.path);
}

test "parseGemspec: spec.name/spec.version, single-quoted, no .freeze" {
    const data =
        \\Gem::Specification.new do |spec|
        \\  spec.name = 'minitest'
        \\  spec.version = '5.20.0'
        \\end
        \\
    ;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkg = (try parseGemspec(arena, "specifications/minitest-5.20.0.gemspec", data)).?;
    try testing.expectEqualStrings("minitest", pkg.name);
    try testing.expectEqualStrings("5.20.0", pkg.version);
}

test "parseGemspec: version built from Gem::Version.new is not a recognised literal, skipped gracefully" {
    const data =
        \\Gem::Specification.new do |s|
        \\  s.name = "oddball"
        \\  s.version = Gem::Version.new("1.0")
        \\end
        \\
    ;
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqual(@as(?types.Package, null), try parseGemspec(arena, "x.gemspec", data));
}

test "parseGemspec: no Gem::Specification block at all yields null, not an error" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try testing.expectEqual(@as(?types.Package, null), try parseGemspec(arena, "x.gemspec", "not ruby at all\n"));
}

test "parse dispatches by LangKind" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const lock_pkgs = try parse(arena, .gemfile_lock, "Gemfile.lock", "GEM\n  specs:\n    rake (13.0.6)\n");
    try testing.expectEqual(@as(usize, 1), lock_pkgs.len);
    try testing.expectEqualStrings("rake", lock_pkgs[0].name);

    const spec_pkgs = try parse(arena, .gemspec, "specifications/rake.gemspec",
        \\Gem::Specification.new do |s|
        \\  s.name = "rake"
        \\  s.version = "13.0.6"
        \\end
        \\
    );
    try testing.expectEqual(@as(usize, 1), spec_pkgs.len);

    // Any other LangKind: not this analyzer's concern, empty slice, no error.
    const other = try parse(arena, .npm_lockfile, "package-lock.json", "{}");
    try testing.expectEqual(@as(usize, 0), other.len);
}

// --- fixture-driven test (testdata/lang/gem/, spec 005 T012) -------------

fn readFixture(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer file.close(io);
    var read_buffer: [64 * 1024]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    return gpa.dupe(u8, out.written());
}

test "fixture: testdata/lang/gem/Gemfile.lock" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "testdata/lang/gem/Gemfile.lock");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGemfileLock(arena, "Gemfile.lock", data);
    try testing.expectEqual(@as(usize, 3), pkgs.len);
    try testing.expectEqualStrings("activesupport", pkgs[0].name);
    try testing.expectEqualStrings("concurrent-ruby", pkgs[1].name);
    try testing.expectEqualStrings("tzinfo", pkgs[2].name);
}

test "fixture: testdata/lang/gem/specifications/rake.gemspec" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "testdata/lang/gem/specifications/rake.gemspec");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkg = (try parseGemspec(arena, "specifications/rake.gemspec", data)).?;
    try testing.expectEqualStrings("rake", pkg.name);
    try testing.expectEqualStrings("13.0.6", pkg.version);
}
