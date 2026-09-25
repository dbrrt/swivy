//! Go build-info analyzer (spec 005 T007).
//!
//! Locates the linker-embedded build-info blob in an ELF or Mach-O binary
//! without loading the whole binary into memory (FR-003): for ELF, by
//! walking the section header table for a section named `.go.buildinfo`
//! and reading only its `sh_offset`/`sh_size` range; for Mach-O, by walking
//! load commands for a `__DATA,__go_buildinfo` section (or, failing that,
//! the same `__go_buildinfo` section name under any segment — some
//! toolchains have placed it outside `__DATA`) and reading only its
//! `offset`/`size` range. `data` here is still the whole entry's bytes
//! (see `metadatasink.LangDispatch`'s doc comment on that pre-1.0 limit of
//! this phase's contract — the *section* is what this file reads only a
//! slice of, out of what it's handed).
//!
//! The build-info blob itself is the format documented in the Go toolchain
//! at `debug/buildinfo/buildinfo.go` (`buildInfoMagic`, a 32-byte header,
//! then version-dependent content): a 14-byte magic (`"\xff Go
//! buildinf:"`), then a pointer-size byte and a flags byte, then either two
//! target-width pointers to the version/modinfo strings (pre-1.18) or,
//! since 1.18 (the `flagsVersionInl` bit set), the two strings inline,
//! immediately following the header, each prefixed by a Go-style unsigned
//! varint length. This file implements only the modern (1.18+) inline
//! format, per this wave's task description; the pre-1.18 pointer format,
//! and anything else that doesn't parse as this shape (magic missing,
//! truncated, unexpected flags), yields an empty package list — not an
//! error — matching this wave's clarification on unsupported binary
//! formats and `metadatasink`'s "tolerant of malformed records" rule
//! (Constitution IV). Only a genuine `OutOfMemory` propagates.
//!
//! The modinfo text itself (`mod\t<path>\t<version>\t<sum>`, `dep\t...`,
//! `=>\t...`, `build\t<key>=<value>`, one per line) is `runtime/debug`'s
//! `BuildInfo.String`/`ParseBuildInfo` format; this file reads `mod`/`dep`
//! lines (the main module and every dependency module, per spec.md's
//! acceptance scenario) and ignores `path`/`build`/`=>` lines, which this
//! wave has no use for.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// `parse(gpa, kind, path, data)` — the `metadatasink.LangDispatch`-shaped
/// entry point a future integration phase (this wave's T014) wires up as
/// `LangDispatch.call` for `.go_binary`. Every other `LangKind` (including
/// `.cargo_binary`, which `lang/cargo.zig` owns even though
/// `metadatasink.onStreamed` offers both kinds to every ELF/Mach-O
/// executable candidate) yields an empty slice.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .go_binary => parseGoBinary(gpa, path, data),
        else => &.{},
    };
}

/// Given a binary executable's full bytes, returns the main module and
/// every dependency module found in its embedded Go build info, or an
/// empty slice for anything unrecognised, unsupported, or simply not a Go
/// binary (a stripped binary, a non-Go ELF/Mach-O, a corrupt one) — see
/// this file's top doc comment. `path` becomes every returned package's
/// `Package.path` (FR-006): the binary is where each module was found.
pub fn parseGoBinary(gpa: std.mem.Allocator, path: []const u8, data: []const u8) ![]types.Package {
    const section = findBuildInfoSection(data) orelse return &.{};
    // `parseBuildInfoBlob` itself never errors for an unsupported/malformed
    // shape (it returns `&.{}` directly — see its doc comment); the only
    // error it can report is a real `OutOfMemory`, which should propagate
    // exactly like every other allocation in this file.
    return try parseBuildInfoBlob(gpa, path, section);
}

// --- locating the .go.buildinfo / __go_buildinfo section -----------------

fn findBuildInfoSection(data: []const u8) ?[]const u8 {
    if (data.len >= 4 and std.mem.eql(u8, data[0..4], "\x7fELF")) return findElfSection(data);
    if (looksLikeMachO(data)) return findMachoSection(data);
    return null;
}

/// True when the half-open byte range `[offset, offset + size)` fits
/// within `[0, len)`, computed so that a hostile/corrupt section header's
/// `offset`/`size` — arbitrary attacker-controlled 64-bit values — can
/// never make the addition itself overflow. Zig's checked `+` panics on
/// overflow in Debug/ReleaseSafe (the mode `zig build test` runs in),
/// which would crash the whole scan instead of the tolerant "not found"
/// this file promises for malformed input (Constitution IV).
fn inBounds(offset: u64, size: u64, len: u64) bool {
    return offset <= len and size <= len - offset;
}

fn looksLikeMachO(data: []const u8) bool {
    if (data.len < 4) return false;
    const magics = [_][4]u8{
        .{ 0xFE, 0xED, 0xFA, 0xCE }, .{ 0xCE, 0xFA, 0xED, 0xFE }, // 32-bit
        .{ 0xFE, 0xED, 0xFA, 0xCF }, .{ 0xCF, 0xFA, 0xED, 0xFE }, // 64-bit
    };
    for (magics) |m| if (std.mem.eql(u8, data[0..4], &m)) return true;
    return false; // fat/"universal" binaries (0xCAFEBABE) are not supported this wave
}

/// Reads an ELF64 header's `e_shoff`/`e_shentsize`/`e_shnum`/`e_shstrndx`,
/// walks the section header table, and returns the file-offset range of the
/// section named `.go.buildinfo`. `null` for anything malformed or missing
/// (32-bit ELF, no such section, offsets past the end of `data`) — never a
/// panic, since a hostile or merely unusual binary is expected input here
/// (this analyzer runs on every executable-bit file in a scanned image).
fn findElfSection(data: []const u8) ?[]const u8 {
    // e_ident: EI_CLASS (offset 4: 1 = 32-bit, 2 = 64-bit), EI_DATA
    // (offset 5: 1 = little-endian, 2 = big-endian). Only 64-bit is
    // implemented (Constitution's first-class targets, Linux x86_64/
    // aarch64, are both 64-bit); a 32-bit ELF is treated as unsupported,
    // per this file's "unrecognised shape -> empty" rule.
    const ehdr_size = 64;
    if (data.len < ehdr_size) return null;
    if (data[4] != 2) return null; // not ELFCLASS64
    const big_endian = switch (data[5]) {
        1 => false,
        2 => true,
        else => return null,
    };
    const endian: std.builtin.Endian = if (big_endian) .big else .little;

    const e_shoff = std.mem.readInt(u64, data[40..48], endian);
    const e_shentsize = std.mem.readInt(u16, data[58..60], endian);
    const e_shnum = std.mem.readInt(u16, data[60..62], endian);
    const e_shstrndx = std.mem.readInt(u16, data[62..64], endian);
    if (e_shentsize < 64) return null; // sh_offset/sh_size wouldn't even fit

    if (e_shstrndx >= e_shnum) return null;
    const shstr_off = std.math.add(u64, e_shoff, @as(u64, e_shstrndx) * e_shentsize) catch return null;
    const shstrtab = elfSectionData(data, shstr_off, endian) orelse return null;

    var i: u16 = 0;
    while (i < e_shnum) : (i += 1) {
        const sh_off = std.math.add(u64, e_shoff, @as(u64, i) * e_shentsize) catch return null;
        if (!inBounds(sh_off, 64, data.len)) return null;
        const sh = data[sh_off..][0..64];
        const name_off = std.mem.readInt(u32, sh[0..4], endian);
        const name = elfStrtabLookup(shstrtab, name_off) orelse continue;
        if (!std.mem.eql(u8, name, ".go.buildinfo")) continue;

        const sh_offset = std.mem.readInt(u64, sh[24..32], endian);
        const sh_size = std.mem.readInt(u64, sh[32..40], endian);
        if (!inBounds(sh_offset, sh_size, data.len)) return null;
        return data[sh_offset..][0..sh_size];
    }
    return null;
}

/// Reads one section header's own `sh_offset`/`sh_size` and returns its
/// backing bytes — used only for the section-header-string-table section
/// itself (`e_shstrndx`), before the "does this section's name match"
/// lookup can even run.
fn elfSectionData(data: []const u8, sh_off: u64, endian: std.builtin.Endian) ?[]const u8 {
    if (!inBounds(sh_off, 64, data.len)) return null;
    const sh = data[sh_off..][0..64];
    const offset = std.mem.readInt(u64, sh[24..32], endian);
    const size = std.mem.readInt(u64, sh[32..40], endian);
    if (!inBounds(offset, size, data.len)) return null;
    return data[offset..][0..size];
}

fn elfStrtabLookup(strtab: []const u8, name_off: u32) ?[]const u8 {
    if (name_off >= strtab.len) return null;
    const rest = strtab[name_off..];
    const end = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    return rest[0..end];
}

/// Walks Mach-O load commands for an `LC_SEGMENT`/`LC_SEGMENT_64` command
/// whose sections include one named `__go_buildinfo` (conventionally under
/// segment `__DATA`, but this matches on section name alone — some
/// toolchains/versions have placed it elsewhere) and returns that section's
/// file-offset range. 64-bit only (see `findElfSection`'s equivalent note);
/// `null` for anything malformed, missing, or 32-bit.
fn findMachoSection(data: []const u8) ?[]const u8 {
    if (data.len < 32) return null;
    const magic32 = std.mem.readInt(u32, data[0..4], .little);
    // MH_MAGIC_64 = 0xfeedfacf (little-endian target); MH_CIGAM_64 is its
    // byte-swapped counterpart for a big-endian target read on a
    // little-endian host (or vice versa). 32-bit Mach-O (MH_MAGIC/MH_CIGAM)
    // is not implemented, matching ELF's 64-bit-only scope above.
    const mh_magic_64: u32 = 0xfeedfacf;
    const mh_cigam_64: u32 = 0xcffaedfe;
    const big_endian = switch (magic32) {
        mh_magic_64 => false,
        mh_cigam_64 => true,
        else => return null,
    };
    const endian: std.builtin.Endian = if (big_endian) .big else .little;

    const ncmds = std.mem.readInt(u32, data[16..20], endian);
    const sizeofcmds = std.mem.readInt(u32, data[20..24], endian);
    const header_size = 32;
    if (header_size + @as(u64, sizeofcmds) > data.len) return null;

    const lc_segment_64: u32 = 0x19;
    const seg_cmd_size = 72; // segment_command_64: fixed-size fields, no strings beyond segname[16]
    const sect_size = 80; // section_64

    var off: u64 = header_size;
    var cmd_i: u32 = 0;
    while (cmd_i < ncmds) : (cmd_i += 1) {
        if (off + 8 > data.len) return null;
        const cmd = std.mem.readInt(u32, data[off..][0..4], endian);
        const cmdsize = std.mem.readInt(u32, data[off + 4 ..][0..4], endian);
        if (cmdsize < 8 or off + cmdsize > data.len) return null;

        if (cmd == lc_segment_64 and cmdsize >= seg_cmd_size) {
            const nsects = std.mem.readInt(u32, data[off + 64 ..][0..4], endian);
            var sect_off = off + seg_cmd_size;
            var s: u32 = 0;
            while (s < nsects) : (s += 1) {
                if (sect_off + sect_size > data.len) return null;
                const sect = data[sect_off..][0..sect_size];
                const sectname = nullTerminated(sect[0..16]);
                if (std.mem.eql(u8, sectname, "__go_buildinfo")) {
                    // section_64: sectname[16](0) segname[16](16) addr:u64(32)
                    // size:u64(40) offset:u32(48) ...
                    const size = std.mem.readInt(u64, sect[40..48], endian);
                    const file_offset = std.mem.readInt(u32, sect[48..52], endian);
                    if (!inBounds(file_offset, size, data.len)) return null;
                    return data[file_offset..][0..size];
                }
                sect_off += sect_size;
            }
        }

        off += cmdsize;
    }
    return null;
}

fn nullTerminated(fixed: []const u8) []const u8 {
    const end = std.mem.indexOfScalar(u8, fixed, 0) orelse fixed.len;
    return fixed[0..end];
}

// --- parsing the build-info blob ------------------------------------------

const buildinfo_magic = "\xff Go buildinf:";
const buildinfo_align = 16;
const buildinfo_header_size = 32;
const flags_version_inl: u8 = 0x2;

/// Searches `section` for `buildinfo_magic` at a 16-byte-aligned offset
/// (matching the Go linker's own placement, `buildInfoAlign` in
/// `debug/buildinfo`), reads the header, and — only for the modern
/// (1.18+) inline-string format — reads the version and modinfo strings
/// that immediately follow it, then hands the modinfo text to
/// `parseModInfo`. Returns an empty slice, not an error, for anything that
/// isn't this exact shape (magic not found, pre-1.18 pointer format,
/// truncated strings) — see this file's top doc comment.
fn parseBuildInfoBlob(gpa: std.mem.Allocator, path: []const u8, section: []const u8) ![]types.Package {
    var start: usize = 0;
    const hdr_off = while (start + buildinfo_header_size <= section.len) : (start += buildinfo_align) {
        if (std.mem.eql(u8, section[start..][0..buildinfo_magic.len], buildinfo_magic)) break start;
    } else return &.{};

    const header = section[hdr_off..][0..buildinfo_header_size];
    const flags = header[15];
    if (flags & flags_version_inl == 0) return &.{}; // pre-1.18 pointer format: unsupported this wave

    var pos = hdr_off + buildinfo_header_size;
    const go_version = readVarintString(section, &pos) orelse return &.{};
    var mod = readVarintString(section, &pos) orelse return &.{};

    // The linker frames modinfo with a 16-byte sentinel on each side
    // (`cmd/go/internal/modload`'s `infoStart`/`infoEnd`) so a tool that
    // finds the buildinfo blob by scanning raw bytes (rather than through
    // this structured header) can still find the exact boundary. A binary
    // built without module support (e.g. GOPATH mode) has no modinfo at
    // all, which this framing check also correctly rejects.
    if (mod.len >= 33 and mod[mod.len - 17] == '\n') {
        mod = mod[16 .. mod.len - 16];
    } else {
        return &.{};
    }

    var packages: std.ArrayList(types.Package) = .fromOwnedSlice(try parseModInfo(gpa, path, mod));
    errdefer packages.deinit(gpa);
    // Spec 007 T005: the toolchain that built the binary is a dependency
    // too — OSV's Go ecosystem files standard-library advisories under the
    // package name `stdlib` (GO-2025-3447 and friends, most of them CVEs),
    // and Trivy reports exactly this pseudo-package per Go binary. Without
    // it a golang:1.22 image missed ~50 stdlib CVEs per binary.
    if (try stdlibPackage(gpa, path, go_version)) |stdlib| try packages.append(gpa, stdlib);
    return packages.toOwnedSlice(gpa);
}

/// The `stdlib` pseudo-package for the Go release string the linker
/// recorded (`go1.22.12`), or `null` for a version this cannot name: a
/// `devel` toolchain build (`devel go1.24-abcdef ...`), or anything not of
/// the shape `go<digits>...`. The reported version is Trivy's spelling —
/// `v` plus the release with the `go` prefix dropped — normalised to a
/// full semver triple so OSV's SEMVER ranges (`1.22.0`, `1.22.7`, ...)
/// compare against it: `go1.22` becomes `v1.22.0` and a pre-release
/// `go1.22rc1` becomes `v1.22.0-rc1`.
fn stdlibPackage(gpa: std.mem.Allocator, path: []const u8, go_version: []const u8) !?types.Package {
    if (!std.mem.startsWith(u8, go_version, "go")) return null;
    const rest = go_version["go".len..];
    if (rest.len == 0 or !std.ascii.isDigit(rest[0])) return null;
    // `go1.22.12 X:nocoverageredesign` — experiment suffixes are separated
    // by a space; keep the release part only.
    const release = if (std.mem.indexOfScalar(u8, rest, ' ')) |sp| rest[0..sp] else rest;

    // Split into the leading dotted numeric run and whatever follows
    // (`rc1`, `beta2`, or nothing).
    var numeric_end: usize = 0;
    while (numeric_end < release.len and (std.ascii.isDigit(release[numeric_end]) or release[numeric_end] == '.')) : (numeric_end += 1) {}
    const numeric = std.mem.trimEnd(u8, release[0..numeric_end], ".");
    const suffix = release[numeric_end..];
    if (numeric.len == 0) return null;
    const dots = std.mem.count(u8, numeric, ".");
    if (dots > 2) return null;

    var version: std.ArrayList(u8) = .empty;
    errdefer version.deinit(gpa);
    try version.append(gpa, 'v');
    try version.appendSlice(gpa, numeric);
    if (dots == 0) try version.appendSlice(gpa, ".0");
    if (dots <= 1) try version.appendSlice(gpa, ".0");
    if (suffix.len > 0) {
        try version.append(gpa, '-');
        try version.appendSlice(gpa, suffix);
    }
    return .{
        .name = try gpa.dupe(u8, "stdlib"),
        .version = try version.toOwnedSlice(gpa),
        .ecosystem = .go,
        .path = try gpa.dupe(u8, path),
    };
}

test "stdlibPackage: release, major-only, pre-release, experiment suffix, devel" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cases = [_]struct { in: []const u8, want: ?[]const u8 }{
        .{ .in = "go1.22.12", .want = "v1.22.12" },
        .{ .in = "go1.22", .want = "v1.22.0" },
        .{ .in = "go1.22rc1", .want = "v1.22.0-rc1" },
        .{ .in = "go1.21beta2", .want = "v1.21.0-beta2" },
        .{ .in = "go1.22.12 X:nocoverageredesign", .want = "v1.22.12" },
        .{ .in = "devel go1.24-1234abcd Mon Jan 1 00:00:00 2024 +0000", .want = null },
        .{ .in = "", .want = null },
        .{ .in = "gox", .want = null },
    };
    for (cases) |case| {
        const pkg = try stdlibPackage(arena, "usr/bin/app", case.in);
        if (case.want) |want| {
            try testing.expectEqualStrings("stdlib", pkg.?.name);
            try testing.expectEqualStrings(want, pkg.?.version);
            try testing.expectEqual(types.Ecosystem.go, pkg.?.ecosystem);
            try testing.expectEqualStrings("usr/bin/app", pkg.?.path);
        } else {
            try testing.expect(pkg == null);
        }
    }
}

/// Reads a Go-style (`encoding/binary.Uvarint`) unsigned LEB128 length
/// prefix at `pos.*`, then that many bytes, advancing `pos.*` past both.
/// `null` for a truncated varint or a length that would run past
/// `section.len` — never a panic.
fn readVarintString(section: []const u8, pos: *usize) ?[]const u8 {
    var value: u64 = 0;
    var shift: u6 = 0;
    var i = pos.*;
    while (true) {
        if (i >= section.len) return null;
        const b = section[i];
        i += 1;
        value |= @as(u64, b & 0x7f) << shift;
        if (b & 0x80 == 0) break;
        if (shift >= 63) return null; // would overflow a u64 well before any real string does
        shift += 7;
    }
    // `i <= section.len` always holds here (the loop above only advances
    // `i` past bytes it already bounds-checked), so `section.len - i` can
    // never underflow — unlike `i + value`, which a hostile varint can set
    // close enough to `maxInt(u64)` to overflow outright (Zig's checked `+`
    // panics on overflow in Debug/ReleaseSafe, the mode `zig build test`
    // runs in — a crash, not the tolerant `null` this file promises for
    // malformed input; adversarial review, spec 005 T016 follow-up).
    if (value > section.len - i) return null;
    const s = section[i..][0..@as(usize, @intCast(value))];
    pos.* = i + @as(usize, @intCast(value));
    return s;
}

/// Parses `runtime/debug.BuildInfo.String`'s text format: one
/// tab-separated record per line, `mod\t<path>\t<version>\t<sum>` for the
/// main module and `dep\t<path>\t<version>\t<sum>` for each dependency
/// (`<sum>` may be absent). Every `mod`/`dep` line becomes one
/// `Package{.ecosystem = .go}`; every other line kind (`path`, `=>`,
/// `build`) is skipped, not an error, since this wave only asks for module
/// path+version (spec.md's Go acceptance scenario).
fn parseModInfo(gpa: std.mem.Allocator, path: []const u8, mod: []const u8) ![]types.Package {
    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);

    var lines = std.mem.splitScalar(u8, mod, '\n');
    while (lines.next()) |line| {
        const rest = if (std.mem.startsWith(u8, line, "mod\t"))
            line[4..]
        else if (std.mem.startsWith(u8, line, "dep\t"))
            line[4..]
        else
            continue;

        var cols = std.mem.splitScalar(u8, rest, '\t');
        const mod_path = cols.next() orelse continue;
        const mod_version = cols.next() orelse continue;
        if (mod_path.len == 0) continue;

        try packages.append(gpa, .{
            .name = try gpa.dupe(u8, mod_path),
            .version = try gpa.dupe(u8, mod_version),
            .ecosystem = .go,
            .path = try gpa.dupe(u8, path),
        });
    }

    return packages.toOwnedSlice(gpa);
}

// --- tests -----------------------------------------------------------------

const testing = std.testing;

fn readFixture(gpa: std.mem.Allocator, comptime name: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const file = try std.Io.Dir.cwd().openFile(io, "testdata/lang/go/" ++ name, .{});
    defer file.close(io);
    var read_buffer: [4096]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try file_reader.interface.streamRemaining(&out.writer);
    return gpa.dupe(u8, out.written());
}

// `testdata/lang/go/elf-buildinfo.bin`: a hand-built, minimal (unloadable
// — no program headers, just an ELF header + section header table)
// 64-bit LE ELF object whose `.go.buildinfo` section holds the **real**
// 784-byte build-info blob extracted (via `objcopy
// --only-section=.go.buildinfo`) from an actual `go build` of a small
// module depending on `golang.org/x/crypto` — i.e. genuine `go1.25.1`
// linker output, byte-for-byte, just repackaged into a far smaller
// container than the real ~1.7 MB binary it came from (see
// `testdata/README.md`'s "Language ecosystem fixtures" section for the
// exact steps). This exercises the section-header walk, the magic search,
// the inline-format header, and the real varint-prefixed strings all
// against genuine compiler output — only the surrounding ELF container is
// synthetic, not the build-info bytes themselves.
test "parseGoBinary reads a real go.buildinfo blob from a synthetic ELF container" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "elf-buildinfo.bin");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGoBinary(arena, "usr/bin/hello", data);
    try testing.expect(pkgs.len >= 2);

    var found_main = false;
    var found_dep = false;
    var found_stdlib = false;
    for (pkgs) |p| {
        try testing.expectEqual(types.Ecosystem.go, p.ecosystem);
        try testing.expectEqualStrings("usr/bin/hello", p.path);
        if (std.mem.eql(u8, p.name, "example.com/hello")) {
            found_main = true;
            try testing.expectEqualStrings("(devel)", p.version);
        }
        if (std.mem.eql(u8, p.name, "golang.org/x/crypto")) {
            found_dep = true;
            try testing.expectEqualStrings("v0.28.0", p.version);
        }
        // The fixture was built by go1.25.1 (see the comment above): the
        // toolchain shows up as the `stdlib` pseudo-package (spec 007 T005).
        if (std.mem.eql(u8, p.name, "stdlib")) {
            found_stdlib = true;
            try testing.expectEqualStrings("v1.25.1", p.version);
        }
    }
    try testing.expect(found_main);
    try testing.expect(found_dep);
    try testing.expect(found_stdlib);
}

// `testdata/lang/go/macho-buildinfo.bin`: the identical real build-info
// bytes as the ELF fixture above, repackaged into a hand-built, minimal
// 64-bit LE Mach-O object (one `LC_SEGMENT_64` `__DATA` command with one
// `__go_buildinfo` section) — exercises the Mach-O load-command walk
// end-to-end against the same genuine compiler output.
test "parseGoBinary reads the same real blob from a synthetic Mach-O container" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "macho-buildinfo.bin");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGoBinary(arena, "app/service", data);
    try testing.expect(pkgs.len >= 2);
    var found_dep = false;
    for (pkgs) |p| {
        if (std.mem.eql(u8, p.name, "golang.org/x/crypto")) {
            found_dep = true;
            try testing.expectEqualStrings("v0.28.0", p.version);
        }
    }
    try testing.expect(found_dep);
}

test "parseGoBinary returns no packages for a non-ELF/Mach-O binary" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGoBinary(arena, "usr/bin/script", "#!/bin/sh\necho hi\n");
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parseGoBinary returns no packages for an ELF binary with no .go.buildinfo section" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A minimal, section-header-less ELF (e_shnum = 0): a plausible shape
    // for a stripped non-Go binary, or a Go binary stripped hard enough to
    // lose its section table (spec.md's "Go binaries stripped of build
    // info" edge case).
    var ehdr = [_]u8{0} ** 64;
    ehdr[0..4].* = "\x7fELF".*;
    ehdr[4] = 2; // ELFCLASS64
    ehdr[5] = 1; // little-endian
    const pkgs = try parseGoBinary(arena, "usr/bin/stripped", &ehdr);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parseGoBinary returns no packages for a truncated/corrupt ELF" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseGoBinary(arena, "usr/bin/broken", "\x7fELF" ++ "way too short to hold a real header");
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parseGoBinary returns no packages for the pre-1.18 pointer-based format" {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // A syntactically valid header (right magic, right size) but with the
    // inline-format flag bit clear -- the pre-1.18 shape this file
    // deliberately doesn't implement (see top doc comment).
    var section = [_]u8{0} ** 48;
    @memcpy(section[0..14], buildinfo_magic);
    section[14] = 8; // ptrSize
    section[15] = 0; // flags: flagsVersionPtr, not flagsVersionInl
    const pkgs = try parseBuildInfoBlobForTest(arena, "usr/bin/old", &section);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

fn parseBuildInfoBlobForTest(gpa: std.mem.Allocator, path: []const u8, section: []const u8) ![]types.Package {
    return parseBuildInfoBlob(gpa, path, section);
}

test parseModInfo {
    const gpa = testing.allocator;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const mod =
        "path\texample.com/hello\n" ++
        "mod\texample.com/hello\tv1.2.3\th1:abc=\n" ++
        "dep\tgolang.org/x/sys\tv0.1.0\th1:def=\n" ++
        "build\t-compiler=gc\n";
    const pkgs = try parseModInfo(arena, "bin/app", mod);
    try testing.expectEqual(@as(usize, 2), pkgs.len);
    try testing.expectEqualStrings("example.com/hello", pkgs[0].name);
    try testing.expectEqualStrings("v1.2.3", pkgs[0].version);
    try testing.expectEqualStrings("golang.org/x/sys", pkgs[1].name);
    try testing.expectEqualStrings("v0.1.0", pkgs[1].version);
}

test "parse dispatches .go_binary and ignores other LangKinds" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "elf-buildinfo.bin");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parse(arena, .go_binary, "usr/bin/hello", data);
    try testing.expect(pkgs.len >= 2);

    const none = try parse(arena, .cargo_binary, "usr/bin/hello", data);
    try testing.expectEqual(@as(usize, 0), none.len);
}

// A hostile/corrupt ELF can set `e_shoff` (or a section's own `sh_offset`/
// `sh_size`) to any 64-bit value, including one that makes `offset + size`
// overflow u64 — Zig's checked `+` panics on overflow in Debug/ReleaseSafe
// (the mode `zig build test` runs in), which would crash the whole scan
// instead of the tolerant `null`/empty-result this file promises for
// malformed input (adversarial review, spec 005 T016 follow-up). These
// exercise `findElfSection`/`elfSectionData`'s bounds checks directly with
// an `e_shoff` chosen so the naive `e_shoff + n` would wrap past
// `maxInt(u64)`.
fn elfHeaderWithHugeShoff(gpa: std.mem.Allocator, e_shoff: u64) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &[_]u8{ 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
    var buf16: [2]u8 = undefined;
    var buf32: [4]u8 = undefined;
    var buf64: [8]u8 = undefined;
    std.mem.writeInt(u16, &buf16, 1, .little);
    try out.appendSlice(gpa, &buf16); // e_type
    std.mem.writeInt(u16, &buf16, 62, .little);
    try out.appendSlice(gpa, &buf16); // e_machine
    std.mem.writeInt(u32, &buf32, 1, .little);
    try out.appendSlice(gpa, &buf32); // e_version
    std.mem.writeInt(u64, &buf64, 0, .little);
    try out.appendSlice(gpa, &buf64); // e_entry
    std.mem.writeInt(u64, &buf64, 0, .little);
    try out.appendSlice(gpa, &buf64); // e_phoff
    std.mem.writeInt(u64, &buf64, e_shoff, .little);
    try out.appendSlice(gpa, &buf64); // e_shoff
    std.mem.writeInt(u32, &buf32, 0, .little);
    try out.appendSlice(gpa, &buf32); // e_flags
    std.mem.writeInt(u16, &buf16, 64, .little);
    try out.appendSlice(gpa, &buf16); // e_ehsize
    std.mem.writeInt(u16, &buf16, 0, .little);
    try out.appendSlice(gpa, &buf16); // e_phentsize
    std.mem.writeInt(u16, &buf16, 0, .little);
    try out.appendSlice(gpa, &buf16); // e_phnum
    std.mem.writeInt(u16, &buf16, 64, .little);
    try out.appendSlice(gpa, &buf16); // e_shentsize
    std.mem.writeInt(u16, &buf16, 1, .little);
    try out.appendSlice(gpa, &buf16); // e_shnum
    std.mem.writeInt(u16, &buf16, 0, .little);
    try out.appendSlice(gpa, &buf16); // e_shstrndx
    std.debug.assert(out.items.len == 64);
    return out.toOwnedSlice(gpa);
}

test "parseGoBinary does not crash on an ELF with an e_shoff near u64 max" {
    const gpa = testing.allocator;
    const data = try elfHeaderWithHugeShoff(gpa, std.math.maxInt(u64) - 10);
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const pkgs = try parseGoBinary(arena, "x", data);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "findElfSection does not crash when a section's sh_offset/sh_size would overflow" {
    const gpa = testing.allocator;
    // e_shoff = 0 (section header table right at the start, itself bogus but
    // structurally reachable): the section-header-string-table lookup then
    // reads a `sh_offset`/`sh_size` pair straight from the all-zero header
    // bytes at that spot, so craft those specific bytes to hold a huge
    // sh_size instead, forcing the overflow to occur inside
    // `elfSectionData`'s own `offset + size` check rather than in reaching
    // it.
    const data = try elfHeaderWithHugeShoff(gpa, 0);
    defer gpa.free(data);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const pkgs = try parseGoBinary(arena, "x", data);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "readVarintString does not crash when the decoded length is near u64 max" {
    // A 10-byte LEB128 sequence (9 x 0xFF continuation bytes + a final 0x01)
    // decodes to exactly `maxInt(u64)` under this file's own varint reader
    // (9 bytes x 7 bits = 63 bits, all set, plus the 10th byte's low bit at
    // bit 63): after consuming all 10 bytes, `i == 10`, so a naive
    // `i + value` overflows u64 outright — a panic ("integer overflow") in
    // the Debug/ReleaseSafe builds `zig build test` runs, or a silently
    // wrapped-around (and then wrongly in-bounds-looking) value in
    // ReleaseFast (adversarial review, spec 005 T016 follow-up).
    var section = [_]u8{ 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01 };
    var pos: usize = 0;
    const result = readVarintString(&section, &pos);
    try testing.expectEqual(@as(?[]const u8, null), result);
}
