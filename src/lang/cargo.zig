//! crates.io ecosystem analyzer (spec 005 T011): a `cargo auditable` binary
//! embeds its dependency graph as a JSON document in a section named
//! `.dep-v0` (ELF) or `__dep_v0` (Mach-O, section names traditionally
//! double-underscore-prefixed and dash-free — cargo-auditable's own docs
//! call this out as the Mach-O equivalent of the ELF section name). Locating
//! that section reuses the same "read section headers from an in-memory
//! buffer" shape `lang/go.zig`'s ELF/Mach-O build-info lookup needs for
//! `.go.buildinfo` (this wave's plan explicitly leaves sharing that code, or
//! not, to each analyzer — duplicated here rather than factored out, since
//! it's small and the two sections differ in exactly what happens to their
//! bytes once found: Go's build-info blob is read as-is, cargo-auditable's
//! is optionally zlib-decompressed first).
//!
//! ## The cargo-auditable data format ("version 0")
//!
//! Per cargo-auditable's own format spec (the `.dep-v0` name IS the version
//! marker — there is no separate version field to check): the section holds
//! a UTF-8 JSON document shaped `{"packages": [{"name", "version", "source",
//! "dependencies": [<index>, ...], "kind"?, "root"?}, ...]}`, one entry per
//! crate in the dependency graph (including the binary's own root crate,
//! marked `"root": true`) — `dependencies` is an array of 0-based indices
//! into the same `packages` array, which this analyzer doesn't need to
//! resolve since FR-002 only asks for name+version+source per package, not
//! the edges between them.
//!
//! **Compression**: cargo-auditable's reference encoder zlib-compresses
//! that JSON document before embedding it (RFC 1950 — the same container
//! `std.compress.flate.Decompress` already reads for ELF's own
//! `SHF_COMPRESSED` debug sections, see `std/debug/ElfFile.zig`), to keep
//! the section small; this is documented as the common case, which is why
//! `parseCargoAuditableBinary` tries zlib decompression first. Some
//! encoders are documented to skip compression and embed the plain JSON
//! directly — detected here by checking whether the section's first two
//! bytes even form a valid zlib header (RFC 1950's CMF/FLG check byte 1's
//! low nibble is 8 for "deflate", and the 16-bit CMF:FLG value is a
//! multiple of 31); when they don't, the section's bytes are parsed as
//! plain JSON directly, and when they do but decompression itself still
//! fails (corrupt section), parsing falls back to treating the raw
//! (still-compressed-looking) bytes as JSON too — which will simply fail
//! `std.json`'s own parse and yield no packages, tolerant per this wave's
//! "malformed records" mandate rather than erroring the whole scan.
//! `testdata/lang/cargo/` carries one fixture of each shape.

const std = @import("std");
const types = @import("../types.zig");
const metadatasink = @import("../metadatasink.zig");

/// `parse(gpa, kind, path, data)` — the `metadatasink.LangDispatch`-shaped
/// entry point a future integration phase (this wave's T014) wires up as
/// `LangDispatch.call` for `.cargo_binary`. `data` is the whole candidate
/// executable's bytes, exactly as `metadatasink.zig`'s `LangDispatch` doc
/// comment documents (buffered, not streamed/seekable) — this analyzer only
/// ever reads the small `.dep-v0`/`__dep_v0` section out of it, but does so
/// against the already-fully-buffered slice rather than a seekable source,
/// same known limitation flagged there for `.go_binary`/`.jar`.
pub fn parse(gpa: std.mem.Allocator, kind: metadatasink.LangKind, path: []const u8, data: []const u8) ![]types.Package {
    return switch (kind) {
        .cargo_binary => parseCargoAuditableBinary(gpa, path, data),
        else => &.{},
    };
}

/// Locates `.dep-v0`/`__dep_v0` in `data` (an ELF or Mach-O binary's full
/// bytes), decompresses it if it looks zlib-compressed, and parses the
/// result as cargo-auditable's version-0 JSON schema. Returns an empty
/// slice — never an error — for a binary format this parser doesn't
/// recognise, a binary with no such section (an ordinary, non-auditable
/// Rust binary, or a binary from a different language entirely — recall
/// `metadatasink.onStreamed` dispatches every ELF/Mach-O executable
/// candidate to *both* `.go_binary` and `.cargo_binary`, so "not actually a
/// cargo-auditable binary" is the overwhelmingly common case this function
/// must handle silently), or a section whose contents don't parse as the
/// expected JSON shape.
pub fn parseCargoAuditableBinary(gpa: std.mem.Allocator, path: []const u8, data: []const u8) ![]types.Package {
    const section = findElfSection(data, ".dep-v0") orelse
        findMachOSection(data, "__dep_v0") orelse
        findMachOSection(data, ".dep-v0") orelse
        return &.{};

    const json_bytes = try maybeInflateZlib(gpa, section);
    return parseAuditableJson(gpa, path, json_bytes);
}

// --- section location ------------------------------------------------------

/// Finds a section by name in an ELF file's section header table, reading
/// only the header (`std.elf.Header.read`, which peeks the fixed-size ELF
/// header) and the section header table/string table it points at — no
/// full-file scan. Returns `null` (not an error) for anything that isn't a
/// well-formed ELF file, or that doesn't have a section by this name; a
/// structurally-inconsistent section header (offset/size beyond `data`'s
/// end) is likewise treated as "not found" rather than propagated, since a
/// binary-candidate entry that merely starts with the ELF magic is not
/// guaranteed to be a well-formed ELF beyond that (Constitution IV:
/// tolerant of malformed records).
/// True when the half-open byte range `[offset, offset + size)` fits
/// within `[0, len)`, computed so a hostile/corrupt section header's
/// `offset`/`size` — arbitrary attacker-controlled 64-bit values — can
/// never make the addition itself overflow. Zig's checked `+` panics on
/// overflow in Debug/ReleaseSafe (the mode `zig build test` runs in),
/// which would crash the whole scan instead of the tolerant "not found"
/// this file promises for malformed input (Constitution IV). Shared with
/// `findMachOSection` below — see this file's top doc comment on why
/// small helpers like this are duplicated per analyzer rather than
/// factored out project-wide.
fn inBounds(offset: u64, size: u64, len: u64) bool {
    return offset <= len and size <= len - offset;
}

fn findElfSection(data: []const u8, want_name: []const u8) ?[]const u8 {
    var header_reader: std.Io.Reader = .fixed(data);
    const header = std.elf.Header.read(&header_reader) catch return null;
    if (header.shnum == 0 or header.shstrndx >= header.shnum) return null;

    var strtab: ?[]const u8 = null;
    {
        var it = header.iterateSectionHeadersBuffer(data);
        var idx: u16 = 0;
        while (it.next() catch return null) |shdr| : (idx += 1) {
            if (idx != header.shstrndx) continue;
            if (!inBounds(shdr.sh_offset, shdr.sh_size, data.len)) return null;
            strtab = data[@intCast(shdr.sh_offset)..][0..@intCast(shdr.sh_size)];
            break;
        }
    }
    const names = strtab orelse return null;

    var it = header.iterateSectionHeadersBuffer(data);
    while (it.next() catch return null) |shdr| {
        if (shdr.sh_name >= names.len) continue;
        const name = std.mem.sliceTo(names[@intCast(shdr.sh_name)..], 0);
        if (!std.mem.eql(u8, name, want_name)) continue;
        if (!inBounds(shdr.sh_offset, shdr.sh_size, data.len)) return null;
        return data[@intCast(shdr.sh_offset)..][0..@intCast(shdr.sh_size)];
    }
    return null;
}

/// The two on-disk 64-bit Mach-O magic byte patterns (32-bit and universal
/// "fat" binaries are not supported — Rust has shipped 64-bit-only on every
/// Mach-O target for years, and a fat binary is, at worst, a binary this
/// analyzer misses rather than mis-parses).
fn machoEndian(data: []const u8) ?std.builtin.Endian {
    if (data.len < 4) return null;
    if (std.mem.eql(u8, data[0..4], &[_]u8{ 0xCF, 0xFA, 0xED, 0xFE })) return .little;
    if (std.mem.eql(u8, data[0..4], &[_]u8{ 0xFE, 0xED, 0xFA, 0xCF })) return .big;
    return null;
}

/// Walks a 64-bit Mach-O's load commands looking for an `LC_SEGMENT_64`
/// (`0x19`) command whose sections include one named `want_name`, entirely
/// by hand (Zig's stdlib has no Mach-O reader, unlike `std.elf`). Same
/// tolerance-over-error posture as `findElfSection`: any structural
/// inconsistency (a `cmdsize`/section that would read past `data`'s end)
/// is treated as "not found", not propagated.
fn findMachOSection(data: []const u8, want_name: []const u8) ?[]const u8 {
    const endian = machoEndian(data) orelse return null;
    if (data.len < 32) return null;
    const ncmds = std.mem.readInt(u32, data[16..20], endian);
    const sizeofcmds = std.mem.readInt(u32, data[20..24], endian);
    if (@as(u64, 32) + sizeofcmds > @as(u64, data.len)) return null;

    const lc_segment_64: u32 = 0x19;
    const load_commands_end = 32 + sizeofcmds;

    var off: usize = 32;
    var i: u32 = 0;
    while (i < ncmds) : (i += 1) {
        if (off + 8 > load_commands_end) return null;
        const cmd = std.mem.readInt(u32, data[off..][0..4], endian);
        const cmdsize = std.mem.readInt(u32, data[off + 4 ..][0..4], endian);
        if (cmdsize < 8 or off + cmdsize > load_commands_end) return null;

        if (cmd == lc_segment_64 and off + 72 <= data.len) {
            const nsects = std.mem.readInt(u32, data[off + 64 ..][0..4], endian);
            var sect_off = off + 72;
            var s: u32 = 0;
            while (s < nsects) : (s += 1) {
                if (sect_off + 80 > data.len) return null;
                const sectname = std.mem.sliceTo(data[sect_off..][0..16], 0);
                if (std.mem.eql(u8, sectname, want_name)) {
                    const sec_size = std.mem.readInt(u64, data[sect_off + 40 ..][0..8], endian);
                    const sec_offset = std.mem.readInt(u32, data[sect_off + 48 ..][0..4], endian);
                    if (!inBounds(sec_offset, sec_size, data.len)) return null;
                    return data[sec_offset..][0..@intCast(sec_size)];
                }
                sect_off += 80;
            }
        }
        off += cmdsize;
    }
    return null;
}

// --- decompression + JSON parsing ------------------------------------------

/// Decompresses `section` as a zlib (RFC 1950) stream when its leading
/// bytes pass the format's own header check (see this file's top doc
/// comment), otherwise returns `section` unchanged — the "plain JSON"
/// encoder case. Decompression failure on a section that *did* look
/// zlib-compressed (a corrupt section) also falls back to the raw bytes
/// rather than erroring, since the caller (`parseAuditableJson`) treats
/// bytes that don't parse as JSON the same tolerant way every other
/// malformed record in this codebase is treated: no packages, no error.
fn maybeInflateZlib(gpa: std.mem.Allocator, section: []const u8) ![]const u8 {
    if (section.len < 2) return section;
    const cmf = section[0];
    const flg = section[1];
    const looks_like_zlib = (cmf & 0x0f) == 8 and (@as(u16, cmf) * 256 + @as(u16, flg)) % 31 == 0;
    if (!looks_like_zlib) return section;

    var reader: std.Io.Reader = .fixed(section);
    var decompress: std.compress.flate.Decompress = .init(&reader, .zlib, &.{});
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    _ = decompress.reader.streamRemaining(&out.writer) catch return section;
    return try out.toOwnedSlice();
}

/// cargo-auditable's version-0 schema, permissively typed: every field this
/// analyzer doesn't need (`dependencies`, `kind`, `root`, and whatever an
/// encoder might add later) is optional/defaulted, and parsed with
/// `ignore_unknown_fields` so a future schema addition doesn't turn into a
/// parse failure. Per this wave's own scope (FR-002: name, version,
/// ecosystem, path — not the dependency graph's edges), the root crate
/// entry (`"root": true`) is included in the returned packages exactly like
/// every other entry, not filtered out: it's still a crate with a real
/// name+version, and FR-002 doesn't distinguish "the application" from "a
/// dependency of it".
const AuditablePackage = struct {
    name: []const u8,
    version: []const u8,
};
const AuditableDoc = struct {
    packages: []const AuditablePackage = &.{},
};

fn parseAuditableJson(gpa: std.mem.Allocator, path: []const u8, json_bytes: []const u8) ![]types.Package {
    var parsed = std.json.parseFromSlice(AuditableDoc, gpa, json_bytes, .{ .ignore_unknown_fields = true }) catch return &.{};
    defer parsed.deinit();

    var packages: std.ArrayList(types.Package) = .empty;
    errdefer packages.deinit(gpa);
    for (parsed.value.packages) |p| {
        try packages.append(gpa, .{
            .name = try gpa.dupe(u8, p.name),
            .version = try gpa.dupe(u8, p.version),
            .ecosystem = .crates_io,
            .path = try gpa.dupe(u8, path),
        });
    }
    return packages.toOwnedSlice(gpa);
}

// --- tests -------------------------------------------------------------

const testing = std.testing;

/// Adler32 of `plain`, RFC-1950 zlib footer order (big-endian), and a
/// minimal zlib header (`0x78 0x9c`, level "default", a standard header
/// value used verbatim in real zlib output) — enough to hand-build a valid
/// zlib stream from a "stored" (uncompressed) deflate block, so this file's
/// unit tests can exercise the decompression path without needing a real
/// deflate encoder. A stored block's payload is capped at 65535 bytes,
/// ample for these small test fixtures.
fn zlibWrapStored(gpa: std.mem.Allocator, plain: []const u8) ![]u8 {
    std.debug.assert(plain.len <= 65535);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &[_]u8{ 0x78, 0x9c }); // zlib header (CMF, FLG)
    try out.append(gpa, 0x01); // deflate: BFINAL=1, BTYPE=00 (stored), byte-aligned
    const len: u16 = @intCast(plain.len);
    try out.appendSlice(gpa, &[_]u8{ @truncate(len), @truncate(len >> 8) });
    const nlen: u16 = ~len;
    try out.appendSlice(gpa, &[_]u8{ @truncate(nlen), @truncate(nlen >> 8) });
    try out.appendSlice(gpa, plain);
    const adler = std.hash.Adler32.hash(plain);
    try out.appendSlice(gpa, &[_]u8{
        @truncate(adler >> 24), @truncate(adler >> 16), @truncate(adler >> 8), @truncate(adler),
    });
    return out.toOwnedSlice(gpa);
}

test "zlibWrapStored round-trips through std.compress.flate.Decompress" {
    const gpa = testing.allocator;
    const plain = "{\"packages\":[{\"name\":\"libc\",\"version\":\"0.2.147\",\"source\":\"registry\"}]}";
    const wrapped = try zlibWrapStored(gpa, plain);
    defer gpa.free(wrapped);

    var reader: std.Io.Reader = .fixed(wrapped);
    var decompress: std.compress.flate.Decompress = .init(&reader, .zlib, &.{});
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    _ = try decompress.reader.streamRemaining(&out.writer);
    try testing.expectEqualStrings(plain, out.written());
}

fn putU16(out: *std.ArrayList(u8), gpa: std.mem.Allocator, v: u16) !void {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &buf, v, .little);
    try out.appendSlice(gpa, &buf);
}
fn putU32(out: *std.ArrayList(u8), gpa: std.mem.Allocator, v: u32) !void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, v, .little);
    try out.appendSlice(gpa, &buf);
}
fn putU64(out: *std.ArrayList(u8), gpa: std.mem.Allocator, v: u64) !void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, v, .little);
    try out.appendSlice(gpa, &buf);
}

fn buildElfWithSection(gpa: std.mem.Allocator, section_name: []const u8, section_data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);

    const ehdr_size = 64;
    const section_off = ehdr_size;
    const strtab = try std.fmt.allocPrint(gpa, "\x00{s}\x00.shstrtab\x00", .{section_name});
    defer gpa.free(strtab);
    const strtab_off = section_off + section_data.len;
    const shoff = strtab_off + strtab.len;

    try out.appendSlice(gpa, &[_]u8{ 0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
    try putU16(&out, gpa, 1); // e_type
    try putU16(&out, gpa, 62); // e_machine (x86_64)
    try putU32(&out, gpa, 1); // e_version
    try putU64(&out, gpa, 0); // e_entry
    try putU64(&out, gpa, 0); // e_phoff
    try putU64(&out, gpa, shoff); // e_shoff
    try putU32(&out, gpa, 0); // e_flags
    try putU16(&out, gpa, 64); // e_ehsize
    try putU16(&out, gpa, 0); // e_phentsize
    try putU16(&out, gpa, 0); // e_phnum
    try putU16(&out, gpa, 64); // e_shentsize
    try putU16(&out, gpa, 3); // e_shnum
    try putU16(&out, gpa, 2); // e_shstrndx
    std.debug.assert(out.items.len == ehdr_size);

    try out.appendSlice(gpa, section_data);
    try out.appendSlice(gpa, strtab);

    // sh_null
    try out.appendNTimes(gpa, 0, 64);
    // sh_<section_name>: sh_name=1, sh_type=1 (PROGBITS), flags=0, addr=0,
    // offset, size, link=0, info=0, addralign=1, entsize=0
    try putU32(&out, gpa, 1);
    try putU32(&out, gpa, 1);
    try putU64(&out, gpa, 0);
    try putU64(&out, gpa, 0);
    try putU64(&out, gpa, section_off);
    try putU64(&out, gpa, section_data.len);
    try putU32(&out, gpa, 0);
    try putU32(&out, gpa, 0);
    try putU64(&out, gpa, 1);
    try putU64(&out, gpa, 0);
    // sh_shstrtab: sh_name = 1 + section_name.len + 1
    const shstrtab_name_off: u32 = @intCast(1 + section_name.len + 1);
    try putU32(&out, gpa, shstrtab_name_off);
    try putU32(&out, gpa, 3); // SHT_STRTAB
    try putU64(&out, gpa, 0);
    try putU64(&out, gpa, 0);
    try putU64(&out, gpa, strtab_off);
    try putU64(&out, gpa, strtab.len);
    try putU32(&out, gpa, 0);
    try putU32(&out, gpa, 0);
    try putU64(&out, gpa, 1);
    try putU64(&out, gpa, 0);

    return out.toOwnedSlice(gpa);
}

test "findElfSection locates a named section" {
    const gpa = testing.allocator;
    const elf = try buildElfWithSection(gpa, ".dep-v0", "hello section bytes");
    defer gpa.free(elf);

    const found = findElfSection(elf, ".dep-v0").?;
    try testing.expectEqualStrings("hello section bytes", found);
    try testing.expectEqual(@as(?[]const u8, null), findElfSection(elf, ".nonexistent"));
}

test "findElfSection returns null for a non-ELF buffer" {
    try testing.expectEqual(@as(?[]const u8, null), findElfSection("not an elf file", ".dep-v0"));
}

// A hostile/corrupt ELF can set a section's `sh_offset`/`sh_size` to any
// 64-bit value, including a `sh_size` near `maxInt(u64)` that would make
// `sh_offset + sh_size` overflow u64 if computed with plain `+` — Zig's
// checked `+` panics on overflow in Debug/ReleaseSafe (the mode
// `zig build test` runs in), which would crash the whole scan instead of
// the tolerant `null` this file promises for malformed input (adversarial
// review, spec 005 T016 follow-up).
test "findElfSection does not crash when a section's sh_size is near u64 max" {
    const gpa = testing.allocator;
    var elf = try buildElfWithSection(gpa, ".dep-v0", "x");
    defer gpa.free(elf);

    // Layout mirrors `buildElfWithSection`: ehdr(64) + section_data(1) +
    // strtab(1 + ".dep-v0\x00" + ".shstrtab\x00" = 19) = shoff at 84;
    // sh_null (64 bytes) then the named section header at shoff+64=148,
    // whose `sh_offset`/`sh_size` (u64 LE) sit at +24/+32 into that header.
    const sh_size_off = 148 + 32;
    std.mem.writeInt(u64, elf[sh_size_off..][0..8], std.math.maxInt(u64) - 5, .little);

    try testing.expectEqual(@as(?[]const u8, null), findElfSection(elf, ".dep-v0"));
}

test "parseCargoAuditableBinary: plain (uncompressed) JSON section" {
    const gpa = testing.allocator;
    const json =
        \\{"packages":[{"name":"anyhow","version":"1.0.75","source":"registry"},{"name":"root-crate","version":"0.1.0","source":"local","root":true}]}
    ;
    const elf = try buildElfWithSection(gpa, ".dep-v0", json);
    defer gpa.free(elf);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/myapp", elf);
    try testing.expectEqual(@as(usize, 2), pkgs.len);
    try testing.expectEqualStrings("anyhow", pkgs[0].name);
    try testing.expectEqualStrings("1.0.75", pkgs[0].version);
    try testing.expectEqual(types.Ecosystem.crates_io, pkgs[0].ecosystem);
    try testing.expectEqualStrings("usr/bin/myapp", pkgs[0].path);
    try testing.expectEqualStrings("root-crate", pkgs[1].name);
}

test "parseCargoAuditableBinary: zlib-compressed JSON section (the common case)" {
    const gpa = testing.allocator;
    const json =
        \\{"packages":[{"name":"libc","version":"0.2.147","source":"registry"}]}
    ;
    const compressed = try zlibWrapStored(gpa, json);
    defer gpa.free(compressed);
    const elf = try buildElfWithSection(gpa, ".dep-v0", compressed);
    defer gpa.free(elf);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/myapp", elf);
    try testing.expectEqual(@as(usize, 1), pkgs.len);
    try testing.expectEqualStrings("libc", pkgs[0].name);
    try testing.expectEqualStrings("0.2.147", pkgs[0].version);
}

test "parseCargoAuditableBinary: no .dep-v0 section yields no packages, not an error" {
    const gpa = testing.allocator;
    const elf = try buildElfWithSection(gpa, ".other-section", "irrelevant");
    defer gpa.free(elf);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/myapp", elf);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parseCargoAuditableBinary: section present but not valid JSON is tolerated" {
    const gpa = testing.allocator;
    const elf = try buildElfWithSection(gpa, ".dep-v0", "not json at all");
    defer gpa.free(elf);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/myapp", elf);
    try testing.expectEqual(@as(usize, 0), pkgs.len);
}

test "parse dispatches only .cargo_binary, everything else is empty" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const other = try parse(arena, .go_binary, "usr/bin/svc", "\x7fELFnotreallygobuildinfo");
    try testing.expectEqual(@as(usize, 0), other.len);
}

// --- fixture-driven tests (testdata/lang/cargo/, spec 005 T012) ---------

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

test "fixture: testdata/lang/cargo/auditable-zlib.bin (zlib-compressed section)" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "testdata/lang/cargo/auditable-zlib.bin");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/service", data);
    try testing.expectEqual(@as(usize, 3), pkgs.len);

    var found_libc = false;
    var found_serde = false;
    for (pkgs) |p| {
        try testing.expectEqual(types.Ecosystem.crates_io, p.ecosystem);
        try testing.expectEqualStrings("usr/bin/service", p.path);
        if (std.mem.eql(u8, p.name, "libc")) {
            found_libc = true;
            try testing.expectEqualStrings("0.2.147", p.version);
        }
        if (std.mem.eql(u8, p.name, "serde")) {
            found_serde = true;
            try testing.expectEqualStrings("1.0.188", p.version);
        }
    }
    try testing.expect(found_libc);
    try testing.expect(found_serde);
}

test "fixture: testdata/lang/cargo/auditable-plain.bin (uncompressed section)" {
    const gpa = testing.allocator;
    const data = try readFixture(gpa, "testdata/lang/cargo/auditable-plain.bin");
    defer gpa.free(data);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const pkgs = try parseCargoAuditableBinary(arena, "usr/bin/service", data);
    try testing.expectEqual(@as(usize, 2), pkgs.len);
    try testing.expectEqualStrings("plain-test-root", pkgs[0].name);
    try testing.expectEqualStrings("0.2.0", pkgs[0].version);
    try testing.expectEqualStrings("anyhow", pkgs[1].name);
    try testing.expectEqualStrings("1.0.75", pkgs[1].version);
}
