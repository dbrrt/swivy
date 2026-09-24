//! Per-base-ecosystem package name normalisation (design.md §4.4), shared
//! byte-for-byte by the builder (`partition.zig`, Phase 4) and the reader
//! (`match.zig`, Phase 3) so a name can never hash differently in two
//! generations. The normalisation bits are fixed per base ecosystem here,
//! not inferred from data — `BASE_ECO.name_norm` (format.zig §3.4) just
//! records which bits this build used, versioned by
//! `MANIFEST.name_norm_version`, so a rule change forces a full rebuild
//! rather than silently reshuffling live shards.

const std = @import("std");

/// Names longer than this are `error.NameTooLong`, never truncated:
/// truncation would silently hash a different name to the same bucket as
/// the untruncated one (design.md §4.4).
pub const max_name_len: usize = 512;

/// The three independent normalisation rules a base ecosystem can combine
/// (format.zig `BASE_ECO.name_norm` / `ShardHeader.name_norm` bits 0–2).
pub const NameNorm = packed struct(u8) {
    /// bit0: ASCII-casefold every byte (PEP 503, NuGet, Packagist).
    casefold: bool = false,
    /// bit1: PEP 503 collapse — every maximal run of `-`, `_`, `.`
    /// becomes a single `-` (applied before `casefold`; order does not
    /// matter since separators are ASCII and case-invariant).
    pep503_collapse: bool = false,
    /// bit2: map every `_` to `-` (crates.io, where the registry treats
    /// them as equivalent but does not collapse runs or casefold).
    underscore_dash: bool = false,
    _reserved: u5 = 0,
};

/// The design.md §4.4 table, fixed per base ecosystem string. Anything not
/// listed — npm, Go, Maven (`group:artifact`), RubyGems, Hex, Pub, and
/// every OS ecosystem (Alpine, Debian, Ubuntu, and the rpm family: Red
/// Hat, Rocky Linux, AlmaLinux, openSUSE, SUSE, Mageia, Photon OS, Amazon
/// Linux, Fedora) — normalises as-is, which is also `NameNorm`'s default.
pub fn normFor(base_eco: []const u8) NameNorm {
    if (std.mem.eql(u8, base_eco, "PyPI"))
        return .{ .casefold = true, .pep503_collapse = true };
    if (std.mem.eql(u8, base_eco, "NuGet") or std.mem.eql(u8, base_eco, "Packagist"))
        return .{ .casefold = true };
    if (std.mem.eql(u8, base_eco, "crates.io"))
        return .{ .underscore_dash = true };
    return .{};
}

fn isPep503Sep(c: u8) bool {
    return c == '-' or c == '_' or c == '.';
}

/// Normalises `name` for `base_eco` into the caller-owned `buf` (stack
/// buffer only, no allocation — this runs per package on both the build
/// and match hot paths, design.md §4.5). `buf` should be at least
/// `max_name_len` bytes; the returned slice aliases `buf`.
///
/// Errors with `error.NameTooLong` if `name` exceeds `max_name_len` bytes,
/// or if the (never-longer, since every rule here only shortens or holds
/// length steady) normalised form would not fit in `buf`.
pub fn normalise(base_eco: []const u8, name: []const u8, buf: []u8) error{NameTooLong}![]const u8 {
    if (name.len > max_name_len) return error.NameTooLong;
    const norm = normFor(base_eco);

    if (!norm.casefold and !norm.pep503_collapse and !norm.underscore_dash) {
        if (name.len > buf.len) return error.NameTooLong;
        @memcpy(buf[0..name.len], name);
        return buf[0..name.len];
    }

    var out_len: usize = 0;
    var i: usize = 0;
    while (i < name.len) : (i += 1) {
        var c = name[i];
        if (norm.pep503_collapse and isPep503Sep(c)) {
            // Consume the whole run and emit exactly one '-', matching
            // PEP 503's `re.sub(r"[-_.]+", "-", name)` (no stripping of
            // leading/trailing runs — a leading or trailing separator run
            // still becomes a single '-').
            while (i < name.len and isPep503Sep(name[i])) : (i += 1) {}
            i -= 1; // outer loop's `i += 1` accounts for the last consumed char
            if (out_len >= buf.len) return error.NameTooLong;
            buf[out_len] = '-';
            out_len += 1;
            continue;
        }
        if (norm.underscore_dash and c == '_') c = '-';
        if (norm.casefold) c = std.ascii.toLower(c);
        if (out_len >= buf.len) return error.NameTooLong;
        buf[out_len] = c;
        out_len += 1;
    }
    return buf[0..out_len];
}

test "PyPI: PEP 503 casefold + collapse" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("django-extensions", try normalise("PyPI", "Django_Extensions", &buf));
    // Leading and trailing separator runs collapse too, not strip.
    try std.testing.expectEqualStrings("-foo-bar-", try normalise("PyPI", "--Foo..Bar__", &buf));
}

test "NuGet: casefold only, separators untouched" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("nuget.package_name", try normalise("NuGet", "NuGet.Package_Name", &buf));
}

test "Packagist: casefold only" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("vendor/packagename", try normalise("Packagist", "Vendor/PackageName", &buf));
}

test "crates.io: underscore to dash, case preserved" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("My-Crate-Name", try normalise("crates.io", "My_Crate_Name", &buf));
}

test "npm/Go/Maven/RubyGems/Hex/Pub and OS ecosystems: as-is" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("Some-Package_Name.js", try normalise("npm", "Some-Package_Name.js", &buf));
    try std.testing.expectEqualStrings("github.com/Foo/Bar", try normalise("Go", "github.com/Foo/Bar", &buf));
    try std.testing.expectEqualStrings("org.apache.commons:commons-lang3", try normalise("Maven", "org.apache.commons:commons-lang3", &buf));
    try std.testing.expectEqualStrings("Some_Gem", try normalise("RubyGems", "Some_Gem", &buf));
    try std.testing.expectEqualStrings("Some_Package", try normalise("Hex", "Some_Package", &buf));
    try std.testing.expectEqualStrings("some_package", try normalise("Pub", "some_package", &buf));
    try std.testing.expectEqualStrings("MyPackage", try normalise("Alpine", "MyPackage", &buf));
    try std.testing.expectEqualStrings("MyPackage", try normalise("Debian", "MyPackage", &buf));
    try std.testing.expectEqualStrings("MyPackage", try normalise("Ubuntu", "MyPackage", &buf));
    try std.testing.expectEqualStrings("MyPackage", try normalise("Red Hat", "MyPackage", &buf));
}

test "error.NameTooLong over 512 bytes" {
    var long_name: [max_name_len + 1]u8 = undefined;
    @memset(&long_name, 'a');
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectError(error.NameTooLong, normalise("npm", &long_name, &buf));
}

test "error.NameTooLong when the caller's buffer is smaller than the normalised form" {
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.NameTooLong, normalise("npm", "hello-world", &buf));
    try std.testing.expectError(error.NameTooLong, normalise("PyPI", "Hello_World", &buf));
}

test "unknown base ecosystem defaults to as-is" {
    var buf: [max_name_len]u8 = undefined;
    try std.testing.expectEqualStrings("Some_Unknown-Base.Name", try normalise("Some-Future-Ecosystem", "Some_Unknown-Base.Name", &buf));
}
