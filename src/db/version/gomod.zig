//! Go module version comparator and encoder (design.md §6.3 "gomod").
//!
//! Go module versions are semver with three deliberate deviations, all
//! handled here by normalising into a strict semver string and then
//! delegating to `semver.zig` for the actual comparison/encoding, per
//! `golang.org/x/mod/semver`'s own definition of the ordering:
//!
//!   - The `v` prefix is required by `go.mod` but not by OSV's stored
//!     strings (`golang.org/x/vuln`'s `stdlib` versions have none), so
//!     it is accepted with or without it.
//!   - A missing minor or patch component is Go's documented shorthand
//!     (`v1` == `v1.0.0`, `v1.2` == `v1.2.0`) and is filled with zero.
//!   - A pseudo-version (`v0.0.0-20200101000000-abcdef123456`) needs no
//!     special casing: once normalised, its two extra components are
//!     ordinary semver pre-release identifiers — the first
//!     (`20200101000000`) is all-digit and so compares *numerically* as
//!     the embedded UTC timestamp under semver's own rule (§11.4.3),
//!     which is exactly "sort two pseudo-versions of the same base by
//!     their embedded timestamp"; the second (the abbreviated commit
//!     hash) only matters as a tiebreaker when the timestamps collide.
//!     A pseudo-version therefore also sorts correctly relative to a
//!     real tagged version of the same base release purely from
//!     semver's "pre-release sorts below release" rule (§11.4.4), which
//!     matches Go's module-resolution intent: an untagged commit is
//!     never preferred over a tagged release of the same base version.
//!
//! `+incompatible` needs no special handling either: it is syntactically
//! ordinary semver build metadata, already ignored for precedence.
//! `(devel)` and any other non-conforming string are rejected (raw
//! fallback; `golang.org/x/mod/semver.Compare` also treats them as
//! invalid, returning `""` from `Canonical`).

const std = @import("std");
const semver = @import("semver.zig");

/// Long enough for any real Go module version string; normalisation
/// bails out (returns `null`) rather than risk overflowing this.
const normalize_cap = 300;

/// Strips an optional `v` prefix, rejects the literal `(devel)` pseudo-
/// version marker, and fills a missing minor/patch component with `0`
/// (Go's shorthand), writing the result into `buf`. Returns `null` for
/// anything this scheme does not accept — including a genuinely empty
/// release part, more than three release components, or an oversized
/// input — never a fault.
pub fn normalize(s: []const u8, buf: []u8) ?[]const u8 {
    if (s.len == 0 or s.len > buf.len) return null;
    var rest = s;
    if (rest.len > 0 and rest[0] == 'v') rest = rest[1..];
    if (std.mem.eql(u8, rest, "(devel)")) return null;
    if (rest.len == 0) return null;

    var i: usize = 0;
    while (i < rest.len and rest[i] != '-' and rest[i] != '+') : (i += 1) {}
    const release_part = rest[0..i];
    const suffix = rest[i..];
    if (release_part.len == 0) return null;

    var dot_count: usize = 0;
    for (release_part) |c| {
        if (c == '.') dot_count += 1;
    }
    const components = dot_count + 1;
    if (components > 3) return null;

    var len: usize = 0;
    if (release_part.len > buf.len) return null;
    @memcpy(buf[0..release_part.len], release_part);
    len = release_part.len;

    if (components == 1) {
        if (len + 4 > buf.len) return null;
        @memcpy(buf[len..][0..4], ".0.0");
        len += 4;
    } else if (components == 2) {
        if (len + 2 > buf.len) return null;
        @memcpy(buf[len..][0..2], ".0");
        len += 2;
    }

    if (len + suffix.len > buf.len) return null;
    @memcpy(buf[len..][0..suffix.len], suffix);
    len += suffix.len;
    return buf[0..len];
}

/// The native comparator: normalise both sides and delegate to
/// `semver.compare`. Falls back to a plain byte compare (keeping the
/// function total, never a fault) when either side does not even
/// normalise — the same value `encode` would then reject as raw.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    var buf_a: [normalize_cap]u8 = undefined;
    var buf_b: [normalize_cap]u8 = undefined;
    const na = normalize(a, &buf_a) orelse return std.mem.order(u8, a, b);
    const nb = normalize(b, &buf_b) orelse return std.mem.order(u8, a, b);
    return semver.compare(na, nb);
}

/// `encode`/`compare` dispatch contract (`version/scheme.zig`): normalise
/// then reuse `semver.encode` directly — the key format is identical
/// (design.md §6.3: "The semver encoder with the `v` prefix stripped").
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    var buf: [normalize_cap]u8 = undefined;
    const n = normalize(s, &buf) orelse return null;
    return semver.encode(gpa, n);
}

// ---------------------------------------------------------------------
// Tests (`golang.org/x/mod/semver` reference behaviour)
// ---------------------------------------------------------------------

const testing = std.testing;

fn expectLess(a: []const u8, b: []const u8) !void {
    try testing.expectEqual(std.math.Order.lt, compare(a, b));
    try testing.expectEqual(std.math.Order.gt, compare(b, a));
}

test "v prefix accepted, missing minor/patch defaults to 0" {
    try testing.expectEqual(std.math.Order.eq, compare("v1", "v1.0.0"));
    try testing.expectEqual(std.math.Order.eq, compare("v1.2", "v1.2.0"));
    try testing.expectEqual(std.math.Order.eq, compare("1.2.3", "v1.2.3"));
}

test "pseudo-versions of the same base sort by embedded timestamp" {
    try expectLess(
        "v0.0.0-20200101000000-abcdef123456",
        "v0.0.0-20200102000000-abcdef123456",
    );
    // Same timestamp: the abbreviated hash breaks the tie lexically.
    try expectLess(
        "v0.0.0-20200101000000-aaaaaaaaaaaa",
        "v0.0.0-20200101000000-bbbbbbbbbbbb",
    );
}

test "a pseudo-version sorts below the real tagged release of the same base" {
    try expectLess("v1.2.3-0.20200101000000-abcdef123456", "v1.2.3");
}

test "+incompatible is ignored for ordering" {
    try testing.expectEqual(std.math.Order.eq, compare("v2.0.0+incompatible", "v2.0.0"));
}

test "(devel) and garbage are rejected" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "(devel)"));
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "not-a-version"));
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "v1.2.3.4"));
}

test "encode is order-preserving: memcmp of keys agrees with compare" {
    const gpa = testing.allocator;
    const chain = [_][]const u8{
        "v1",
        "v1.0.1",
        "v1.1",
        "v1.2.3-0.20200101000000-abcdef123456",
        "v1.2.3",
        "v1.2.3+incompatible",
        "v2.0.0",
    };
    var keys: [chain.len][]u8 = undefined;
    var filled: usize = 0;
    defer for (keys[0..filled]) |k| gpa.free(k);
    for (chain, 0..) |v, idx| {
        keys[idx] = (try encode(gpa, v)).?;
        filled += 1;
    }
    var i: usize = 0;
    while (i + 1 < keys.len) : (i += 1) {
        const ord = std.mem.order(u8, keys[i], keys[i + 1]);
        try testing.expect(ord == .lt or ord == .eq); // v1.2.3 == v1.2.3+incompatible
    }
}

test "property: sign(memcmp(encode)) == sign(compare) over vendored vectors and a seeded fuzzer" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    for ([_][]const u8{
        "v0.0.0",
        "v1",
        "v1.0",
        "v1.0.0",
        "v1.0.1",
        "v1.1.0",
        "v1.2.3-0.20200101000000-abcdef123456",
        "v1.2.3-alpha",
        "v1.2.3",
        "v1.2.3+incompatible",
        "v2.0.0",
        "v0.0.0-20200101000000-abcdef123456",
        "v0.0.0-20200102000000-000000000000",
    }) |v| try vectors.append(v);

    var prng = std.Random.DefaultPrng.init(0xF00DFACE);
    const rnd = prng.random();
    var gi: usize = 0;
    while (gi < 150) : (gi += 1) {
        var gen_buf: [64]u8 = undefined;
        var len: usize = (std.fmt.bufPrint(&gen_buf, "v{d}.{d}.{d}", .{
            rnd.intRangeAtMost(u32, 0, 4),
            rnd.intRangeAtMost(u32, 0, 4),
            rnd.intRangeAtMost(u32, 0, 4),
        }) catch unreachable).len;
        if (rnd.boolean()) {
            len += (std.fmt.bufPrint(gen_buf[len..], "-{d:0>14}-abcdef123456", .{rnd.intRangeAtMost(u64, 0, 99999999999999)}) catch unreachable).len;
        }
        try vectors.append(try gpa.dupe(u8, gen_buf[0..len]));
    }
    defer for (vectors.items[13..]) |s| gpa.free(s);

    for (vectors.items) |a| {
        for (vectors.items) |b| {
            const ka = try encode(gpa, a);
            const kb = try encode(gpa, b);
            defer if (ka) |k| gpa.free(k);
            defer if (kb) |k| gpa.free(k);
            if (ka == null or kb == null) continue;
            const native = compare(a, b);
            const bytewise = std.mem.order(u8, ka.?, kb.?);
            try testing.expectEqual(native, bytewise);
            if (native == .eq) try testing.expectEqualSlices(u8, ka.?, kb.?);
        }
    }
}
