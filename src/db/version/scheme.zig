//! Version comparison scheme registry (design.md §6) and the dispatch
//! contract every `version/<scheme>.zig` file satisfies.
//!
//! Fixes the wire values of `Scheme` — the byte stored in `RunRow.scheme`,
//! `RangeRow.scheme`, `BASE_ECO.default_scheme` and `ECO.scheme`
//! (format.zig §3.4/§3.5) — documents the per-scheme `compare`/`encode`
//! contract, and (now that all eight scheme files exist) switch-dispatches
//! to them by `Scheme` value, so callers such as `match.zig`'s raw-fallback
//! path and the build-time consistency gate (design.md §6.4 gate 4) never
//! need their own per-scheme switch.

const std = @import("std");

const dpkg = @import("dpkg.zig");
const rpm = @import("rpm.zig");
const apk = @import("apk.zig");
const semver = @import("semver.zig");
const pep440 = @import("pep440.zig");
const maven = @import("maven.zig");
const gem = @import("gem.zig");
const gomod = @import("gomod.zig");

/// Native version-ordering scheme, one byte on disk (design.md §3.4
/// `default_scheme`/`scheme`, §3.5 `RunRow.scheme`/`RangeRow.scheme`).
/// `none` is never encoded or compared: it marks a run/range whose OSV
/// `affected[].ranges[].type` was `ECOSYSTEM` with no ecosystem default
/// (ranges then use ordering-free `versions[]` exact-match membership
/// only), or a package with no version-comparable rows at all.
pub const Scheme = enum(u8) {
    none = 0,
    semver = 1,
    dpkg = 2,
    rpm = 3,
    apk = 4,
    pep440 = 5,
    maven = 6,
    gem = 7,
    gomod = 8,
};

/// Converts a raw on-disk byte to a `Scheme`, never trusting it blindly:
/// an out-of-range byte (a corrupted or future-format shard) yields
/// `error.CorruptShard` instead of undefined behaviour from an invalid
/// enum tag, matching format.zig's "never a fault" accessor contract.
pub fn fromByte(raw: u8) error{CorruptShard}!Scheme {
    return std.enums.fromInt(Scheme, raw) orelse error.CorruptShard;
}

// ---------------------------------------------------------------------
// Dispatch contract for Phase 2 (design.md §6, tasks.md T006–T014)
// ---------------------------------------------------------------------
//
// Every `src/db/version/<scheme>.zig` file — dpkg.zig, rpm.zig, apk.zig,
// semver.zig, pep440.zig, maven.zig, gem.zig, gomod.zig, one per
// non-`none` `Scheme` value — exports exactly these two decls, confirmed
// below (§ "Signature contract confirmation"):
//
//   pub fn compare(a: []const u8, b: []const u8) std.math.Order
//
//       The scheme's native comparator, ported from that ecosystem's
//       reference implementation (design.md §6.3: `dpkg`'s `verrevcmp`,
//       `rpm`'s `rpmvercmp`, apk-tools' comparator, semver 2.0 precedence,
//       PEP 440's comparator, Maven's `ComparableVersion`, RubyGems',
//       Go modules' semver-ish + pseudo-version ordering). Total order
//       over every string the scheme accepts as a version. This is the
//       ground truth other checks are gated against (design.md §6.4);
//       `match.zig`'s raw-fallback path (RangeRow/RunRow `flags` bit0/1)
//       calls it directly on STRINGS-stored raw bounds.
//
//   pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8
//
//       An order-preserving key: for any two strings `a`, `b` this scheme
//       accepts, `sign(memcmp(encode(a), encode(b))) == sign(compare(a,
//       b))` (the property T014's build-time consistency gate checks
//       against the reference vectors, OSV's own comparator vectors, and
//       a seeded fuzzer, per design.md §6.4 gates 1–4). Returns `null` —
//       never an error — when `s` is a syntactically valid version for
//       the scheme but falls outside what this encoder can represent as
//       an order-preserving key (design.md §6.2: Maven's `ComparableVersion`
//       has no total order, so only a canonical subset is encoded; other
//       schemes are expected to return `null` only for pathological
//       inputs, if ever). The shard builder then stores `s` raw in
//       RANGE_RAW/STRINGS and sets the row's raw-fallback flag bit instead
//       of a KEYS offset, so `compare` is used for that row at match time.
//       The returned slice is <= 255 bytes — KEYS is `u8`-length-prefixed
//       (format.zig §3.5) — and is allocated from `gpa`; the caller frees
//       or arena-owns it.
//
/// Dispatches to the matching scheme module's native comparator. Total
/// order over every string that scheme accepts as a version (design.md
/// §6.3); the ground truth other gates are checked against. Used directly
/// by `match.zig`'s raw-fallback path (RangeRow/RunRow `flags` bit0/1) on
/// STRINGS-stored raw bounds, and by the build-time consistency gate
/// (design.md §6.4 gate 4).
///
/// `scheme == .none` is never passed here: a `.none` run/range carries no
/// RANGE row at all (§3.4/§3.5) and is matched purely by the ordering-free
/// `versions[]` exact-list, so there is nothing to compare. Calling this
/// with `.none` is a caller bug, not a data condition — it is `unreachable`
/// rather than a returned error, matching format.zig's "corrupt data
/// returns an error, invalid caller usage is unreachable" split.
pub fn compare(scheme: Scheme, a: []const u8, b: []const u8) std.math.Order {
    return switch (scheme) {
        .none => unreachable,
        .semver => semver.compare(a, b),
        .dpkg => dpkg.compare(a, b),
        .rpm => rpm.compare(a, b),
        .apk => apk.compare(a, b),
        .pep440 => pep440.compare(a, b),
        .maven => maven.compare(a, b),
        .gem => gem.compare(a, b),
        .gomod => gomod.compare(a, b),
    };
}

/// Dispatches to the matching scheme module's order-preserving key
/// encoder. Returns `null` — never an error — when `s` is a syntactically
/// valid version for the scheme but falls outside what that encoder can
/// represent as an order-preserving key (design.md §6.2); the shard
/// builder then stores `s` raw and sets the row's raw-fallback flag so
/// `compare` above is used for that row at match time instead. The
/// returned slice, when non-null, is <= 255 bytes (format.zig §3.5's
/// `u8`-length-prefixed KEYS) and is allocated from `gpa`; the caller
/// frees or arena-owns it. `scheme == .none` is `unreachable`, for the
/// same reason as `compare` above.
pub fn encode(gpa: std.mem.Allocator, scheme: Scheme, s: []const u8) !?[]u8 {
    return switch (scheme) {
        .none => unreachable,
        .semver => semver.encode(gpa, s),
        .dpkg => dpkg.encode(gpa, s),
        .rpm => rpm.encode(gpa, s),
        .apk => apk.encode(gpa, s),
        .pep440 => pep440.encode(gpa, s),
        .maven => maven.encode(gpa, s),
        .gem => gem.encode(gpa, s),
        .gomod => gomod.encode(gpa, s),
    };
}

// ---------------------------------------------------------------------
// Signature contract confirmation
// ---------------------------------------------------------------------
//
// Mechanically confirms, at compile time, that every one of the eight
// scheme modules exports `compare`/`encode` with exactly the shape
// documented above — not "close enough": exact parameter types and
// return shape. A module whose signature drifted (wrong param order,
// wrong return type) fails the build here with a named error, rather
// than failing the `switch` above with a generic type-mismatch pointing
// at this file instead of the offending module.

fn assertCompareSignature(comptime name: []const u8, comptime f: anytype) void {
    const info = switch (@typeInfo(@TypeOf(f))) {
        .@"fn" => |fi| fi,
        else => @compileError(name ++ ".compare is not a function"),
    };
    if (info.params.len != 2) {
        @compileError(name ++ ".compare must take exactly (a, b)");
    }
    if (info.params[0].type != []const u8 or info.params[1].type != []const u8) {
        @compileError(name ++ ".compare must take (a: []const u8, b: []const u8)");
    }
    if (info.return_type != std.math.Order) {
        @compileError(name ++ ".compare must return std.math.Order");
    }
}

fn assertEncodeSignature(comptime name: []const u8, comptime f: anytype) void {
    const info = switch (@typeInfo(@TypeOf(f))) {
        .@"fn" => |fi| fi,
        else => @compileError(name ++ ".encode is not a function"),
    };
    if (info.params.len != 2) {
        @compileError(name ++ ".encode must take exactly (gpa, s)");
    }
    if (info.params[0].type != std.mem.Allocator or info.params[1].type != []const u8) {
        @compileError(name ++ ".encode must take (gpa: std.mem.Allocator, s: []const u8)");
    }
    const ret = info.return_type orelse @compileError(name ++ ".encode must have a return type");
    const ret_info = switch (@typeInfo(ret)) {
        .error_union => |ei| ei,
        else => @compileError(name ++ ".encode must return an error union (!?[]u8)"),
    };
    const payload = switch (@typeInfo(ret_info.payload)) {
        .optional => |oi| oi,
        else => @compileError(name ++ ".encode's error union payload must be optional (!?[]u8)"),
    };
    if (payload.child != []u8) {
        @compileError(name ++ ".encode must return !?[]u8 exactly");
    }
}

comptime {
    assertCompareSignature("dpkg", dpkg.compare);
    assertEncodeSignature("dpkg", dpkg.encode);
    assertCompareSignature("rpm", rpm.compare);
    assertEncodeSignature("rpm", rpm.encode);
    assertCompareSignature("apk", apk.compare);
    assertEncodeSignature("apk", apk.encode);
    assertCompareSignature("semver", semver.compare);
    assertEncodeSignature("semver", semver.encode);
    assertCompareSignature("pep440", pep440.compare);
    assertEncodeSignature("pep440", pep440.encode);
    assertCompareSignature("maven", maven.compare);
    assertEncodeSignature("maven", maven.encode);
    assertCompareSignature("gem", gem.compare);
    assertEncodeSignature("gem", gem.encode);
    assertCompareSignature("gomod", gomod.compare);
    assertEncodeSignature("gomod", gomod.encode);
}

test "Scheme wire values match design.md §3.4/§3.5" {
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(Scheme.none));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(Scheme.semver));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(Scheme.dpkg));
    try std.testing.expectEqual(@as(u8, 3), @intFromEnum(Scheme.rpm));
    try std.testing.expectEqual(@as(u8, 4), @intFromEnum(Scheme.apk));
    try std.testing.expectEqual(@as(u8, 5), @intFromEnum(Scheme.pep440));
    try std.testing.expectEqual(@as(u8, 6), @intFromEnum(Scheme.maven));
    try std.testing.expectEqual(@as(u8, 7), @intFromEnum(Scheme.gem));
    try std.testing.expectEqual(@as(u8, 8), @intFromEnum(Scheme.gomod));
}

test "Scheme is a one-byte enum" {
    try std.testing.expectEqual(1, @sizeOf(Scheme));
}

test "fromByte rejects out-of-range bytes without a fault" {
    try std.testing.expectEqual(Scheme.gomod, try fromByte(8));
    try std.testing.expectEqual(Scheme.none, try fromByte(0));
    try std.testing.expectError(error.CorruptShard, fromByte(9));
    try std.testing.expectError(error.CorruptShard, fromByte(255));
}

// ---------------------------------------------------------------------
// Cross-scheme dispatch tests (T014's cross-scheme portion)
// ---------------------------------------------------------------------
//
// Each `version/<scheme>.zig` file already gates itself (tasks.md T014,
// design.md §6.4 gates 1–3) with its own vendored vectors and seeded
// fuzzer, calling its own `compare`/`encode` directly. What that can't
// catch is a *wiring* bug in this file's `switch` — an argument swapped,
// a scheme routed to the wrong module — because it never goes through
// `compare(scheme, ...)`/`encode(gpa, scheme, ...)`. These two tests do:
// one confirms the dispatch reaches exactly the same module the direct
// call would, the other reruns the sign(memcmp(encode)) == sign(compare)
// property (§6.4 gate 3) through the dispatch entry points, across all
// eight schemes in one pass.
//
// The per-scheme string lists below are drawn from the corner cases
// design.md §6.3 names for that scheme (already gated exhaustively by
// each module's own vectors); here they only need to be valid inputs
// that exercise every scheme at least once, not an exhaustive vector set.
const dispatch_vectors = .{
    .{ Scheme.dpkg, dpkg, &[_][]const u8{
        "1.0~rc1", "1.0", "1.0-0", "1.0a", "1.0.0", "1:1.0", "2:0.5",
    } },
    .{ Scheme.rpm, rpm, &[_][]const u8{
        "1.0a", "1.0.1", "1.0~rc1", "1.0^git1", "1.0.5-1", "1.0.5-2", "1:1.0-1",
    } },
    .{ Scheme.apk, apk, &[_][]const u8{
        "1.0", "1.0.1", "1.0a", "1.0_p1", "1.01", "1.001", "1.0_rc1",
    } },
    .{ Scheme.semver, semver, &[_][]const u8{
        "1.0.0-alpha",  "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
        "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",       "1.0.0",
    } },
    .{ Scheme.pep440, pep440, &[_][]const u8{
        "1.0a1", "1.0a1.post2.dev3", "1.0a1.post2", "1.0b1", "1.0.dev1", "1.0",
    } },
    .{ Scheme.maven, maven, &[_][]const u8{
        "1-alpha", "1", "1.0-alpha", "1.0-alpha1", "1.0.1", "2.0",
    } },
    .{ Scheme.gem, gem, &[_][]const u8{
        "1.0.a", "1.0", "1.0.0", "1.0.1", "3.0.0.rc1", "3.0.0",
    } },
    .{ Scheme.gomod, gomod, &[_][]const u8{
        "v1.2.3", "1.2.3", "v1.2.0-0.20200101000000-abcdef123456", "v0.0.0", "v1.3.0",
    } },
};

test "dispatch compare/encode reach exactly the module a direct call would, all 8 schemes" {
    const gpa = std.testing.allocator;
    inline for (dispatch_vectors) |group| {
        const scheme = group[0];
        const mod = group[1];
        const strs = group[2];
        for (strs) |a| {
            for (strs) |b| {
                try std.testing.expectEqual(mod.compare(a, b), compare(scheme, a, b));
            }
            const direct = try mod.encode(gpa, a);
            defer if (direct) |d| gpa.free(d);
            const via_dispatch = try encode(gpa, scheme, a);
            defer if (via_dispatch) |d| gpa.free(d);
            if (direct) |d| {
                try std.testing.expect(via_dispatch != null);
                try std.testing.expectEqualSlices(u8, d, via_dispatch.?);
            } else {
                try std.testing.expect(via_dispatch == null);
            }
        }
    }
}

test "cross-scheme T014 property gate via dispatch: sign(memcmp(encode)) == sign(compare), all 8 schemes together" {
    const gpa = std.testing.allocator;
    inline for (dispatch_vectors) |group| {
        const scheme = group[0];
        const strs = group[2];
        for (strs) |a| {
            for (strs) |b| {
                const order = compare(scheme, a, b);
                const ka = try encode(gpa, scheme, a);
                defer if (ka) |k| gpa.free(k);
                const kb = try encode(gpa, scheme, b);
                defer if (kb) |k| gpa.free(k);
                // design.md §6.2: a string outside what the encoder can
                // represent yields null and is raw-fallback at match time,
                // not gated by memcmp — skip, matching gate 3's "if both
                // encode" clause.
                if (ka == null or kb == null) continue;
                switch (order) {
                    .eq => try std.testing.expectEqualSlices(u8, ka.?, kb.?),
                    .lt => try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, ka.?, kb.?)),
                    .gt => try std.testing.expectEqual(std.math.Order.gt, std.mem.order(u8, ka.?, kb.?)),
                }
            }
        }
    }
}
