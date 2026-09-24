//! Semantic Versioning 2.0.0 comparator and order-preserving key encoder
//! (design.md §6.3 "semver"). Used directly for `Scheme.semver` rows
//! (npm, crates.io, Hex, Pub, and every OSV `SEMVER`-typed range,
//! whatever the underlying ecosystem) and reused by `gomod.zig`, whose
//! core version grammar is semver with a `v` prefix and Go's shorthand
//! defaults.
//!
//! Precedence follows semver.org §11 exactly: major.minor.patch compare
//! numerically; a version with a pre-release has lower precedence than
//! the same version without one; pre-release identifiers are compared
//! left to right, each pair by §11.4.2–§11.4.4 — numeric identifiers
//! compare numerically and are *always* lower than alphanumeric
//! identifiers (§11.4.3, the rule the critique in design.md §6.3 flags
//! as gotten wrong by a shared "alpha 0x10 < numeric 0x20" convention);
//! a larger set of pre-release fields has higher precedence than a
//! smaller set, if all preceding identifiers are equal (§11.4.4); build
//! metadata (`+...`) is ignored for precedence (§10).

const std = @import("std");

/// One dot-separated pre-release identifier, already classified per
/// semver §11.4.3 ("identifiers consisting of only digits are compared
/// numerically").
const Identifier = union(enum) {
    numeric: u64,
    alnum: []const u8,
};

/// Generous enough for any real-world version string; a pre-release list
/// longer than this is treated as unparseable (raw fallback), never
/// truncated.
const max_idents = 32;

pub const Parsed = struct {
    major: u64,
    minor: u64,
    patch: u64,
    pre_len: u8 = 0,
    pre: [max_idents]Identifier = undefined,
};

fn parseNumericComponent(s: []const u8, i: *usize) ?u64 {
    const start = i.*;
    while (i.* < s.len and std.ascii.isDigit(s[i.*])) : (i.* += 1) {}
    if (i.* == start) return null;
    const digits = s[start..i.*];
    // semver §2: no leading zeroes in a numeric component.
    if (digits.len > 1 and digits[0] == '0') return null;
    return std.fmt.parseInt(u64, digits, 10) catch null;
}

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-';
}

/// Parses a strict semver 2.0.0 string. Returns `null` for anything
/// outside the grammar (including a Go `v` prefix — callers that accept
/// that, i.e. `gomod.zig`, strip it first).
pub fn parse(s: []const u8) ?Parsed {
    var i: usize = 0;
    const major = parseNumericComponent(s, &i) orelse return null;
    if (i >= s.len or s[i] != '.') return null;
    i += 1;
    const minor = parseNumericComponent(s, &i) orelse return null;
    if (i >= s.len or s[i] != '.') return null;
    i += 1;
    const patch = parseNumericComponent(s, &i) orelse return null;

    var p: Parsed = .{ .major = major, .minor = minor, .patch = patch };

    if (i < s.len and s[i] == '-') {
        i += 1;
        while (true) {
            const start = i;
            while (i < s.len and s[i] != '.' and s[i] != '+') : (i += 1) {}
            const ident = s[start..i];
            if (ident.len == 0) return null;
            if (p.pre_len >= max_idents) return null;

            var all_digit = true;
            for (ident) |c| {
                if (!std.ascii.isDigit(c)) {
                    all_digit = false;
                    break;
                }
            }
            if (all_digit) {
                if (ident.len > 1 and ident[0] == '0') return null; // §9: no leading zeroes
                const v = std.fmt.parseInt(u64, ident, 10) catch return null;
                p.pre[p.pre_len] = .{ .numeric = v };
            } else {
                for (ident) |c| {
                    if (!isIdentChar(c)) return null;
                }
                p.pre[p.pre_len] = .{ .alnum = ident };
            }
            p.pre_len += 1;

            if (i < s.len and s[i] == '.') {
                i += 1;
                continue;
            }
            break;
        }
    }

    if (i < s.len and s[i] == '+') {
        i += 1;
        const start = i;
        while (i < s.len) : (i += 1) {
            if (!isIdentChar(s[i]) and s[i] != '.') return null;
        }
        if (i == start) return null; // "+" with nothing after it
    }

    if (i != s.len) return null;
    return p;
}

fn compareIdentifier(x: Identifier, y: Identifier) std.math.Order {
    return switch (x) {
        .numeric => |xv| switch (y) {
            .numeric => |yv| std.math.order(xv, yv),
            .alnum => .lt, // §11.4.3: numeric identifiers always sort lower.
        },
        .alnum => |xs| switch (y) {
            .numeric => .gt,
            .alnum => |ys| std.mem.order(u8, xs, ys),
        },
    };
}

pub fn compareParsed(pa: Parsed, pb: Parsed) std.math.Order {
    if (pa.major != pb.major) return std.math.order(pa.major, pb.major);
    if (pa.minor != pb.minor) return std.math.order(pa.minor, pb.minor);
    if (pa.patch != pb.patch) return std.math.order(pa.patch, pb.patch);
    if (pa.pre_len == 0 and pb.pre_len == 0) return .eq;
    if (pa.pre_len == 0) return .gt; // §11.4.4: no pre-release outranks any pre-release.
    if (pb.pre_len == 0) return .lt;

    const n = @min(pa.pre_len, pb.pre_len);
    var idx: usize = 0;
    while (idx < n) : (idx += 1) {
        const ord = compareIdentifier(pa.pre[idx], pb.pre[idx]);
        if (ord != .eq) return ord;
    }
    return std.math.order(pa.pre_len, pb.pre_len); // more fields => higher precedence.
}

/// The native comparator (design.md §6, the "ground truth" the encoder
/// is gated against). Falls back to a plain byte compare for a string
/// either side cannot parse, which keeps `compare` total (never a fault)
/// without claiming semver-meaningful precedence for a value `encode`
/// already rejects as raw.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    const pa = parse(a) orelse return std.mem.order(u8, a, b);
    const pb = parse(b) orelse return std.mem.order(u8, a, b);
    return compareParsed(pa, pb);
}

/// A key byte long enough for the worst realistic input; encoding bails
/// out (`return null`) well before this so a pathological input never
/// overflows the stack buffer.
const scratch_cap = 1024;
/// Safety margin below `scratch_cap` at which encoding gives up rather
/// than risk running past the buffer on the next append.
const scratch_guard = scratch_cap - 32;

fn appendNum(buf: []u8, len: *usize, val: u64) void {
    buf[len.*] = 0x20;
    len.* += 1;
    if (val == 0) {
        buf[len.*] = 0x00;
        len.* += 1;
        return;
    }
    var digits: [20]u8 = undefined;
    const s = std.fmt.bufPrint(&digits, "{d}", .{val}) catch unreachable;
    buf[len.*] = @intCast(s.len);
    len.* += 1;
    @memcpy(buf[len.*..][0..s.len], s);
    len.* += s.len;
}

/// Writes `p`'s order-preserving key into `buf`, per design.md §6.3:
/// `num(major) num(minor) num(patch)`, then `0xFF` when there is no
/// pre-release (release outranks every pre-release) else `0x00`
/// followed by the pre-release identifiers — numeric `[0x10][num]`,
/// alphanumeric `[0x20][bytes][0x00]` — terminated by `END` (`0x02`) so
/// a shorter identifier list sorts lower. Build metadata is dropped.
/// Returns the number of bytes written, or `null` if `buf` would
/// overflow.
pub fn encodeParsed(p: Parsed, buf: []u8) ?usize {
    var len: usize = 0;
    appendNum(buf, &len, p.major);
    appendNum(buf, &len, p.minor);
    appendNum(buf, &len, p.patch);
    if (len >= scratch_guard) return null;

    if (p.pre_len == 0) {
        buf[len] = 0xFF;
        len += 1;
    } else {
        buf[len] = 0x00;
        len += 1;
        var idx: usize = 0;
        while (idx < p.pre_len) : (idx += 1) {
            if (len >= scratch_guard) return null;
            switch (p.pre[idx]) {
                .numeric => |v| {
                    buf[len] = 0x10;
                    len += 1;
                    appendNum(buf, &len, v);
                },
                .alnum => |a| {
                    if (len + 2 + a.len >= scratch_guard) return null;
                    buf[len] = 0x20;
                    len += 1;
                    @memcpy(buf[len..][0..a.len], a);
                    len += a.len;
                    buf[len] = 0x00;
                    len += 1;
                },
            }
        }
        buf[len] = 0x02;
        len += 1;
    }
    return len;
}

/// `encode`/`compare` dispatch contract (`version/scheme.zig`): an
/// order-preserving key for `s`, allocated from `gpa`, or `null` when
/// `s` is not a valid semver string (never an error — the row is then
/// stored raw and `compare` is used at match time).
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    const p = parse(s) orelse return null;
    var buf: [scratch_cap]u8 = undefined;
    const len = encodeParsed(p, &buf) orelse return null;
    if (len > 255) return null; // KEYS is u8-length-prefixed (format.zig §3.5).
    return try gpa.dupe(u8, buf[0..len]);
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

const testing = std.testing;

fn expectLess(a: []const u8, b: []const u8) !void {
    try testing.expectEqual(std.math.Order.lt, compare(a, b));
    try testing.expectEqual(std.math.Order.gt, compare(b, a));
}

test "semver.org §11 precedence chain" {
    const chain = [_][]const u8{
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
    };
    var i: usize = 0;
    while (i + 1 < chain.len) : (i += 1) {
        try expectLess(chain[i], chain[i + 1]);
    }
}

test "numeric identifiers always sort below alphanumeric ones" {
    // The rule the critique flagged: NOT "alpha < numeric" by first byte
    // of a shared convention — numeric is always lower, regardless of
    // value or the alphanumeric string's contents.
    try expectLess("1.0.0-9999999", "1.0.0-a");
    try expectLess("1.0.0-0", "1.0.0-0a");
}

test "release outranks any pre-release, more fields outrank fewer" {
    try expectLess("1.0.0-alpha", "1.0.0");
    try expectLess("1.0.0-alpha", "1.0.0-alpha.1");
}

test "build metadata is ignored for precedence" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0.0+build1", "1.0.0+build2"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0.0-alpha+1", "1.0.0-alpha+2"));
}

test "leading zeroes are rejected" {
    try testing.expect(parse("1.01.0") == null);
    try testing.expect(parse("1.0.0-01") == null);
    try testing.expect(parse("01.0.0") == null);
}

test "encode returns null for an unparseable string, compare stays total" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "not-a-version"));
    // compare() never errors even for garbage, though its answer is only
    // meaningful when both sides parse.
    _ = compare("not-a-version", "also-not-one");
}

test "encode is order-preserving: memcmp of keys agrees with compare" {
    const gpa = testing.allocator;
    const chain = [_][]const u8{
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.1.0",
        "2.0.0",
    };
    var keys: [chain.len][]u8 = undefined;
    for (chain, 0..) |v, idx| {
        keys[idx] = (try encode(gpa, v)).?;
    }
    defer for (keys) |k| gpa.free(k);

    var i: usize = 0;
    while (i + 1 < keys.len) : (i += 1) {
        try testing.expect(std.mem.order(u8, keys[i], keys[i + 1]) == .lt);
    }
}

test "property: sign(memcmp(encode)) == sign(compare) over vendored vectors and a seeded fuzzer" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    for ([_][]const u8{
        "0.0.0",         "1.0.0-alpha",     "1.0.0-alpha.1",  "1.0.0-alpha.beta",
        "1.0.0-beta",    "1.0.0-beta.2",    "1.0.0-beta.11",  "1.0.0-rc.1",
        "1.0.0",         "1.0.1",           "1.1.0",          "2.0.0",
        "1.0.0-0.3.7",   "1.0.0-x.7.z.92",  "1.0.0-x-y-z.--", "10.2.3",
        "1.2.3+build.1", "1.2.3-rc.1+meta",
    }) |v| try vectors.append(v);

    // Fixed-seed deterministic fuzzer (Constitution IV: no Date.now()/
    // Math.random()-equivalent) generating syntactically valid semver
    // strings from a small alphabet.
    var prng = std.Random.DefaultPrng.init(0xC0FFEE);
    const rnd = prng.random();
    var gi: usize = 0;
    while (gi < 200) : (gi += 1) {
        var gen_buf: [64]u8 = undefined;
        var len: usize = (std.fmt.bufPrint(&gen_buf, "{d}.{d}.{d}", .{
            rnd.intRangeAtMost(u32, 0, 5),
            rnd.intRangeAtMost(u32, 0, 5),
            rnd.intRangeAtMost(u32, 0, 5),
        }) catch unreachable).len;
        if (rnd.boolean()) {
            const alpha = [_][]const u8{ "alpha", "beta", "rc", "0", "1", "10", "x" };
            len += (std.fmt.bufPrint(gen_buf[len..], "-{s}", .{alpha[rnd.intRangeLessThan(usize, 0, alpha.len)]}) catch unreachable).len;
            if (rnd.boolean()) {
                len += (std.fmt.bufPrint(gen_buf[len..], ".{d}", .{rnd.intRangeAtMost(u32, 0, 20)}) catch unreachable).len;
            }
        }
        try vectors.append(try gpa.dupe(u8, gen_buf[0..len]));
    }
    defer for (vectors.items[18..]) |s| gpa.free(s);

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
