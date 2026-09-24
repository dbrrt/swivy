//! RubyGems version comparator and order-preserving key encoder
//! (design.md §6.3 "RubyGems"), for `Scheme.gem` rows.
//!
//! Mirrors `Gem::Version#<=>`: a version's *canonical segments* are the
//! maximal runs of digits or letters in the string (`.` and `-` are
//! separators only, never emitted as segments — `Gem::Version` extracts
//! them with `version.scan(/[0-9]+|[a-z]+/i)`). Canonical segments
//! compare position-wise: numeric segments numerically, string segments
//! lexically, and — the rule the critique in design.md §6.3 calls out —
//! a *string* segment sorts below *any* integer segment, including the
//! implicit `0` a shorter version is padded with where a longer one
//! still has a segment. That combination is what gives
//! `1.0.a < 1.0 == 1.0.0 < 1.0.1` and `3.0.0.rc1 < 3.0.0`: at the
//! position where `"1.0.a"`/`"3.0.0.rc1"` have a string segment, the
//! other side has either an explicit `0` or no segment at all (padded to
//! `0`) — both encode identically, and both lose to the string segment.
//!
//! A padded `0` cannot be expressed by simply ending the key early:
//! under `memcmp` a proper prefix always sorts *below* the longer key,
//! which is the opposite of what "missing == 0, and 0 beats a string" or
//! "0 loses to a positive integer" needs. So every key is padded to a
//! fixed 16 segment slots (`max_segments`), each slot one of: string
//! `[0x04][bytes][0x00]` < zero `[0x08]` < positive integer `num(v)`
//! (`num`'s own leading byte is `0x20`, which already sorts above
//! `0x08`) — with an explicit `"0"` segment and a padding slot both
//! encoded identically as `[0x08]`. A version with more than 15 real
//! segments cannot fit this fixed layout and is rejected by `encode`
//! (raw fallback); `compare` still handles it natively, with no such
//! limit, since it needs no fixed-width key.

const std = @import("std");

/// `encode`'s fixed slot count (design.md §6.3: "padded to exactly 16
/// segment slots").
const encoded_slots = 16;
/// `encode`'s real-segment limit ("more than 15 segments are rejected").
const max_encodable_segments = encoded_slots - 1;

/// Generous cap for `compare`, which has no fixed-width requirement;
/// only pathologically long strings exceed it, and those fall back to a
/// byte compare like any other unparseable input.
const max_segments = 64;
const max_token = 48;

const Segment = union(enum) {
    int: u64,
    str: struct { buf: [max_token]u8, len: u8 },
};

pub const Parsed = struct {
    segments: [max_segments]Segment = undefined,
    len: u8 = 0,
};

/// Splits `s` into canonical segments. Returns `null` for an empty
/// string, a character that is neither a digit, an ASCII letter, `.` nor
/// `-`, or more segments than `compare` can hold.
pub fn parse(s: []const u8) ?Parsed {
    if (s.len == 0) return null;
    var p: Parsed = .{};
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '.' or c == '-') {
            i += 1;
            continue;
        }
        if (std.ascii.isDigit(c)) {
            const start = i;
            while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {}
            if (p.len >= max_segments) return null;
            p.segments[p.len] = .{ .int = std.fmt.parseInt(u64, s[start..i], 10) catch return null };
            p.len += 1;
        } else if (std.ascii.isAlphabetic(c)) {
            const start = i;
            while (i < s.len and std.ascii.isAlphabetic(s[i])) : (i += 1) {}
            const seg = s[start..i];
            if (seg.len > max_token or p.len >= max_segments) return null;
            var item: Segment = .{ .str = .{ .buf = undefined, .len = @intCast(seg.len) } };
            @memcpy(item.str.buf[0..seg.len], seg);
            p.segments[p.len] = item;
            p.len += 1;
        } else {
            return null;
        }
    }
    if (p.len == 0) return null;
    return p;
}

fn compareSegment(x: Segment, y: Segment) std.math.Order {
    return switch (x) {
        .int => |xv| switch (y) {
            .int => |yv| std.math.order(xv, yv),
            .str => .gt, // a string segment sorts below any integer, even 0.
        },
        .str => |xs| switch (y) {
            .int => .lt,
            .str => |ys| std.mem.order(u8, xs.buf[0..xs.len], ys.buf[0..ys.len]),
        },
    };
}

/// Position-wise segment comparison, missing trailing segments on the
/// shorter side treated as `0` (`Gem::Version#<=>`).
pub fn compareParsed(pa: Parsed, pb: Parsed) std.math.Order {
    const n = @max(pa.len, pb.len);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const sa: Segment = if (i < pa.len) pa.segments[i] else .{ .int = 0 };
        const sb: Segment = if (i < pb.len) pb.segments[i] else .{ .int = 0 };
        const ord = compareSegment(sa, sb);
        if (ord != .eq) return ord;
    }
    return .eq;
}

/// The native comparator (ground truth for the encoder gate, and the
/// raw-fallback path's comparator). Falls back to a plain byte compare
/// for a string either side cannot parse, keeping the function total.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    const pa = parse(a) orelse return std.mem.order(u8, a, b);
    const pb = parse(b) orelse return std.mem.order(u8, a, b);
    return compareParsed(pa, pb);
}

const scratch_cap = 1024;
const scratch_guard = scratch_cap - 64;

fn appendNum(buf: []u8, len: *usize, val: u64) void {
    buf[len.*] = 0x20;
    len.* += 1;
    if (val == 0) {
        buf[len.*] = 0x00;
        len.* += 1;
        return;
    }
    var digits: [20]u8 = undefined;
    const ds = std.fmt.bufPrint(&digits, "{d}", .{val}) catch unreachable;
    buf[len.*] = @intCast(ds.len);
    len.* += 1;
    @memcpy(buf[len.*..][0..ds.len], ds);
    len.* += ds.len;
}

/// Writes `p`'s order-preserving key: exactly `encoded_slots` (16)
/// fixed-position slots, each a string, zero or positive-integer segment
/// as described in the file doc comment. Returns `null` when `p` has
/// more than `max_encodable_segments` (15) real segments.
pub fn encodeParsed(p: Parsed, buf: []u8) ?usize {
    if (p.len > max_encodable_segments) return null;
    var len: usize = 0;
    var slot: usize = 0;
    while (slot < encoded_slots) : (slot += 1) {
        const seg: Segment = if (slot < p.len) p.segments[slot] else .{ .int = 0 };
        switch (seg) {
            .int => |v| {
                if (v == 0) {
                    if (len >= scratch_guard) return null;
                    buf[len] = 0x08;
                    len += 1;
                } else {
                    if (len >= scratch_guard) return null;
                    appendNum(buf, &len, v);
                }
            },
            .str => |st| {
                const bytes = st.buf[0..st.len];
                if (len + 2 + bytes.len >= scratch_guard) return null;
                buf[len] = 0x04;
                len += 1;
                @memcpy(buf[len..][0..bytes.len], bytes);
                len += bytes.len;
                buf[len] = 0x00;
                len += 1;
            },
        }
    }
    return len;
}

/// `encode`/`compare` dispatch contract (`version/scheme.zig`).
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    const p = parse(s) orelse return null;
    var buf: [scratch_cap]u8 = undefined;
    const len = encodeParsed(p, &buf) orelse return null;
    if (len > 255) return null;
    return try gpa.dupe(u8, buf[0..len]);
}

// ---------------------------------------------------------------------
// Tests (`test_gem_version.rb`'s documented ordering rules)
// ---------------------------------------------------------------------

const testing = std.testing;

fn expectLess(a: []const u8, b: []const u8) !void {
    try testing.expectEqual(std.math.Order.lt, compare(a, b));
    try testing.expectEqual(std.math.Order.gt, compare(b, a));
}

test "the design.md worked example: 1.0.a < 1.0 == 1.0.0 < 1.0.1" {
    try expectLess("1.0.a", "1.0");
    try testing.expectEqual(std.math.Order.eq, compare("1.0", "1.0.0"));
    try expectLess("1.0.0", "1.0.1");
}

test "pre segments sort below release: 3.0.0.rc1 < 3.0.0" {
    try expectLess("3.0.0.rc1", "3.0.0");
}

test "a shorter version padded with 0 beats a positive continuation, loses to a string one" {
    try expectLess("1.0.0.alpha", "1.0.0.alpha.1"); // 0 (padding) < 1
    try expectLess("1.0.alpha", "1.0"); // string < 0 (padding)
}

test "numeric segments compare numerically, not lexically" {
    try expectLess("1.9", "1.10");
    try expectLess("1.2", "1.9");
}

test "hyphens and dots are equivalent separators" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0-alpha", "1.0.alpha"));
}

test "leading zeros within a numeric segment do not change its value" {
    try testing.expectEqual(std.math.Order.eq, compare("1.01", "1.1"));
}

test "more than 15 segments is rejected by encode but still ordered by compare" {
    const gpa = testing.allocator;
    const long = "1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1"; // 17 segments
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, long));
    try expectLess("1.0", long);
}

test "invalid characters are rejected" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0 beta"));
    try testing.expect(parse("") == null);
}

test "encode is order-preserving: memcmp of keys agrees with compare" {
    const gpa = testing.allocator;
    const chain = [_][]const u8{
        "1.0.a",
        "1.0.alpha",
        "1.0.0.alpha",
        "1.0.0.alpha.1",
        "1.0.0.beta",
        "1.0.0",
        "1.0.1",
        "1.1",
        "1.9",
        "1.10",
        "2.0",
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
        try testing.expect(ord == .lt or ord == .eq);
    }
    // 1.0.a and 1.0.alpha are close but genuinely different keys.
    try testing.expect(std.mem.order(u8, keys[0], keys[1]) != .eq);
}

test "property: sign(memcmp(encode)) == sign(compare) over vendored vectors and a seeded fuzzer" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    for ([_][]const u8{
        "1.0.a",      "1.0",       "1.0.0",    "1.0.1",     "3.0.0.rc1",
        "3.0.0",      "1.0.alpha", "1.0.beta", "1.0.0.pre", "1.9",
        "1.10",       "1.2.3",     "0.0.1",    "10.0.0",    "1.0-alpha",
        "1.0.alpha1",
    }) |v| try vectors.append(v);

    var prng = std.Random.DefaultPrng.init(0x600DF00D);
    const rnd = prng.random();
    var gi: usize = 0;
    while (gi < 250) : (gi += 1) {
        var gen_buf: [64]u8 = undefined;
        var len: usize = 0;
        const nsegs = rnd.intRangeAtMost(u32, 1, 5);
        var s: usize = 0;
        while (s < nsegs) : (s += 1) {
            if (s > 0) {
                gen_buf[len] = '.';
                len += 1;
            }
            if (rnd.boolean()) {
                len += (std.fmt.bufPrint(gen_buf[len..], "{d}", .{rnd.intRangeAtMost(u32, 0, 20)}) catch unreachable).len;
            } else {
                const words = [_][]const u8{ "alpha", "beta", "rc", "pre", "dev" };
                const w = words[rnd.intRangeLessThan(usize, 0, words.len)];
                @memcpy(gen_buf[len..][0..w.len], w);
                len += w.len;
            }
        }
        try vectors.append(try gpa.dupe(u8, gen_buf[0..len]));
    }
    defer for (vectors.items[16..]) |s| gpa.free(s);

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
