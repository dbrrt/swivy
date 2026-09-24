//! PEP 440 version comparator and order-preserving key encoder
//! (design.md §6.3 "PEP 440"), for `Scheme.pep440` rows (PyPI).
//!
//! The comparison key is the `packaging.version._cmpkey` 6-tuple
//! `(epoch, release, pre, post, dev, local)`: this file's `compareParsed`
//! is a direct, field-by-field port of that function (not a hand-rolled
//! "phase byte", which cannot express `1.0a1 < 1.0a1.post2.dev3 <
//! 1.0a1.post2 < 1.0b1` — a post-release and a dev-release combine
//! independently of the pre-release phase). Every rule below is taken
//! from the PEP 440 spec text ("Version comparison and ordering") and
//! cross-checked against `packaging`'s `_cmpkey`, not assumed from
//! memory — in particular the *local* version segment order, which an
//! earlier sketch (per design.md §6.3) got inverted: local segments
//! compare pairwise, numeric parts numerically, alphanumeric parts
//! lexically, a numeric part always outranks an alphanumeric part at the
//! same position (`packaging` maps int items to `(i, "")` and string
//! items to `(-inf, s)` — the leading `-inf` is what makes every string
//! item lose to every int item regardless of value), and a shorter local
//! version that is otherwise a prefix of a longer one sorts *below* it.
//!
//! Normalisation (PEP 440 §"Normalization") is applied while parsing:
//! case-insensitive; `c`/`pre`/`preview` → `rc`, `alpha`/`a` → `a`,
//! `beta`/`b` → `b`; implicit post-release `-N`; `rev`/`r` accepted as
//! `post`; an optional leading `v`; local-segment separators `-_.` are
//! all treated as segment breaks. Legacy (non-PEP-440) version strings
//! that `packaging` rejects are rejected here too — `compare` then falls
//! back to a plain byte compare so it stays total without claiming
//! PEP-440-meaningful precedence for a value `encode` already rejects as
//! raw (the row is then stored raw and compared natively at match time,
//! same policy as `semver.zig`/`gomod.zig`).

const std = @import("std");

const max_release = 16;
const max_local = 8;
const max_token = 40;

const LocalItem = union(enum) {
    int: u64,
    str: struct { buf: [max_token]u8, len: u8 },
};

pub const Parsed = struct {
    epoch: u64 = 0,
    release: [max_release]u64 = undefined,
    release_len: u8 = 0,
    has_pre: bool = false,
    pre_letter: u8 = 0, // 0 = a, 1 = b, 2 = rc
    pre_n: u64 = 0,
    has_post: bool = false,
    post_n: u64 = 0,
    has_dev: bool = false,
    dev_n: u64 = 0,
    has_local: bool = false,
    local: [max_local]LocalItem = undefined,
    local_len: u8 = 0,
};

fn isSep(c: u8) bool {
    return c == '-' or c == '_' or c == '.';
}

/// Parses a PEP 440 version string. Returns `null` for anything the
/// grammar (as normalised above) does not accept.
pub fn parse(raw: []const u8) ?Parsed {
    if (raw.len == 0 or raw.len > 400) return null;
    var lower_buf: [400]u8 = undefined;
    for (raw, 0..) |c, idx| lower_buf[idx] = std.ascii.toLower(c);
    const s = lower_buf[0..raw.len];
    const n = s.len;
    var i: usize = 0;

    if (i < n and s[i] == 'v') i += 1;

    var p: Parsed = .{};

    // Epoch: `N!` (missing = 0).
    {
        var j = i;
        while (j < n and std.ascii.isDigit(s[j])) : (j += 1) {}
        if (j > i and j < n and s[j] == '!') {
            p.epoch = std.fmt.parseInt(u64, s[i..j], 10) catch return null;
            i = j + 1;
        }
    }

    // Release segment: `N(.N)*`.
    {
        var first = true;
        while (true) {
            const start = i;
            while (i < n and std.ascii.isDigit(s[i])) : (i += 1) {}
            if (i == start) {
                if (first) return null;
                break;
            }
            if (p.release_len >= max_release) return null;
            p.release[p.release_len] = std.fmt.parseInt(u64, s[start..i], 10) catch return null;
            p.release_len += 1;
            first = false;
            if (i < n and s[i] == '.' and i + 1 < n and std.ascii.isDigit(s[i + 1])) {
                i += 1;
                continue;
            }
            break;
        }
    }

    // Pre-release: optional separator, then a/alpha, b/beta, c/pre/preview/rc,
    // optional separator, optional digits.
    {
        const save = i;
        var j = i;
        if (j < n and isSep(s[j])) j += 1;
        const word_start = j;
        while (j < n and std.ascii.isAlphabetic(s[j])) : (j += 1) {}
        const word = s[word_start..j];
        const letter_code: ?u8 = blk: {
            if (std.mem.eql(u8, word, "a") or std.mem.eql(u8, word, "alpha")) break :blk 0;
            if (std.mem.eql(u8, word, "b") or std.mem.eql(u8, word, "beta")) break :blk 1;
            if (std.mem.eql(u8, word, "c") or std.mem.eql(u8, word, "rc") or
                std.mem.eql(u8, word, "pre") or std.mem.eql(u8, word, "preview")) break :blk 2;
            break :blk null;
        };
        if (letter_code) |lc| {
            i = j;
            if (i < n and isSep(s[i])) i += 1;
            const dstart = i;
            while (i < n and std.ascii.isDigit(s[i])) : (i += 1) {}
            p.pre_n = if (i > dstart) (std.fmt.parseInt(u64, s[dstart..i], 10) catch return null) else 0;
            p.has_pre = true;
            p.pre_letter = lc;
        } else {
            i = save;
        }
    }

    // Post-release: implicit `-N`, or separator? + post|rev|r + separator? + digits?.
    {
        if (i < n and s[i] == '-' and i + 1 < n and std.ascii.isDigit(s[i + 1])) {
            i += 1;
            const dstart = i;
            while (i < n and std.ascii.isDigit(s[i])) : (i += 1) {}
            p.post_n = std.fmt.parseInt(u64, s[dstart..i], 10) catch return null;
            p.has_post = true;
        } else {
            const save = i;
            var j = i;
            if (j < n and isSep(s[j])) j += 1;
            const word_start = j;
            while (j < n and std.ascii.isAlphabetic(s[j])) : (j += 1) {}
            const word = s[word_start..j];
            if (word.len > 0 and (std.mem.eql(u8, word, "post") or std.mem.eql(u8, word, "rev") or std.mem.eql(u8, word, "r"))) {
                i = j;
                if (i < n and isSep(s[i])) i += 1;
                const dstart = i;
                while (i < n and std.ascii.isDigit(s[i])) : (i += 1) {}
                p.post_n = if (i > dstart) (std.fmt.parseInt(u64, s[dstart..i], 10) catch return null) else 0;
                p.has_post = true;
            } else {
                i = save;
            }
        }
    }

    // Dev-release: separator? + "dev" + separator? + digits?.
    {
        const save = i;
        var j = i;
        if (j < n and isSep(s[j])) j += 1;
        const word_start = j;
        while (j < n and std.ascii.isAlphabetic(s[j])) : (j += 1) {}
        const word = s[word_start..j];
        if (std.mem.eql(u8, word, "dev")) {
            i = j;
            if (i < n and isSep(s[i])) i += 1;
            const dstart = i;
            while (i < n and std.ascii.isDigit(s[i])) : (i += 1) {}
            p.dev_n = if (i > dstart) (std.fmt.parseInt(u64, s[dstart..i], 10) catch return null) else 0;
            p.has_dev = true;
        } else {
            i = save;
        }
    }

    // Local version: `+` alnum-segment (`[-_.]` alnum-segment)*.
    if (i < n and s[i] == '+') {
        i += 1;
        p.has_local = true;
        while (true) {
            const start = i;
            while (i < n and std.ascii.isAlphanumeric(s[i])) : (i += 1) {}
            if (i == start) return null;
            const seg = s[start..i];
            if (p.local_len >= max_local) return null;
            var all_digit = true;
            for (seg) |c| {
                if (!std.ascii.isDigit(c)) {
                    all_digit = false;
                    break;
                }
            }
            if (all_digit) {
                p.local[p.local_len] = .{ .int = std.fmt.parseInt(u64, seg, 10) catch return null };
            } else {
                if (seg.len > max_token) return null;
                var item: LocalItem = .{ .str = .{ .buf = undefined, .len = @intCast(seg.len) } };
                @memcpy(item.str.buf[0..seg.len], seg);
                p.local[p.local_len] = item;
            }
            p.local_len += 1;
            if (i < n and isSep(s[i])) {
                i += 1;
                continue;
            }
            break;
        }
    }

    if (i != n) return null;
    return p;
}

const PreCategory = enum(u8) { neg_inf = 0, real = 1, pos_inf = 2 };

fn preCategory(p: Parsed) PreCategory {
    if (!p.has_pre and !p.has_post and p.has_dev) return .neg_inf; // "1.0.dev1"
    if (!p.has_pre) return .pos_inf; // final (or has post, no pre)
    return .real;
}

fn compareLocalItem(x: LocalItem, y: LocalItem) std.math.Order {
    return switch (x) {
        .int => |xv| switch (y) {
            .int => |yv| std.math.order(xv, yv),
            .str => .gt, // int items always outrank string items.
        },
        .str => |xs| switch (y) {
            .int => .lt,
            .str => |ys| std.mem.order(u8, xs.buf[0..xs.len], ys.buf[0..ys.len]),
        },
    };
}

/// Structured comparison mirroring `packaging.version._cmpkey`'s tuple
/// order exactly: epoch, release, pre, post, dev, local.
pub fn compareParsed(pa: Parsed, pb: Parsed) std.math.Order {
    if (pa.epoch != pb.epoch) return std.math.order(pa.epoch, pb.epoch);

    const rn = @max(pa.release_len, pb.release_len);
    var ri: usize = 0;
    while (ri < rn) : (ri += 1) {
        const av: u64 = if (ri < pa.release_len) pa.release[ri] else 0;
        const bv: u64 = if (ri < pb.release_len) pb.release[ri] else 0;
        if (av != bv) return std.math.order(av, bv);
    }

    const cat_a = preCategory(pa);
    const cat_b = preCategory(pb);
    if (cat_a != cat_b) return std.math.order(@intFromEnum(cat_a), @intFromEnum(cat_b));
    if (cat_a == .real) {
        if (pa.pre_letter != pb.pre_letter) return std.math.order(pa.pre_letter, pb.pre_letter);
        if (pa.pre_n != pb.pre_n) return std.math.order(pa.pre_n, pb.pre_n);
    }

    if (pa.has_post != pb.has_post) return if (!pa.has_post) .lt else .gt;
    if (pa.has_post and pa.post_n != pb.post_n) return std.math.order(pa.post_n, pb.post_n);

    if (pa.has_dev != pb.has_dev) return if (pa.has_dev) .lt else .gt;
    if (pa.has_dev and pa.dev_n != pb.dev_n) return std.math.order(pa.dev_n, pb.dev_n);

    if (pa.has_local != pb.has_local) return if (!pa.has_local) .lt else .gt;
    if (pa.has_local) {
        const ln = @min(pa.local_len, pb.local_len);
        var li: usize = 0;
        while (li < ln) : (li += 1) {
            const ord = compareLocalItem(pa.local[li], pb.local[li]);
            if (ord != .eq) return ord;
        }
        if (pa.local_len != pb.local_len) return std.math.order(pa.local_len, pb.local_len);
    }

    return .eq;
}

/// The native comparator (ground truth for the encoder gates). Falls
/// back to a plain byte compare when either side is not valid PEP 440 —
/// `packaging` itself raises `InvalidVersion` there; this stays total.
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

/// Writes `p`'s order-preserving key per design.md §6.3: `num(epoch) ‖
/// release segments as num ‖ END ‖ pre ‖ post ‖ dev ‖ local`, where `pre`
/// = `0x00`/`0xF0`/`[0x10|0x20|0x30][num]`, `post` = `0x00`/`[0x10][num]`,
/// `dev` = `0xF0`/`[0x10][num]`, and `local` = `0x00` (absent) or `0x10`
/// followed by items (`str` = `[0x10][bytes][0x00]` < `int` =
/// `[0x20][num]`) then `END` (`0x02`), so a shorter local segment list
/// that is otherwise equal sorts below a longer one.
pub fn encodeParsed(p: Parsed, buf: []u8) ?usize {
    var len: usize = 0;
    appendNum(buf, &len, p.epoch);
    // packaging._cmpkey strips trailing zero release segments before
    // comparing (`itertools.dropwhile(lambda x: x == 0, reversed(release))`);
    // `compareParsed` gets the same effect for free by zero-padding the
    // shorter side, so the encoder must strip here too or "1" and "1.0"
    // — equal under `compare` — would produce different-length, and
    // therefore non-equal, byte keys.
    var release_len = p.release_len;
    while (release_len > 0 and p.release[release_len - 1] == 0) release_len -= 1;
    var ri: usize = 0;
    while (ri < release_len) : (ri += 1) {
        if (len >= scratch_guard) return null;
        appendNum(buf, &len, p.release[ri]);
    }
    if (len >= scratch_guard) return null;
    buf[len] = 0x02; // END after release
    len += 1;

    switch (preCategory(p)) {
        .neg_inf => {
            buf[len] = 0x00;
            len += 1;
        },
        .pos_inf => {
            buf[len] = 0xF0;
            len += 1;
        },
        .real => {
            buf[len] = switch (p.pre_letter) {
                0 => 0x10,
                1 => 0x20,
                else => 0x30,
            };
            len += 1;
            if (len >= scratch_guard) return null;
            appendNum(buf, &len, p.pre_n);
        },
    }
    if (len >= scratch_guard) return null;

    if (!p.has_post) {
        buf[len] = 0x00;
        len += 1;
    } else {
        buf[len] = 0x10;
        len += 1;
        if (len >= scratch_guard) return null;
        appendNum(buf, &len, p.post_n);
    }
    if (len >= scratch_guard) return null;

    if (!p.has_dev) {
        buf[len] = 0xF0;
        len += 1;
    } else {
        buf[len] = 0x10;
        len += 1;
        if (len >= scratch_guard) return null;
        appendNum(buf, &len, p.dev_n);
    }
    if (len >= scratch_guard) return null;

    if (!p.has_local) {
        buf[len] = 0x00;
        len += 1;
    } else {
        buf[len] = 0x10;
        len += 1;
        var li: usize = 0;
        while (li < p.local_len) : (li += 1) {
            if (len >= scratch_guard) return null;
            switch (p.local[li]) {
                .int => |v| {
                    buf[len] = 0x20;
                    len += 1;
                    appendNum(buf, &len, v);
                },
                .str => |st| {
                    const bytes = st.buf[0..st.len];
                    if (len + 2 + bytes.len >= scratch_guard) return null;
                    buf[len] = 0x10;
                    len += 1;
                    @memcpy(buf[len..][0..bytes.len], bytes);
                    len += bytes.len;
                    buf[len] = 0x00;
                    len += 1;
                },
            }
        }
        if (len >= scratch_guard) return null;
        buf[len] = 0x02; // END
        len += 1;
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
// Tests (`packaging`'s ordered `VERSIONS` list and the PEP 440 spec text)
// ---------------------------------------------------------------------

const testing = std.testing;

fn expectLess(a: []const u8, b: []const u8) !void {
    try testing.expectEqual(std.math.Order.lt, compare(a, b));
    try testing.expectEqual(std.math.Order.gt, compare(b, a));
}

test "epoch dominates everything else" {
    try expectLess("1.0", "1!0.1");
}

test "pre < release < post, dev < pre-release-with-dev-only < ...: the tuple-order chain" {
    // The chain design.md flags as impossible to express with a single
    // "phase byte": a post-release and a dev-release combine
    // independently of the pre-release phase.
    try expectLess("1.0a1", "1.0a1.post2.dev3");
    try expectLess("1.0a1.post2.dev3", "1.0a1.post2");
    try expectLess("1.0a1.post2", "1.0b1");
}

test "dev-only release sorts below every pre-release" {
    try expectLess("1.0.dev1", "1.0a1");
    try expectLess("1.0.dev1", "1.0.dev2");
}

test "pre-release sorts below the final release, post-release sorts above" {
    try expectLess("1.0a1", "1.0");
    try expectLess("1.0", "1.0.post1");
    try expectLess("1.0.post1", "1.0.post2");
}

test "normalisation: c/pre/preview alias rc, alpha/beta alias a/b" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0c1", "1.0rc1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0pre1", "1.0rc1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0preview1", "1.0rc1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0alpha1", "1.0a1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0beta1", "1.0b1"));
}

test "implicit post-release and rev/r aliases" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0-1", "1.0.post1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0rev1", "1.0.post1"));
    try testing.expectEqual(std.math.Order.eq, compare("1.0r1", "1.0.post1"));
}

test "trailing zero release segments compare equal" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0", "1.0.0"));
    try testing.expectEqual(std.math.Order.eq, compare("1", "1.0.0.0"));
    try expectLess("1.0", "1.1");
}

test "local version: absent sorts below present, numeric outranks alphanumeric, shorter sorts below longer prefix" {
    try expectLess("1.0", "1.0+abc");
    try expectLess("1.0+abc", "1.0+1"); // numeric local item always outranks alphanumeric
    try expectLess("1.0+abc", "1.0+abc.1"); // shorter, otherwise-equal local sorts lower
    try expectLess("1.0+abc.1", "1.0+abc.2");
}

test "case-insensitive normalisation applies to local segments too" {
    try testing.expectEqual(std.math.Order.eq, compare("1.0+ABC", "1.0+abc"));
}

test "leading v accepted" {
    try testing.expectEqual(std.math.Order.eq, compare("v1.0", "1.0"));
}

test "legacy / invalid strings are rejected by parse and encode" {
    try testing.expect(parse("not-a-version") == null);
    try testing.expect(parse("") == null);
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "not-a-version"));
}

test "encode is order-preserving: memcmp of keys agrees with compare" {
    const gpa = testing.allocator;
    const chain = [_][]const u8{
        "1.0.dev1",
        "1.0a1",
        "1.0a1.post2.dev3",
        "1.0a1.post2",
        "1.0b1",
        "1.0rc1",
        "1.0",
        "1.0.post1",
        "1.0.post2",
        "1.1.dev1",
        "1.1",
        "1!0.1",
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
        try testing.expect(std.mem.order(u8, keys[i], keys[i + 1]) == .lt);
    }
}

test "property: sign(memcmp(encode)) == sign(compare) over vendored vectors and a seeded fuzzer" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    for ([_][]const u8{
        "1.0.dev1", "1.0a1",         "1.0a1.post2.dev3",   "1.0a1.post2",
        "1.0b1",    "1.0b2.post345", "1.0b2.post345.dev1", "1.0b2",
        "1.0rc1",   "1.0",           "1.0.post1",          "1.0.post2",
        "1.0+abc",  "1.0+abc.1",     "1.0+1",              "1!1.0",
        "2013.10",  "2014.04",       "0.9",                "1.0.dev0",
    }) |v| try vectors.append(v);

    var prng = std.Random.DefaultPrng.init(0xABCD1234);
    const rnd = prng.random();
    var gi: usize = 0;
    while (gi < 300) : (gi += 1) {
        var gen_buf: [64]u8 = undefined;
        var len: usize = (std.fmt.bufPrint(&gen_buf, "{d}.{d}.{d}", .{
            rnd.intRangeAtMost(u32, 0, 3),
            rnd.intRangeAtMost(u32, 0, 3),
            rnd.intRangeAtMost(u32, 0, 3),
        }) catch unreachable).len;
        const choice = rnd.intRangeLessThan(u8, 0, 4);
        if (choice == 0) {
            const letters = [_][]const u8{ "a", "b", "rc" };
            len += (std.fmt.bufPrint(gen_buf[len..], "{s}{d}", .{ letters[rnd.intRangeLessThan(usize, 0, letters.len)], rnd.intRangeAtMost(u32, 0, 9) }) catch unreachable).len;
        } else if (choice == 1) {
            len += (std.fmt.bufPrint(gen_buf[len..], ".post{d}", .{rnd.intRangeAtMost(u32, 0, 9)}) catch unreachable).len;
        } else if (choice == 2) {
            len += (std.fmt.bufPrint(gen_buf[len..], ".dev{d}", .{rnd.intRangeAtMost(u32, 0, 9)}) catch unreachable).len;
        }
        if (rnd.boolean()) {
            len += (std.fmt.bufPrint(gen_buf[len..], "+build{d}", .{rnd.intRangeAtMost(u32, 0, 9)}) catch unreachable).len;
        }
        try vectors.append(try gpa.dupe(u8, gen_buf[0..len]));
    }
    defer for (vectors.items[20..]) |s| gpa.free(s);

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
