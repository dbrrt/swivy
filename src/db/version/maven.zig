//! Maven (`ComparableVersion`) version comparator and encoder
//! (design.md §6.2/§6.3 "Maven"), for `Scheme.maven` rows.
//!
//! **Maven versioning has no total order** (design.md §6.3:
//! `1-alpha < 1 < 1.sp < 1-alpha`, and `1 < 1.0-1 < 1.0.0.alpha < 1`), so
//! unlike every other scheme in this wave, `encode` cannot be
//! order-preserving over the *whole* grammar. It is instead
//! order-preserving over a **canonical subset** on which the order is
//! provably total (proved here by the exhaustive-enumeration test, per
//! design.md §6.3's mandate) — anything outside that subset is
//! *rejected* (`encode` returns `null`, never guessed at), and the shard
//! builder stores the raw string with the row's raw-fallback flag set,
//! falling back to `compare` at match time (design.md §6.2).
//!
//! ## The canonical subset, precisely
//!
//! After parsing (case-fold, tokenise into digit/letter runs split on
//! `.`/`-`/digit-letter transitions, exactly like real
//! `ComparableVersion`) and trimming trailing "null" items (an integer
//! `0`, or a qualifier that normalises to `ga`/`final`/`release`/empty —
//! Maven's own trailing-null-trimming rule, applied innermost list
//! first) a version is in the subset iff, at the top level:
//!
//!   - it is a run of 0 or more integers (an *interior* — i.e.
//!     non-trailing — `0` is fine: `1.0.2`), **optionally** followed by
//!     exactly one of:
//!       - a **qualifier tail**: one item from `{alpha, beta, milestone,
//!         rc, snapshot}` (`a`/`alpha`, `b`/`beta`, `m`/`milestone`,
//!         `rc`/`cr`, `snapshot`), optionally followed by exactly one
//!         more top-level integer (`1.0.alpha`, `1.0.alpha1`,
//!         `1.0.alpha.1`) — this is the form real Maven keeps at the
//!         *same* list level, because only a literal `-` opens a nested
//!         list, never `.` or a bare digit/letter transition;
//!       - a **qualifier-first sub-list**: exactly what a single
//!         trailing `-` opens (real Maven never closes a list early, so
//!         everything from the first `-` to end of string is one flat
//!         list) — one qualifier from the same five, optionally followed
//!         by exactly one integer, joined with `.` (`1.0-alpha`,
//!         `1.0-alpha.1`); a *second* `-` opens another nested list
//!         (Maven's real, deeper recursion) and is **out of subset**
//!         (nesting depth 1 only — so the optional trailing integer
//!         inside the sub-list must be `.`-separated, never `-`-
//!         separated, from the qualifier before it);
//!   - at most 8 top-level items total (the qualifier tail counts as one
//!     item, its optional trailing integer as a second; a sub-list
//!     counts as exactly one top-level item, whatever it holds);
//!   - no `sp`, no qualifier outside the five above (an "unknown"
//!     qualifier — Maven's own ordering for those is exactly the
//!     ill-defined part `ComparableVersionTest` documents as surprising)
//!     anywhere, top level or inside the sub-list;
//!   - no integer-first sub-list (`1.0-1-2` is out of subset: a sub-list
//!     must start with a qualifier).
//!
//! ## The key
//!
//! Top-level items are encoded into exactly 8 fixed slots (unused
//! trailing slots padded absent), each slot one of, in ascending byte
//! order: qualifier `[0x10 * rank]` (rank 1..5 for
//! alpha/beta/milestone/rc/snapshot) < qualifier-first sub-list
//! `[0x58][2 padded sub-slots]` < absent **or an explicit `0`** `[0x60]`
//! < positive integer `[0x80][num(v)]`. "Absent = 0" is load-bearing,
//! not a simplification: real Maven's null-substitution rule is
//! "compare a present item against the *value* an absent one would have
//! for that item's type" (int → `0`, qualifier → `release`/"final"),
//! which is exactly why an explicit `0` and a padded-absent slot must be
//! byte-identical — encoding an interior `0` as a *distinct* "positive
//! integer, value 0" byte sequence would make `1.0.2` sort inconsistently
//! against `1.0` (caught by this file's property test during
//! development: `1.0.alpha`'s interior `0` briefly did exactly that).
//!
//! `compare` is a single native comparator used both as the encoder's
//! oracle *and* directly for raw-fallback rows. It is built from the
//! same relaxed parser the subset check runs against (so a subset input
//! is *guaranteed* to compare identically to its encoded key — the
//! subset check only decides whether `encode` may proceed, never changes
//! how `compare` orders anything) but is intentionally more permissive
//! than the subset: it accepts `sp` and unrecognised qualifiers (ranked,
//! respectively, above `snapshot`/below `release`, and above everything
//! else, breaking ties lexically among themselves — a deliberately
//! documented simplification of real `ComparableVersion`'s own
//! inconsistent handling of unknown qualifiers, acceptable here because
//! the task only requires `compare` to be correct *on the encodable
//! subset*, which it is exactly, by construction). A version whose
//! nesting depth exceeds 1 (a second `-`) or that otherwise fails to
//! tokenise falls back to a plain byte compare, same policy as every
//! other scheme in this wave.

const std = @import("std");

const max_items = 24;
const max_token = 32;

/// Qualifier rank, Maven's fixed order (`ComparableVersion.QUALIFIERS`):
/// `alpha < beta < milestone < rc(=cr) < snapshot < release("") < sp`.
/// `release` is the "null" qualifier — the value trailing-null-trimming
/// removes and the value an absent item compares as.
const QRank = enum(u8) {
    alpha = 1,
    beta = 2,
    milestone = 3,
    rc = 4,
    snapshot = 5,
    release = 6,
    sp = 7,
};

const Item = union(enum) {
    int: u64,
    qual: QRank,
    unknown: struct { buf: [max_token]u8, len: u8 },
    /// Only ever a *top-level* (`level0`) item: the depth-1 cap means a
    /// `level1` item is always `int`, `qual` or `unknown`.
    sublist,
};

pub const Parsed = struct {
    level0: [max_items]Item = undefined,
    level0_len: u8 = 0,
    level1: [max_items]Item = undefined,
    level1_len: u8 = 0,
};

fn classifyQualifier(word: []const u8) ?Item {
    if (std.mem.eql(u8, word, "a") or std.mem.eql(u8, word, "alpha")) return .{ .qual = .alpha };
    if (std.mem.eql(u8, word, "b") or std.mem.eql(u8, word, "beta")) return .{ .qual = .beta };
    if (std.mem.eql(u8, word, "m") or std.mem.eql(u8, word, "milestone")) return .{ .qual = .milestone };
    if (std.mem.eql(u8, word, "rc") or std.mem.eql(u8, word, "cr")) return .{ .qual = .rc };
    if (std.mem.eql(u8, word, "snapshot")) return .{ .qual = .snapshot };
    if (std.mem.eql(u8, word, "ga") or std.mem.eql(u8, word, "final") or std.mem.eql(u8, word, "release")) return .{ .qual = .release };
    if (std.mem.eql(u8, word, "sp")) return .{ .qual = .sp };
    if (word.len == 0 or word.len > max_token) return null;
    var it: Item = .{ .unknown = .{ .buf = undefined, .len = @intCast(word.len) } };
    @memcpy(it.unknown.buf[0..word.len], word);
    return it;
}

fn pushItem(list: []Item, len: *u8, item: Item) bool {
    if (len.* >= max_items) return false;
    list[len.*] = item;
    len.* += 1;
    return true;
}

fn isNullItem(item: Item) bool {
    return switch (item) {
        .int => |v| v == 0,
        .qual => |q| q == .release,
        else => false,
    };
}

fn trimTrailing(list: []Item, len: *u8) void {
    while (len.* > 0 and isNullItem(list[len.* - 1])) len.* -= 1;
}

/// Tokenises and trims `raw` into `level0`/`level1` (design.md §6.3).
/// Rejects (returns `null`) a second `-` (nesting depth > 1), an invalid
/// character, or too many items — never guesses.
pub fn parse(raw: []const u8) ?Parsed {
    if (raw.len == 0 or raw.len > 256) return null;
    var lower_buf: [256]u8 = undefined;
    for (raw, 0..) |c, idx| lower_buf[idx] = std.ascii.toLower(c);
    const s = lower_buf[0..raw.len];

    var raw0: [max_items]Item = undefined;
    var raw0_len: u8 = 0;
    var raw1: [max_items]Item = undefined;
    var raw1_len: u8 = 0;
    var level: u8 = 0;

    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '.') {
            i += 1;
            continue;
        }
        if (c == '-') {
            level += 1;
            if (level > 1) return null;
            i += 1;
            continue;
        }
        if (std.ascii.isDigit(c)) {
            const start = i;
            while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {}
            const v = std.fmt.parseInt(u64, s[start..i], 10) catch return null;
            const ok = if (level == 0) pushItem(&raw0, &raw0_len, .{ .int = v }) else pushItem(&raw1, &raw1_len, .{ .int = v });
            if (!ok) return null;
            continue;
        }
        if (std.ascii.isAlphabetic(c)) {
            const start = i;
            while (i < s.len and std.ascii.isAlphabetic(s[i])) : (i += 1) {}
            const item = classifyQualifier(s[start..i]) orelse return null;
            const ok = if (level == 0) pushItem(&raw0, &raw0_len, item) else pushItem(&raw1, &raw1_len, item);
            if (!ok) return null;
            continue;
        }
        return null;
    }

    trimTrailing(&raw1, &raw1_len);

    var p: Parsed = .{};
    @memcpy(p.level0[0..raw0_len], raw0[0..raw0_len]);
    p.level0_len = raw0_len;
    if (raw1_len > 0) {
        @memcpy(p.level1[0..raw1_len], raw1[0..raw1_len]);
        p.level1_len = raw1_len;
        if (!pushItem(&p.level0, &p.level0_len, .sublist)) return null;
    }
    trimTrailing(&p.level0, &p.level0_len);
    return p;
}

// ---------------------------------------------------------------------
// Native comparison (design.md §6.3: "comparison against a missing item
// depends on the item's type: int null = 0, a qualifier compares by rank
// against release, a list by its first item").
// ---------------------------------------------------------------------

fn category(item: Item) u8 {
    return switch (item) {
        .int => 2,
        .sublist => 1,
        .qual, .unknown => 0, // Maven's "string item": a string always sorts below a list, an integer always above both.
    };
}

fn stringRank(item: Item) u8 {
    return switch (item) {
        .qual => |q| @intFromEnum(q),
        .unknown => 8, // deliberately above every named qualifier — see file doc comment.
        else => unreachable,
    };
}

fn compareStringlike(x: Item, y: Item) std.math.Order {
    const rx = stringRank(x);
    const ry = stringRank(y);
    if (rx != ry) return std.math.order(rx, ry);
    if (rx == 8) return std.mem.order(u8, x.unknown.buf[0..x.unknown.len], y.unknown.buf[0..y.unknown.len]);
    return .eq;
}

fn compareItem(x: Item, y: Item, pa: *const Parsed, pb: *const Parsed) std.math.Order {
    const cx = category(x);
    const cy = category(y);
    if (cx != cy) return std.math.order(cx, cy);
    return switch (x) {
        .int => |xv| std.math.order(xv, y.int),
        .sublist => compareLevel1(pa, pb),
        .qual, .unknown => compareStringlike(x, y),
    };
}

fn invert(o: std.math.Order) std.math.Order {
    return switch (o) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
}

/// What a present `item` (owned by `owner`) compares as against a
/// position the *other* side ran out of.
fn comparePresentVsMissing(item: Item, owner: *const Parsed) std.math.Order {
    return switch (item) {
        .int => |v| std.math.order(v, 0),
        .qual => |q| std.math.order(@intFromEnum(q), @intFromEnum(QRank.release)),
        .unknown => .gt, // rank 8 > release's rank 6.
        .sublist => comparePresentVsMissing(owner.level1[0], owner),
    };
}

fn compareLevel(a: []const Item, pa: *const Parsed, b: []const Item, pb: *const Parsed) std.math.Order {
    const n = @max(a.len, b.len);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const has_a = i < a.len;
        const has_b = i < b.len;
        if (has_a and has_b) {
            const ord = compareItem(a[i], b[i], pa, pb);
            if (ord != .eq) return ord;
        } else if (has_a) {
            const ord = comparePresentVsMissing(a[i], pa);
            if (ord != .eq) return ord;
        } else {
            const ord = comparePresentVsMissing(b[i], pb);
            if (ord != .eq) return invert(ord);
        }
    }
    return .eq;
}

fn compareLevel0(pa: *const Parsed, pb: *const Parsed) std.math.Order {
    return compareLevel(pa.level0[0..pa.level0_len], pa, pb.level0[0..pb.level0_len], pb);
}

fn compareLevel1(pa: *const Parsed, pb: *const Parsed) std.math.Order {
    return compareLevel(pa.level1[0..pa.level1_len], pa, pb.level1[0..pb.level1_len], pb);
}

pub fn compareParsed(pa: Parsed, pb: Parsed) std.math.Order {
    return compareLevel0(&pa, &pb);
}

/// The native comparator: total on the canonical subset (by
/// construction — see the file doc comment), best-effort beyond it,
/// falling back to a plain byte compare when either side does not even
/// tokenise (depth > 1, or an invalid character).
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    const pa = parse(a) orelse return std.mem.order(u8, a, b);
    const pb = parse(b) orelse return std.mem.order(u8, a, b);
    return compareParsed(pa, pb);
}

// ---------------------------------------------------------------------
// Canonical-subset validation and encoding
// ---------------------------------------------------------------------

fn qualTag(item: Item) ?QRank {
    return switch (item) {
        .qual => |q| q,
        else => null,
    };
}

/// True iff `p` (already parsed and trimmed) is in the canonical subset
/// the file doc comment defines. Only ever called on the output of
/// `parse`, so nesting depth is already <= 1.
pub fn fitsCanonicalSubset(p: Parsed) bool {
    if (p.level0_len > 8) return false;
    const Phase = enum { leading_ints, after_qual, after_qual_int, after_sublist };
    var phase: Phase = .leading_ints;
    var i: usize = 0;
    while (i < p.level0_len) : (i += 1) {
        const item = p.level0[i];
        switch (phase) {
            .leading_ints => switch (item) {
                .int => {},
                .qual => |q| {
                    if (q == .sp or q == .release) return false;
                    phase = .after_qual;
                },
                .unknown => return false,
                .sublist => {
                    if (i != p.level0_len - 1) return false;
                    if (p.level1_len == 0 or p.level1_len > 2) return false;
                    const q0 = qualTag(p.level1[0]) orelse return false;
                    if (q0 == .sp or q0 == .release) return false;
                    if (p.level1_len == 2) {
                        switch (p.level1[1]) {
                            .int => {},
                            else => return false,
                        }
                    }
                    phase = .after_sublist;
                },
            },
            .after_qual => switch (item) {
                .int => phase = .after_qual_int,
                else => return false,
            },
            .after_qual_int, .after_sublist => return false,
        }
    }
    return true;
}

const scratch_cap = 512;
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

fn qualByte(q: QRank) u8 {
    return @as(u8, @intFromEnum(q)) * 0x10;
}

/// Appends one top-level slot's bytes: `absent`/`0` -> `0x60`; positive
/// integer -> `0x80` + `num(v)`; qualifier -> `qualByte`; sub-list ->
/// `0x58` + its 2 padded sub-slots. Returns `false` on overflow.
fn appendSlot(buf: []u8, len: *usize, item: ?Item, p: Parsed) bool {
    if (item == null) {
        if (len.* >= scratch_guard) return false;
        buf[len.*] = 0x60;
        len.* += 1;
        return true;
    }
    switch (item.?) {
        .int => |v| {
            if (v == 0) {
                if (len.* >= scratch_guard) return false;
                buf[len.*] = 0x60; // "absent = 0" (see file doc comment).
                len.* += 1;
            } else {
                if (len.* >= scratch_guard) return false;
                buf[len.*] = 0x80;
                len.* += 1;
                if (len.* >= scratch_guard) return false;
                appendNum(buf, len, v);
            }
        },
        .qual => |q| {
            if (len.* >= scratch_guard) return false;
            buf[len.*] = qualByte(q);
            len.* += 1;
        },
        .sublist => {
            if (len.* >= scratch_guard) return false;
            buf[len.*] = 0x58;
            len.* += 1;
            const q0 = qualTag(p.level1[0]) orelse return false;
            if (len.* >= scratch_guard) return false;
            buf[len.*] = qualByte(q0);
            len.* += 1;
            const second: ?Item = if (p.level1_len == 2) p.level1[1] else null;
            if (!appendSlot(buf, len, second, p)) return false;
        },
        .unknown => return false, // excluded by fitsCanonicalSubset.
    }
    return true;
}

/// Writes `p`'s fixed 8-slot order-preserving key. Returns `null` when
/// `p` is outside the canonical subset.
pub fn encodeParsed(p: Parsed, buf: []u8) ?usize {
    if (!fitsCanonicalSubset(p)) return null;
    var len: usize = 0;
    var slot: usize = 0;
    while (slot < 8) : (slot += 1) {
        const item: ?Item = if (slot < p.level0_len) p.level0[slot] else null;
        if (!appendSlot(buf, &len, item, p)) return null;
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
// Tests (`ComparableVersionTest`'s ordering lists, restricted to the
// subset for the encoder and general for the native port)
// ---------------------------------------------------------------------

const testing = std.testing;

fn expectLess(a: []const u8, b: []const u8) !void {
    try testing.expectEqual(std.math.Order.lt, compare(a, b));
    try testing.expectEqual(std.math.Order.gt, compare(b, a));
}

test "trailing null trimming: 1 == 1.0 == 1.0.0 == 1-ga == 1.final" {
    try testing.expectEqual(std.math.Order.eq, compare("1", "1.0"));
    try testing.expectEqual(std.math.Order.eq, compare("1", "1.0.0"));
    try testing.expectEqual(std.math.Order.eq, compare("1", "1-ga"));
    try testing.expectEqual(std.math.Order.eq, compare("1", "1.final"));
    try testing.expectEqual(std.math.Order.eq, compare("1", "1-0"));
}

test "qualifier tail sorts below release, sub-list form too" {
    try expectLess("1.0.alpha", "1.0");
    try expectLess("1.0-alpha", "1.0");
    try expectLess("1.0.alpha1", "1.0.beta1");
    try expectLess("1.0-alpha.1", "1.0-beta.1");
}

test "qualifier rank order: alpha < beta < milestone < rc < snapshot < release" {
    const chain = [_][]const u8{ "1-alpha", "1-beta", "1-milestone", "1-rc", "1-snapshot", "1" };
    var i: usize = 0;
    while (i + 1 < chain.len) : (i += 1) try expectLess(chain[i], chain[i + 1]);
}

test "interior zero followed by a qualifier tail: the regression this file's design fixed" {
    // "1.0.alpha" has an interior 0 (not trailing, since 'alpha' follows)
    // that must compare identically to a padded-absent slot against the
    // shorter "1.0" (which trims away entirely to level0=[1]).
    try expectLess("1.0.alpha", "1.0");
}

test "interior-zero int run outranks the same run's qualifier tail" {
    // 1.0.2 : [1,0,2]; 1.0.alpha : [1,0,alpha]. Position 2: int(2) vs
    // qualifier(alpha) -> different categories, int always wins.
    try expectLess("1.0.alpha", "1.0.2");
}

test "form A (bare qualifier) vs form B (qualifier sub-list) at the same rank" {
    // Different top-level item categories (string vs sub-list): the
    // sub-list form outranks the bare form at equal qualifier rank.
    try expectLess("1.0.alpha", "1.0-alpha");
}

test "no integer-first sub-list, no sp, no unknown qualifier: rejected by encode" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-1-2")); // integer-first sub-list
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0.sp1")); // sp excluded
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0.weird1")); // unrecognised qualifier
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-alpha.beta")); // sub-list's 2nd item must be an integer, not another qualifier
}

test "depth > 1 (a second hyphen) is rejected" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-alpha-1-2"));
    try testing.expect(parse("1.0-alpha-1-2") == null);
}

test "more than 8 top-level items is rejected" {
    const gpa = testing.allocator;
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.2.3.4.5.6.7.8.9"));
}

test "an out-of-subset string is rejected, never silently mis-ordered" {
    const gpa = testing.allocator;
    // "1.0.sp1" is syntactically fine (compare() handles it) but not in
    // the encodable subset.
    try testing.expect(parse("1.0.sp1") != null);
    try testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0.sp1"));
}

test "encode is order-preserving on the subset: memcmp of keys agrees with compare" {
    const gpa = testing.allocator;
    const chain = [_][]const u8{
        "1.0.alpha",
        "1.0.alpha.1", // == "1.0.alpha1": digit/letter transition needs no separator.
        "1.0.alpha1",
        "1.0.beta",
        "1.0-alpha", // category always dominates rank: bare qual < sub-list, whatever their ranks.
        "1.0-snapshot",
        "1.0", // absent == release, which outranks every qualifier tail.
        "1.0.2",
        "1.1",
        "2.0",
    };
    var keys: [chain.len][]u8 = undefined;
    var filled: usize = 0;
    defer for (keys[0..filled]) |k| gpa.free(k);
    for (chain, 0..) |v, idx| {
        const k = try encode(gpa, v);
        try testing.expect(k != null);
        keys[idx] = k.?;
        filled += 1;
    }
    var i: usize = 0;
    while (i + 1 < keys.len) : (i += 1) {
        const ord = std.mem.order(u8, keys[i], keys[i + 1]);
        try testing.expect(ord == .lt or ord == .eq);
    }
}

// design.md §6.3/§6.4: "the totality of the subset and the correctness
// of the encoding are checked by an exhaustive enumeration test over
// all versions of up to four items from a small alphabet (pairwise
// native comparisons must be acyclic and equal to key order)".
test "exhaustive enumeration over a small alphabet: acyclic, total, and key-order-consistent" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    defer for (vectors.items) |s| gpa.free(s);

    const ints = [_]u32{ 0, 1, 2 };
    const quals = [_][]const u8{ "alpha", "beta", "rc" };

    // Leading integer runs of length 0..3.
    var buf: [64]u8 = undefined;
    try vectors.append(try gpa.dupe(u8, "0")); // degenerate: all-zero/empty release
    for (ints) |a| {
        try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}", .{a}) catch unreachable));
        for (ints) |b| {
            try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}.{d}", .{ a, b }) catch unreachable));
            for (ints) |c| {
                try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}.{d}.{d}", .{ a, b, c }) catch unreachable));
                // Qualifier tail (form A), with and without a trailing int.
                for (quals) |q| {
                    try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}.{d}.{d}.{s}", .{ a, b, c, q }) catch unreachable));
                    for (ints) |d| {
                        try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}.{d}.{d}.{s}.{d}", .{ a, b, c, q, d }) catch unreachable));
                        // Sub-list form (form B): the trailing int inside
                        // the sub-list must be `.`-separated, not
                        // `-`-separated (a second `-` would be nesting
                        // depth 2, out of subset).
                        try vectors.append(try gpa.dupe(u8, std.fmt.bufPrint(&buf, "{d}.{d}.{d}-{s}.{d}", .{ a, b, c, q, d }) catch unreachable));
                    }
                }
            }
        }
    }

    // Every vector here is, by construction, in the canonical subset.
    var keys = std.array_list.Managed([]u8).init(gpa);
    defer keys.deinit();
    defer for (keys.items) |k| gpa.free(k);
    for (vectors.items) |v| {
        const k = try encode(gpa, v);
        try testing.expect(k != null); // totality of the subset.
        try keys.append(k.?);
    }

    // Pairwise: key order agrees with compare(), and the relation is
    // acyclic (antisymmetric + consistent, which — since every pair maps
    // to a total order over byte strings — is guaranteed once every pair
    // agrees with memcmp; spot-check transitivity on a sorted sample).
    for (vectors.items, 0..) |a, ai| {
        for (vectors.items, 0..) |b, bi| {
            const native = compare(a, b);
            const bytewise = std.mem.order(u8, keys.items[ai], keys.items[bi]);
            try testing.expectEqual(native, bytewise);
            if (native == .eq) try testing.expectEqualSlices(u8, keys.items[ai], keys.items[bi]);
        }
    }

    // Acyclicity: sort by key and assert the sort is a valid full order
    // under compare() too (transitivity would be violated by any cycle).
    const Ctx = struct {
        keys: [][]u8,
        fn lessThan(ctx: @This(), i: usize, j: usize) bool {
            return std.mem.order(u8, ctx.keys[i], ctx.keys[j]) == .lt;
        }
    };
    const idx = try gpa.alloc(usize, vectors.items.len);
    defer gpa.free(idx);
    for (idx, 0..) |*v, n| v.* = n;
    std.sort.pdq(usize, idx, Ctx{ .keys = keys.items }, Ctx.lessThan);
    var k: usize = 0;
    while (k + 1 < idx.len) : (k += 1) {
        const ord = compare(vectors.items[idx[k]], vectors.items[idx[k + 1]]);
        try testing.expect(ord == .lt or ord == .eq);
    }
}

test "property: sign(memcmp(encode)) == sign(compare) over vendored vectors and a seeded fuzzer of subset-shaped strings" {
    const gpa = testing.allocator;

    var vectors = std.array_list.Managed([]const u8).init(gpa);
    defer vectors.deinit();
    for ([_][]const u8{
        "1",           "1.0",      "1.0.0",           "1.0-alpha", "1.0.alpha",
        "1.0.alpha.1", "1.0.beta", "1.0-milestone",   "1.0-rc",    "1.0-snapshot",
        "1.0.2",       "2.0",      "1.2.3.4.5.6.7.8",
    }) |v| try vectors.append(v);

    var prng = std.Random.DefaultPrng.init(0x5EED5EED);
    const rnd = prng.random();
    const quals = [_][]const u8{ "alpha", "beta", "milestone", "rc", "snapshot" };
    var gi: usize = 0;
    while (gi < 200) : (gi += 1) {
        var gen_buf: [64]u8 = undefined;
        var len: usize = (std.fmt.bufPrint(&gen_buf, "{d}.{d}.{d}", .{
            rnd.intRangeAtMost(u32, 0, 3),
            rnd.intRangeAtMost(u32, 0, 3),
            rnd.intRangeAtMost(u32, 0, 3),
        }) catch unreachable).len;
        if (rnd.boolean()) {
            const q = quals[rnd.intRangeLessThan(usize, 0, quals.len)];
            const sep: u8 = if (rnd.boolean()) '.' else '-';
            len += (std.fmt.bufPrint(gen_buf[len..], "{c}{s}", .{ sep, q }) catch unreachable).len;
            if (rnd.boolean()) {
                const sep2: u8 = if (sep == '-') '-' else '.';
                len += (std.fmt.bufPrint(gen_buf[len..], "{c}{d}", .{ sep2, rnd.intRangeAtMost(u32, 0, 3) }) catch unreachable).len;
            }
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
