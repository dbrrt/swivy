//! rpm version comparator and order-preserving key encoder (design.md
//! §6.3 "rpm", §6.2 for the shared `num()` building block).
//!
//! `compare()` is a faithful, bounds-checked port of rpm's own
//! `rpmvercmp()` (`lib/rpmvercmp.cc`), vendored verbatim from
//! <https://raw.githubusercontent.com/rpm-software-management/rpm/master/lib/rpmvercmp.cc>
//! (fetched during this wave's implementation), plus the epoch/version/
//! release split rpm's `rpmVersionCompare()` does (epoch numeric, missing
//! = 0; version and release each via `rpmvercmp`).
//!
//! **Missing-release rule** (design.md's critique fix, spec.md's Open
//! Question Q3): a missing release is represented as the literal empty
//! string `""` fed straight into `rpmvercmp`, **not** defaulted to `"0"`
//! the way dpkg defaults its missing revision. This is deliberate: real
//! `rpmvercmp("", "0")` is `-1` (`""` strictly below `"0"`, not equal to
//! it — unlike dpkg's `verrevcmp`), so `""` already gives "missing sorts
//! below any present release" for free, with no special-casing needed in
//! either `compare()` or `encode()`; defaulting to `"0"` instead (the
//! mistake design.md flags) would make `1.2.3` (no release) equal to
//! `1.2.3-0`, which is wrong.
//!
//! **Key encoding.** `rpmvercmp` walks two strings in lockstep, at each
//! position comparing either: a single `~` (sorts below everything, even
//! the empty/exhausted side), a single `^` (sorts above the empty/
//! exhausted side, but below any real segment), or a maximal alpha-only or
//! digit-only "segment" (segments are *not* alternating — separators
//! between them are skipped and don't count, so `1.a == 1a`; a numeric
//! segment always outranks an alpha segment regardless of content). Rule,
//! restated as fixed per-position ranks (verified by hand-tracing
//! `rpmvercmp` against the vendored vectors, design.md §6.3): `~`(0x01) <
//! end-of-tokens(0x02) < `^`(0x03) < alpha segment(0x10..) < numeric
//! segment(0x20.., via `num()`). Each string is encoded as its token
//! sequence (skipping non-alnum/non-`~`/non-`^` separator bytes) with a
//! trailing end-of-tokens sentinel, exactly the "self-terminating
//! sequence" technique `dpkg.zig`'s `pairs()` uses, generalized from two
//! token classes (digit/non-digit) to five (`~`, `^`, alpha, numeric,
//! end).
//!
//! Key: `num(epoch) ‖ segs(version) ‖ segs(release or "")`.

const std = @import("std");

fn isAlnum(c: u8) bool {
    return std.ascii.isAlphanumeric(c);
}

/// Faithful, bounds-checked port of rpm's `rpmvercmp()`. Works on any byte
/// string (no grammar validation): the oracle `encode()`'s key is gated
/// against and the comparator used for raw-fallback rows.
fn rpmvercmp(a_in: []const u8, b_in: []const u8) i32 {
    if (std.mem.eql(u8, a_in, b_in)) return 0;

    var one: usize = 0;
    var two: usize = 0;
    while (one < a_in.len or two < b_in.len) {
        while (one < a_in.len and !isAlnum(a_in[one]) and a_in[one] != '~' and a_in[one] != '^') one += 1;
        while (two < b_in.len and !isAlnum(b_in[two]) and b_in[two] != '~' and b_in[two] != '^') two += 1;

        const a_tilde = one < a_in.len and a_in[one] == '~';
        const b_tilde = two < b_in.len and b_in[two] == '~';
        if (a_tilde or b_tilde) {
            if (!a_tilde) return 1;
            if (!b_tilde) return -1;
            one += 1;
            two += 1;
            continue;
        }

        const a_caret = one < a_in.len and a_in[one] == '^';
        const b_caret = two < b_in.len and b_in[two] == '^';
        if (a_caret or b_caret) {
            if (one >= a_in.len) return -1;
            if (two >= b_in.len) return 1;
            if (!a_caret) return 1;
            if (!b_caret) return -1;
            one += 1;
            two += 1;
            continue;
        }

        if (one >= a_in.len or two >= b_in.len) break;

        const isnum = std.ascii.isDigit(a_in[one]);
        var s1 = one;
        var s2 = two;
        if (isnum) {
            while (s1 < a_in.len and std.ascii.isDigit(a_in[s1])) s1 += 1;
            while (s2 < b_in.len and std.ascii.isDigit(b_in[s2])) s2 += 1;
        } else {
            while (s1 < a_in.len and std.ascii.isAlphabetic(a_in[s1])) s1 += 1;
            while (s2 < b_in.len and std.ascii.isAlphabetic(b_in[s2])) s2 += 1;
        }

        const seg_a = a_in[one..s1];
        const seg_b = b_in[two..s2];

        if (seg_a.len == 0) return -1; // "cannot happen" guard, mirrored from the original.
        if (seg_b.len == 0) return if (isnum) 1 else -1;

        if (isnum) {
            var za: usize = 0;
            while (za < seg_a.len and seg_a[za] == '0') za += 1;
            var zb: usize = 0;
            while (zb < seg_b.len and seg_b[zb] == '0') zb += 1;
            const ta = seg_a[za..];
            const tb = seg_b[zb..];
            if (ta.len != tb.len) return if (ta.len > tb.len) 1 else -1;
            const rc = std.mem.order(u8, ta, tb);
            if (rc != .eq) return if (rc == .lt) -1 else 1;
        } else {
            const rc = std.mem.order(u8, seg_a, seg_b);
            if (rc != .eq) return if (rc == .lt) -1 else 1;
        }

        one = s1;
        two = s2;
    }

    if (one >= a_in.len and two >= b_in.len) return 0;
    return if (one >= a_in.len) -1 else 1;
}

const Parsed = struct {
    /// Digits only; empty when no `:` was present (epoch defaults to 0).
    epoch: []const u8,
    version: []const u8,
    /// Empty when no `-` was present (missing release; see the file doc
    /// comment for why plain `""` is exactly right, no `"or \"0\""`).
    release: []const u8,
};

fn parseEvr(s: []const u8) Parsed {
    var rest = s;
    var epoch: []const u8 = "";
    if (std.mem.indexOfScalar(u8, s, ':')) |ci| {
        epoch = s[0..ci];
        rest = s[ci + 1 ..];
    }
    var version = rest;
    var release: []const u8 = "";
    if (std.mem.indexOfScalar(u8, rest, '-')) |hi| {
        version = rest[0..hi];
        release = rest[hi + 1 ..];
    }
    return .{ .epoch = epoch, .version = version, .release = release };
}

fn epochValue(e: []const u8) u64 {
    return std.fmt.parseInt(u64, e, 10) catch 0;
}

/// The native comparator (design.md §6.3, §6.4 gate 1's oracle). Lenient:
/// never errors, so it can also serve as the comparator for raw-fallback
/// rows (`encode()`-rejected strings) at match time.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    const pa = parseEvr(a);
    const pb = parseEvr(b);

    const ea = epochValue(pa.epoch);
    const eb = epochValue(pb.epoch);
    if (ea != eb) return if (ea < eb) .lt else .gt;

    const rv = rpmvercmp(pa.version, pb.version);
    if (rv != 0) return if (rv < 0) .lt else .gt;

    const rr = rpmvercmp(pa.release, pb.release);
    return if (rr < 0) .lt else if (rr > 0) .gt else .eq;
}

/// rpm version/release fields must not contain `-`, `:` or whitespace
/// (those are reserved as the NEVR/epoch separators); anything else is a
/// skippable separator character as far as `rpmvercmp` is concerned, so no
/// further character-set restriction is needed for the comparator to work
/// — but `encode()` still needs *some* string to validate the split it
/// performed was unambiguous.
fn validate(s: []const u8, p: Parsed) bool {
    if (s.len == 0) return false;
    if (p.version.len == 0) return false;
    for (s) |c| {
        if (c == ' ' or c == '\t') return false;
    }
    if (std.mem.indexOfScalar(u8, s, ':') != null) {
        if (p.epoch.len == 0) return false;
        for (p.epoch) |c| {
            if (!std.ascii.isDigit(c)) return false;
        }
        _ = std.fmt.parseInt(u64, p.epoch, 10) catch return false;
    }
    if (std.mem.indexOfScalar(u8, p.version, ':') != null) return false;
    if (std.mem.indexOfScalar(u8, p.release, ':') != null) return false;
    if (std.mem.indexOfScalar(u8, p.release, '-') != null) return false;
    return true;
}

const KeyError = error{ TooLong, OutOfMemory };

/// `num(x)` (design.md §6.2): `[0x20][len: u8][digits, leading zeros
/// stripped]`; zero is `[0x20][0x00]`.
fn appendNum(list: *std.ArrayList(u8), gpa: std.mem.Allocator, digits: []const u8) KeyError!void {
    var start: usize = 0;
    while (start < digits.len and digits[start] == '0') start += 1;
    const stripped = digits[start..];
    if (stripped.len > 255) return error.TooLong;
    try list.append(gpa, 0x20);
    try list.append(gpa, @intCast(stripped.len));
    try list.appendSlice(gpa, stripped);
}

const tilde_byte: u8 = 0x01;
const end_byte: u8 = 0x02;
const caret_byte: u8 = 0x03;
const alpha_tag: u8 = 0x10;

/// One alpha segment: `[0x10][bytes][0x00]` (design.md §6.2's `alpha()`
/// shape, terminated so a proper prefix sorts lower — `rpmvercmp` compares
/// alpha segments with `strcmp`, which already has that property, but the
/// explicit terminator keeps this self-contained against whatever follows
/// in the concatenated key).
fn appendAlphaSeg(list: *std.ArrayList(u8), gpa: std.mem.Allocator, seg: []const u8) KeyError!void {
    if (seg.len > 253) return error.TooLong;
    try list.append(gpa, alpha_tag);
    try list.appendSlice(gpa, seg);
    try list.append(gpa, 0x00);
}

/// `segs(s)` (design.md §6.3): `s`'s token sequence (`~`, `^`, alpha
/// segment, numeric segment — separators other than `~`/`^` are skipped
/// and carry no information, matching `rpmvercmp`), each token tagged so
/// `memcmp` reproduces `rpmvercmp`'s per-position rank `~ < end < ^ <
/// alpha < numeric`, followed by one trailing end-of-tokens sentinel.
fn appendSegs(list: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) KeyError!void {
    var i: usize = 0;
    while (i < s.len) {
        while (i < s.len and !isAlnum(s[i]) and s[i] != '~' and s[i] != '^') i += 1;
        if (i >= s.len) break;
        if (s[i] == '~') {
            try list.append(gpa, tilde_byte);
            i += 1;
            continue;
        }
        if (s[i] == '^') {
            try list.append(gpa, caret_byte);
            i += 1;
            continue;
        }
        const start = i;
        if (std.ascii.isDigit(s[i])) {
            while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
            try appendNum(list, gpa, s[start..i]);
        } else {
            while (i < s.len and std.ascii.isAlphabetic(s[i])) i += 1;
            try appendAlphaSeg(list, gpa, s[start..i]);
        }
    }
    try list.append(gpa, end_byte);
}

/// Order-preserving key encoder (design.md §6.2/§6.3, contract in
/// `scheme.zig`). Returns `null` for anything outside rpm's EVR grammar;
/// never errors except on allocation failure.
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    const p = parseEvr(s);
    if (!validate(s, p)) return null;

    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    appendNum(&list, gpa, p.epoch) catch |err| switch (err) {
        error.TooLong => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };
    appendSegs(&list, gpa, p.version) catch |err| switch (err) {
        error.TooLong => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };
    appendSegs(&list, gpa, p.release) catch |err| switch (err) {
        error.TooLong => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };

    if (list.items.len > 255) return null; // KEYS is u8-length-prefixed (format.zig §3.5).
    return try list.toOwnedSlice(gpa);
}

// -----------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------

fn expectOrder(want: std.math.Order, a: []const u8, b: []const u8) !void {
    try std.testing.expectEqual(want, compare(a, b));
    const inv: std.math.Order = switch (want) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
    try std.testing.expectEqual(inv, compare(b, a));
}

test "rpmvercmp: tilde below everything, caret above everything empty" {
    try expectOrder(.lt, "1.0~rc1", "1.0");
    try expectOrder(.gt, "1.0^", "1.0");
    try expectOrder(.lt, "1.0~rc1", "1.0^git1");
}

test "rpmvercmp: numeric segments always outrank alpha segments" {
    try expectOrder(.gt, "1.0.1", "1.0a");
    try expectOrder(.lt, "xyz10", "xyz10.1");
}

test "rpmvercmp: separators don't count (1.a == 1a)" {
    try expectOrder(.eq, "1.a", "1a");
}

test "missing release sorts below any present release, including \"0\"" {
    try expectOrder(.lt, "1.2.3", "1.2.3-0");
    try expectOrder(.lt, "1.2.3", "1.2.3-1");
}

test "epoch dominates version and release" {
    try expectOrder(.gt, "2:1.0-1", "1:99.0-99");
}

test "encode: missing-release key sorts below any present-release key" {
    const gpa = std.testing.allocator;
    const missing = (try encode(gpa, "1.2.3")).?;
    defer gpa.free(missing);
    const zero = (try encode(gpa, "1.2.3-0")).?;
    defer gpa.free(zero);
    try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, missing, zero));
}

test "encode: rejects out-of-grammar strings" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, ""));
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, ":1.0")); // empty epoch
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-1-2")); // '-' in release
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0 1-1")); // embedded whitespace
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "a:1.0-1")); // non-numeric epoch
}

/// design.md §6.4 gate 3: every pair in
/// `testdata/osv-corpus/vectors/rpm.txt` (rpm's own `tests/rpmvercmp.at`
/// autotest suite, vendored verbatim — see that file's header) must (a)
/// match `compare()`'s expected sign and (b) when both sides encode,
/// `sign(memcmp(encode(a), encode(b)))` must equal that same sign, with
/// byte-identical keys whenever `compare()` says equal.
fn readVectorFile(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
}

test "rpm vendored vector gate: compare() and encode() agree with rpm's own test data" {
    const gpa = std.testing.allocator;
    const vectors = try readVectorFile(gpa, "testdata/osv-corpus/vectors/rpm.txt");
    defer gpa.free(vectors);
    var lines = std.mem.splitScalar(u8, vectors, '\n');
    var pairs_checked: usize = 0;
    var encode_checked: usize = 0;
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const a = fields.next().?;
        const b = fields.next().?;
        const want_raw = std.fmt.parseInt(i8, fields.next().?, 10) catch unreachable;
        try std.testing.expectEqual(@as(?[]const u8, null), fields.next());

        const want: std.math.Order = if (want_raw < 0) .lt else if (want_raw > 0) .gt else .eq;
        try std.testing.expectEqual(want, compare(a, b));
        const want_inv: std.math.Order = if (want == .lt) .gt else if (want == .gt) .lt else .eq;
        try std.testing.expectEqual(want_inv, compare(b, a));
        pairs_checked += 1;

        const ka = try encode(gpa, a);
        const kb = try encode(gpa, b);
        defer if (ka) |k| gpa.free(k);
        defer if (kb) |k| gpa.free(k);
        if (ka != null and kb != null) {
            const byte_order = std.mem.order(u8, ka.?, kb.?);
            try std.testing.expectEqual(want, byte_order);
            if (want == .eq) try std.testing.expectEqualSlices(u8, ka.?, kb.?);
            encode_checked += 1;
        }
    }
    try std.testing.expect(pairs_checked >= 90);
    // These vectors compare bare "version-only" strings (no epoch/release
    // structure), always within the encoder's grammar.
    try std.testing.expect(encode_checked == pairs_checked);
}

test "property: randomly generated valid rpm EVR strings agree between compare() and encode()" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x9a_71_fc_02);
    const rand = prng.random();

    const version_chars = "0123456789abcXYZ.~^";

    var strings: [40][]u8 = undefined;
    var storage: [40][64]u8 = undefined;

    for (0..40) |idx| {
        var n: usize = 0;
        if (rand.boolean()) {
            storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 9)));
            n += 1;
            storage[idx][n] = ':';
            n += 1;
        }
        const vlen = rand.intRangeAtMost(usize, 1, 8);
        for (0..vlen) |_| {
            storage[idx][n] = version_chars[rand.intRangeLessThan(usize, 0, version_chars.len)];
            n += 1;
        }
        if (rand.boolean()) {
            storage[idx][n] = '-';
            n += 1;
            const rlen = rand.intRangeAtMost(usize, 1, 5);
            for (0..rlen) |_| {
                storage[idx][n] = version_chars[rand.intRangeLessThan(usize, 0, version_chars.len)];
                n += 1;
            }
        }
        strings[idx] = storage[idx][0..n];
    }

    for (strings, 0..) |a, ia| {
        const ka_opt = try encode(gpa, a);
        defer if (ka_opt) |k| gpa.free(k);
        if (ka_opt == null) continue;
        for (strings[ia + 1 ..]) |b| {
            const kb_opt = try encode(gpa, b);
            defer if (kb_opt) |k| gpa.free(k);
            if (kb_opt == null) continue;
            const want = compare(a, b);
            const got = std.mem.order(u8, ka_opt.?, kb_opt.?);
            try std.testing.expectEqual(want, got);
        }
    }
}
