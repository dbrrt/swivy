//! apk-tools (Alpine Package Keeper) version comparator and order-preserving
//! key encoder (design.md §6.3 "apk", §6.2 for the shared `num()` building
//! block).
//!
//! `compare()` is a faithful, bounds-checked port of apk-tools' own
//! tokenizer and `apk_version_compare_fuzzy()` (non-fuzzy path;
//! `src/version.c`), vendored verbatim from
//! <https://raw.githubusercontent.com/alpinelinux/apk-tools/master/src/version.c>
//! (fetched during this wave's implementation). apk's grammar is
//! `digit{.digit}...{letter}{_suf{#}}...{~hash}{-r#}`, tokenized
//! left-to-right into a fixed class ladder (`token_next`'s own ordering,
//! `PARTS` in the original):
//!
//!   `INITIAL_DIGIT(0) < DIGIT(1) < LETTER(2) < SUFFIX(3) < SUFFIX_NO(4) <
//!   COMMIT_HASH(5) < REVISION_NO(6) < END(7)`
//!
//! Two strings are compared token-by-token in lockstep; when the token
//! *classes* diverge (rather than differing in value at the same class),
//! apk's own tie-break is counter-intuitive and is the entire reason this
//! file exists as a hand port rather than a naive digit/letter table
//! (design.md's explicit warning): **the side whose next token has the
//! *higher* class in the ladder above is the *smaller* version** — except
//! a pre-release suffix (`_alpha _beta _pre _rc`, as opposed to the
//! post-release `_cvs _svn _git _hg _p`) always sorts below everything,
//! even a fully-exhausted (`END`) other side, overriding the ladder rule.
//! Verified by hand-tracing the source against the vendored vectors
//! (`testdata/osv-corpus/vectors/apk.txt`, apk-tools' own
//! `test/unit/version.data`): `1.0 < 1.0.1`, `1.0 < 1.0a`, `1.0 < 1.0_p1`
//! (ladder rule: `END`'s class(7) beats `DIGIT`(1)/`LETTER`(2)/`SUFFIX`(3)
//! so the shorter side is smaller), but `1.1 > 1.1_alpha1` (pre-release
//! override: alpha's class(3) would normally lose to `END`'s(7) under the
//! plain ladder rule, but the override flips it).
//!
//! **The leading-zero quirk** (design.md's "NOT the naive numeric-vs-
//! lexical mistake"): for a *non-initial* `DIGIT` token specifically (not
//! the mandatory first digit run, not a `SUFFIX_NO`/`REVISION_NO`), apk's
//! `token_cmp` compares the two sides **numerically** only when *neither*
//! side's raw text starts with `'0'`; the instant *either* side has a
//! leading zero, it falls back to **raw lexical byte comparison of the
//! full original digit text** for that position — verified against the
//! vendored vectors `8.2.0 < 8.2.001` (numeric 0 < 1, but also lexically
//! `"0"` is a prefix of `"001"` up to the sentinel) and `8.2.0015 <
//! 8.2.002` (lexically `'0'`,`'0'`,`'1'` < `'0'`,`'0'`,`'2'` — *not* what
//! numeric 15 vs 2 would give). This is genuinely not a fixed per-string
//! total order in the naive sense (`"9"` must beat `"010"` lexically even
//! though 9 < 10 numerically, yet `"9"` must beat `"10"` *numerically* when
//! neither has a leading zero) — the encoding below resolves it with a
//! two-level scheme: a token whose text starts with `'0'` gets a strictly
//! lower "lexical sub-mode" marker than one that doesn't ("numeric
//! sub-mode"), which alone decides any lex-vs-numeric divergence (always
//! correct: a leading-zero string's first byte is literally `'0'`, the
//! smallest digit, so it always loses byte 0 of a real lexical comparison
//! against a no-leading-zero string); within two lexical-mode tokens the
//! content is then the *raw* digit bytes (not `num()`) so ties resolve
//! exactly as `apk_blob_sort` would.
//!
//! Key (per string): the token sequence (`~`/`^` do not exist in apk;
//! apk's `~hash` is `COMMIT_HASH`, unrelated to dpkg/rpm's tilde), each
//! tagged so `memcmp` reproduces the ladder above (inverted — higher class
//! enum gets a *lower* tag byte — with pre-release `SUFFIX` carved out
//! below the trailing end-of-tokens sentinel), followed by that sentinel.

const std = @import("std");

const TokenClass = enum(u8) {
    initial_digit = 0,
    digit = 1,
    letter = 2,
    suffix = 3,
    suffix_no = 4,
    commit_hash = 5,
    revision_no = 6,
    end = 7,
    invalid = 8,
};

/// Mirrors apk-tools' suffix value enum exactly (`SUFFIX_INVALID=0`
/// through `SUFFIX_P=10`, with the unreachable `NONE=5` pivot preserved so
/// "`suffix < NONE`" — the source's own pre-release test — translates
/// directly). Values below `none` are pre-release (`alpha beta pre rc`,
/// sort below everything); above are post-release (`cvs svn git hg p`).
const SuffixKind = enum(u8) {
    invalid = 0,
    alpha = 1,
    beta = 2,
    pre = 3,
    rc = 4,
    none = 5,
    cvs = 6,
    svn = 7,
    git = 8,
    hg = 9,
    p = 10,
};

fn suffixValue(name: []const u8) ?SuffixKind {
    const table = [_]struct { n: []const u8, v: SuffixKind }{
        .{ .n = "alpha", .v = .alpha },
        .{ .n = "beta", .v = .beta },
        .{ .n = "pre", .v = .pre },
        .{ .n = "rc", .v = .rc },
        .{ .n = "cvs", .v = .cvs },
        .{ .n = "svn", .v = .svn },
        .{ .n = "git", .v = .git },
        .{ .n = "hg", .v = .hg },
        .{ .n = "p", .v = .p },
    };
    for (table) |e| {
        if (std.mem.eql(u8, name, e.n)) return e.v;
    }
    return null;
}

const Token = struct {
    class: TokenClass,
    number: u64 = 0,
    text: []const u8 = "",
    suffix: SuffixKind = .invalid,
};

fn isHex(c: u8) bool {
    return std.ascii.isDigit(c) or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
}

fn parseNumSaturating(digits: []const u8) u64 {
    return std.fmt.parseInt(u64, digits, 10) catch std.math.maxInt(u64);
}

/// `token_first()`: the mandatory leading digit run. Any string not
/// starting with a digit is invalid from position 0.
fn tokenFirst(s: []const u8, pos: *usize) Token {
    var p: usize = 0;
    while (p < s.len and std.ascii.isDigit(s[p])) p += 1;
    if (p == 0) return .{ .class = .invalid };
    pos.* = p;
    return .{ .class = .initial_digit, .number = parseNumSaturating(s[0..p]), .text = s[0..p] };
}

/// `token_next()`, ported field-for-field including its validity checks
/// (which token classes may legally follow which).
fn nextToken(s: []const u8, pos: *usize, prev: TokenClass) Token {
    if (pos.* >= s.len) return .{ .class = .end };
    const c = s[pos.*];
    switch (c) {
        'a'...'z' => {
            if (@intFromEnum(prev) > @intFromEnum(TokenClass.digit)) return .{ .class = .invalid };
            const start = pos.*;
            pos.* += 1;
            return .{ .class = .letter, .text = s[start..pos.*] };
        },
        '.' => {
            if (@intFromEnum(prev) > @intFromEnum(TokenClass.digit)) return .{ .class = .invalid };
            const dstart = pos.* + 1;
            var p = dstart;
            while (p < s.len and std.ascii.isDigit(s[p])) p += 1;
            if (p == dstart) return .{ .class = .invalid };
            pos.* = p;
            return .{ .class = .digit, .number = parseNumSaturating(s[dstart..p]), .text = s[dstart..p] };
        },
        '0'...'9' => {
            switch (prev) {
                .initial_digit, .digit => {
                    const dstart = pos.*;
                    var p = dstart;
                    while (p < s.len and std.ascii.isDigit(s[p])) p += 1;
                    pos.* = p;
                    return .{ .class = .digit, .number = parseNumSaturating(s[dstart..p]), .text = s[dstart..p] };
                },
                .suffix => {
                    const dstart = pos.*;
                    var p = dstart;
                    while (p < s.len and std.ascii.isDigit(s[p])) p += 1;
                    pos.* = p;
                    return .{ .class = .suffix_no, .number = parseNumSaturating(s[dstart..p]), .text = s[dstart..p] };
                },
                else => return .{ .class = .invalid },
            }
        },
        '_' => {
            if (@intFromEnum(prev) > @intFromEnum(TokenClass.suffix_no)) return .{ .class = .invalid };
            const start = pos.* + 1;
            var p = start;
            while (p < s.len and s[p] >= 'a' and s[p] <= 'z') p += 1;
            const name = s[start..p];
            const suf = suffixValue(name) orelse return .{ .class = .invalid };
            pos.* = p;
            return .{ .class = .suffix, .suffix = suf };
        },
        '~' => {
            if (@intFromEnum(prev) >= @intFromEnum(TokenClass.commit_hash)) return .{ .class = .invalid };
            const start = pos.* + 1;
            var p = start;
            while (p < s.len and isHex(s[p])) p += 1;
            if (p == start) return .{ .class = .invalid };
            pos.* = p;
            return .{ .class = .commit_hash, .text = s[start..p] };
        },
        '-' => {
            if (@intFromEnum(prev) >= @intFromEnum(TokenClass.revision_no)) return .{ .class = .invalid };
            if (pos.* + 2 > s.len or s[pos.* + 1] != 'r') return .{ .class = .invalid };
            const start = pos.* + 2;
            var p = start;
            while (p < s.len and std.ascii.isDigit(s[p])) p += 1;
            if (p == start) return .{ .class = .invalid };
            pos.* = p;
            return .{ .class = .revision_no, .number = parseNumSaturating(s[start..p]), .text = s[start..p] };
        },
        else => return .{ .class = .invalid },
    }
}

fn tokenCmp(ta: Token, tb: Token) std.math.Order {
    switch (ta.class) {
        .digit => {
            const a_lz = ta.text.len > 0 and ta.text[0] == '0';
            const b_lz = tb.text.len > 0 and tb.text[0] == '0';
            if (a_lz or b_lz) return std.mem.order(u8, ta.text, tb.text);
            if (ta.number != tb.number) return if (ta.number < tb.number) .lt else .gt;
            return .eq;
        },
        .initial_digit, .suffix_no, .revision_no => {
            if (ta.number != tb.number) return if (ta.number < tb.number) .lt else .gt;
            return .eq;
        },
        .letter => return std.mem.order(u8, ta.text, tb.text),
        .suffix => {
            const a: u8 = @intFromEnum(ta.suffix);
            const b: u8 = @intFromEnum(tb.suffix);
            if (a != b) return if (a < b) .lt else .gt;
            return .eq;
        },
        else => return std.mem.order(u8, ta.text, tb.text), // commit_hash: apk_blob_sort fallback.
    }
}

fn isPreRelease(suf: SuffixKind) bool {
    return @intFromEnum(suf) < @intFromEnum(SuffixKind.none);
}

/// The native comparator (design.md §6.3, §6.4 gate 1's oracle):
/// `apk_version_compare_fuzzy(a, b, fuzzy=false)`. Lenient: never errors
/// (an invalid token simply becomes class `.invalid`, which the ladder
/// comparison handles like any other class — see the file doc comment),
/// so it can also serve as the comparator for raw-fallback rows.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    var pa: usize = 0;
    var pb: usize = 0;
    var ta = tokenFirst(a, &pa);
    var tb = tokenFirst(b, &pb);
    while (ta.class == tb.class and @intFromEnum(ta.class) < @intFromEnum(TokenClass.end)) {
        const r = tokenCmp(ta, tb);
        if (r != .eq) return r;
        ta = nextToken(a, &pa, ta.class);
        tb = nextToken(b, &pb, tb.class);
    }
    if (ta.class == tb.class) return .eq;
    if (ta.class == .suffix and isPreRelease(ta.suffix)) return .lt;
    if (tb.class == .suffix and isPreRelease(tb.suffix)) return .gt;
    if (@intFromEnum(ta.class) > @intFromEnum(tb.class)) return .lt;
    if (@intFromEnum(tb.class) > @intFromEnum(ta.class)) return .gt;
    return .eq;
}

/// `apk_version_validate()`: tokenize to `END` with the whole string
/// consumed, never hitting `.invalid`.
fn isValidVersion(s: []const u8) bool {
    var pos: usize = 0;
    var tok = tokenFirst(s, &pos);
    while (tok.class != .end) {
        if (tok.class == .invalid) return false;
        tok = nextToken(s, &pos, tok.class);
    }
    return pos == s.len;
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

// Class tag ladder (design.md §6.2/§6.3): ascending tag byte = ascending
// version, i.e. the *inverse* of the PARTS enum order above, since apk's
// rule is "higher class enum -> smaller version" — except pre-release
// SUFFIX, carved out below `end_byte` (design.md: "a pre-release suffix
// sorts below everything including end-of-string").
const pre_suffix_tag: u8 = 0x01;
const end_byte: u8 = 0x02;
const revision_no_tag: u8 = 0x03;
const commit_hash_tag: u8 = 0x04;
const suffix_no_tag: u8 = 0x05;
const post_suffix_tag: u8 = 0x06;
const letter_tag: u8 = 0x07;
const digit_tag: u8 = 0x08;

const digit_lex_submode: u8 = 0x10;
const digit_num_submode: u8 = 0x20;

fn appendToken(list: *std.ArrayList(u8), gpa: std.mem.Allocator, tok: Token) KeyError!void {
    switch (tok.class) {
        .initial_digit => {
            try list.append(gpa, digit_tag);
            try list.append(gpa, digit_num_submode);
            try appendNum(list, gpa, tok.text);
        },
        .digit => {
            try list.append(gpa, digit_tag);
            if (tok.text.len > 0 and tok.text[0] == '0') {
                try list.append(gpa, digit_lex_submode);
                if (tok.text.len > 253) return error.TooLong;
                try list.appendSlice(gpa, tok.text);
                try list.append(gpa, 0x00);
            } else {
                try list.append(gpa, digit_num_submode);
                try appendNum(list, gpa, tok.text);
            }
        },
        .letter => {
            try list.append(gpa, letter_tag);
            try list.append(gpa, tok.text[0]);
        },
        .suffix => {
            const sv: u8 = @intFromEnum(tok.suffix);
            try list.append(gpa, if (isPreRelease(tok.suffix)) pre_suffix_tag else post_suffix_tag);
            try list.append(gpa, sv);
        },
        .suffix_no => {
            try list.append(gpa, suffix_no_tag);
            try appendNum(list, gpa, tok.text);
        },
        .commit_hash => {
            try list.append(gpa, commit_hash_tag);
            if (tok.text.len > 253) return error.TooLong;
            try list.appendSlice(gpa, tok.text);
            try list.append(gpa, 0x00);
        },
        .revision_no => {
            try list.append(gpa, revision_no_tag);
            try appendNum(list, gpa, tok.text);
        },
        .end, .invalid => unreachable,
    }
}

/// Order-preserving key encoder (design.md §6.2/§6.3, contract in
/// `scheme.zig`). Returns `null` for anything outside apk's version
/// grammar (`apk_version_validate()` false); never errors except on
/// allocation failure.
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    if (!isValidVersion(s)) return null;

    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    var pos: usize = 0;
    var tok = tokenFirst(s, &pos);
    while (tok.class != .end) {
        appendToken(&list, gpa, tok) catch |err| switch (err) {
            error.TooLong => return null,
            error.OutOfMemory => return error.OutOfMemory,
        };
        tok = nextToken(s, &pos, tok.class);
    }
    try list.append(gpa, end_byte);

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

test "ladder rule: shorter (END) beats a continuing digit/letter/post-suffix" {
    try expectOrder(.lt, "1.0", "1.0.1");
    try expectOrder(.lt, "1.0", "1.0a");
    try expectOrder(.lt, "1.0", "1.0_p1");
}

test "pre-release suffix overrides the ladder: sorts below its own base" {
    try expectOrder(.lt, "1.1_alpha1", "1.1");
    try expectOrder(.lt, "0.1.0_alpha", "0.1.3_alpha");
}

test "leading-zero digit tokens compare lexically, not numerically" {
    try expectOrder(.lt, "8.2.0", "8.2.001");
    try expectOrder(.lt, "8.2.0015", "8.2.002");
}

test "no-leading-zero digit tokens compare numerically" {
    try expectOrder(.lt, "1.9", "1.10");
}

test "revision (-r#) breaks ties after everything else" {
    try expectOrder(.lt, "1.0.4-r3", "1.0.4-r4");
}

test "commit hash (~hex) compares as raw text" {
    try expectOrder(.lt, "1.0~1234", "1.0~2345");
}

test "isValidVersion rejects a second consecutive letter" {
    try std.testing.expect(!isValidVersion("1.0bc"));
    try std.testing.expect(isValidVersion("1.0b"));
}

test "encode: rejects out-of-grammar strings" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, ""));
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "a")); // must start with a digit
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0bc")); // two letters in a row
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "0.1_foobar")); // unknown suffix name
}

test "encode: leading-zero digit key sorts below its no-leading-zero neighbour" {
    const gpa = std.testing.allocator;
    const lz = (try encode(gpa, "8.2.001")).?;
    defer gpa.free(lz);
    const base = (try encode(gpa, "8.2.0")).?;
    defer gpa.free(base);
    try std.testing.expectEqual(std.math.Order.lt, std.mem.order(u8, base, lz));
}

/// design.md §6.4 gate 3: `testdata/osv-corpus/vectors/apk.txt` (apk-tools'
/// own `test/unit/version.data`, vendored verbatim — see that file's
/// header) has three sections: strict `<`/`=`/`>` comparisons, bare valid
/// versions, and `!`-prefixed invalid versions. Each is gated against
/// `compare()`/`encode()`/`isValidVersion()` respectively.
fn readVectorFile(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
}

test "apk vendored vector gate: compare(), encode() and validity agree with apk-tools' own test data" {
    const gpa = std.testing.allocator;
    const vectors = try readVectorFile(gpa, "testdata/osv-corpus/vectors/apk.txt");
    defer gpa.free(vectors);
    var lines = std.mem.splitScalar(u8, vectors, '\n');

    var cmp_checked: usize = 0;
    var encode_checked: usize = 0;
    var valid_checked: usize = 0;
    var invalid_checked: usize = 0;

    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        if (line[0] == '!') {
            const v = line[1..];
            try std.testing.expect(!isValidVersion(v));
            const key = try encode(gpa, v);
            try std.testing.expectEqual(@as(?[]u8, null), key);
            invalid_checked += 1;
            continue;
        }

        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const first = fields.next().?;
        const maybe_op = fields.next();
        if (maybe_op == null) {
            // Bare valid-version line.
            try std.testing.expect(isValidVersion(first));
            const key = try encode(gpa, first);
            defer if (key) |k| gpa.free(k);
            try std.testing.expect(key != null);
            valid_checked += 1;
            continue;
        }

        const op = maybe_op.?;
        const b = fields.next().?;
        try std.testing.expectEqual(@as(?[]const u8, null), fields.next());

        const want: std.math.Order = if (std.mem.eql(u8, op, "<"))
            .lt
        else if (std.mem.eql(u8, op, "="))
            .eq
        else if (std.mem.eql(u8, op, ">"))
            .gt
        else
            unreachable;

        try std.testing.expectEqual(want, compare(first, b));
        const want_inv: std.math.Order = if (want == .lt) .gt else if (want == .gt) .lt else .eq;
        try std.testing.expectEqual(want_inv, compare(b, first));
        cmp_checked += 1;

        const ka = try encode(gpa, first);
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

    try std.testing.expect(cmp_checked >= 700);
    try std.testing.expect(valid_checked >= 6);
    try std.testing.expect(invalid_checked >= 25);
    // Every comparison vector in apk-tools' corpus uses plain grammar
    // (no Maven-style "provably partial" carve-out for this scheme), so
    // essentially all of them should round-trip through encode() too.
    try std.testing.expect(encode_checked >= cmp_checked - 2);
}

test "property: randomly generated valid apk versions agree between compare() and encode()" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x4b_1e_9c_77);
    const rand = prng.random();

    const suffixes = [_][]const u8{ "alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p" };

    var strings: [40][]u8 = undefined;
    var storage: [40][64]u8 = undefined;

    for (0..40) |idx| {
        var n: usize = 0;
        // Mandatory initial digit run.
        storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 9)));
        n += 1;

        // A few more ".digit" components, occasionally with a leading zero
        // to exercise the lex-mode path.
        const extra = rand.intRangeAtMost(usize, 0, 3);
        for (0..extra) |_| {
            storage[idx][n] = '.';
            n += 1;
            if (rand.boolean()) {
                storage[idx][n] = '0';
                n += 1;
            }
            storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 9)));
            n += 1;
        }

        if (rand.boolean()) {
            storage[idx][n] = 'a' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 25)));
            n += 1;
        }

        if (rand.boolean()) {
            const suf = suffixes[rand.intRangeLessThan(usize, 0, suffixes.len)];
            storage[idx][n] = '_';
            n += 1;
            @memcpy(storage[idx][n .. n + suf.len], suf);
            n += suf.len;
            if (rand.boolean()) {
                storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 1, 9)));
                n += 1;
            }
        }

        if (rand.boolean()) {
            storage[idx][n] = '-';
            n += 1;
            storage[idx][n] = 'r';
            n += 1;
            storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 9)));
            n += 1;
        }

        strings[idx] = storage[idx][0..n];
    }

    for (strings, 0..) |a, ia| {
        try std.testing.expect(isValidVersion(a));
        const ka_opt = try encode(gpa, a);
        defer if (ka_opt) |k| gpa.free(k);
        try std.testing.expect(ka_opt != null);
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
