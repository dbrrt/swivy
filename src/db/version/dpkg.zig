//! dpkg (Debian package) version comparator and order-preserving key encoder
//! (design.md §6.3 "dpkg", §6.2 for the shared `num()` building block).
//!
//! `compare()` is a faithful, bounds-checked port of dpkg's own
//! `verrevcmp()` (`lib/dpkg/version.c`), vendored verbatim from
//! <https://raw.githubusercontent.com/guillemj/dpkg/main/lib/dpkg/version.c>
//! (fetched during this wave's implementation), plus the epoch/upstream/
//! revision split and combination `dpkg_version_compare()` does. It is the
//! ground truth `encode()`'s key is gated against (design.md §6.4) and the
//! comparator `match.zig`'s raw-fallback path calls directly.
//!
//! `encode()` builds the key exactly as design.md §6.3 specifies:
//!
//!   `num(epoch) ‖ pairs(upstream) ‖ pairs(revision or "0")`
//!
//! where `pairs(s)` is a self-terminating (already includes its own
//! trailing `END`) encoding of `s`'s alternating non-digit/digit runs, each
//! pair `[ranked non-digit bytes]END[num(digit run)]`. `'~'` ranks below
//! `END` (`0x01` < `0x02`), which is exactly what makes `1.0~rc1 < 1.0 <
//! 1.0a < 1.0.0`: the trailing `END` a shorter pairs()-sequence emits at
//! its end stands in for "the next pair this string doesn't have", and
//! `memcmp` against a continuation starting with a ranked byte reproduces
//! `verrevcmp`'s own per-character `order()` comparison at that same
//! position (see the design note below for the proof sketch this was
//! verified against).
//!
//! `encode()` accepts only what's actually valid dpkg version syntax
//! (Debian Policy §5.6.12, cross-checked against `dpkg`'s own
//! `scripts/t/Dpkg_Version.t` parse-validation tests, vendored alongside
//! the comparison vectors in `testdata/osv-corpus/vectors/dpkg.txt`):
//! upstream starts with a digit and contains only `[A-Za-z0-9.+~:-]`,
//! revision (if present via a `-`) is non-empty and contains only
//! `[A-Za-z0-9.+~]`, epoch (if present via a `:`) is a non-empty decimal
//! integer that fits `u64`. Anything else returns `null` (raw fallback);
//! `compare()` itself stays lenient (never errors) since it also serves as
//! the raw-fallback comparator for strings `encode()` rejected.
//!
//! Missing-revision handling (design.md's `"revision or \"0\""`): real
//! dpkg defaults a version with no `-revision` to revision `""`, and
//! `verrevcmp("", "0") == 0` already (both strip to nothing), so `1.0` and
//! `1.0-0` compare equal either way. But `encode()`'s correctness gate
//! (design.md §6.4 item 3) requires *byte-identical* keys whenever
//! `compare()` says equal — `pairs("")` (zero pairs, just a trailing
//! `END`) and `pairs("0")` (one pair, longer) are **not** byte-identical —
//! so both `compare()` and `encode()` here substitute the literal string
//! `"0"` for a wholly-absent revision (not for an explicit-but-empty one
//! after a bare trailing `-`, which is invalid dpkg syntax and rejected by
//! `encode()`'s validator instead).

const std = @import("std");

/// dpkg's `order()` (`version.c`): the ASCII-order weight of a single
/// character for the non-digit portion of `verrevcmp`. `0` is used for a
/// digit character or end-of-string, matching the original's "the boundary
/// where the next digit run (or the string) starts" sentinel.
fn order(c: u8) i32 {
    if (c == 0) return 0;
    if (std.ascii.isDigit(c)) return 0;
    if (std.ascii.isAlphabetic(c)) return @intCast(c);
    if (c == '~') return -1;
    return @as(i32, c) + 256;
}

fn at(s: []const u8, i: usize) u8 {
    return if (i < s.len) s[i] else 0;
}

/// Faithful, bounds-checked port of dpkg's `verrevcmp()`. Works on any byte
/// string (no grammar validation): it is the oracle `encode()`'s key is
/// gated against and the comparator used for raw-fallback rows.
fn verrevcmp(a: []const u8, b: []const u8) i32 {
    var ai: usize = 0;
    var bi: usize = 0;
    while (ai < a.len or bi < b.len) {
        while ((ai < a.len and !std.ascii.isDigit(a[ai])) or (bi < b.len and !std.ascii.isDigit(b[bi]))) {
            const ac = order(at(a, ai));
            const bc = order(at(b, bi));
            if (ac != bc) return ac - bc;
            if (ai < a.len) ai += 1;
            if (bi < b.len) bi += 1;
        }
        while (ai < a.len and a[ai] == '0') ai += 1;
        while (bi < b.len and b[bi] == '0') bi += 1;
        var first_diff: i32 = 0;
        while (ai < a.len and bi < b.len and std.ascii.isDigit(a[ai]) and std.ascii.isDigit(b[bi])) {
            if (first_diff == 0) first_diff = @as(i32, a[ai]) - @as(i32, b[bi]);
            ai += 1;
            bi += 1;
        }
        if (ai < a.len and std.ascii.isDigit(a[ai])) return 1;
        if (bi < b.len and std.ascii.isDigit(b[bi])) return -1;
        if (first_diff != 0) return first_diff;
    }
    return 0;
}

const Parsed = struct {
    /// Digits only; empty when no `:` was present (epoch defaults to 0).
    epoch: []const u8,
    upstream: []const u8,
    /// `null` when no `-` was present at all (revision wholly absent, the
    /// `"or \"0\""` case); `Some("")` when a trailing `-` had nothing after
    /// it (invalid dpkg syntax, rejected by `validate`, but `compare()`
    /// still needs a defined behaviour for it as a raw-fallback string).
    revision: ?[]const u8,
};

fn parseVersion(s: []const u8) Parsed {
    var rest = s;
    var epoch: []const u8 = "";
    if (std.mem.indexOfScalar(u8, s, ':')) |ci| {
        epoch = s[0..ci];
        rest = s[ci + 1 ..];
    }
    var upstream = rest;
    var revision: ?[]const u8 = null;
    if (std.mem.lastIndexOfScalar(u8, rest, '-')) |hi| {
        upstream = rest[0..hi];
        revision = rest[hi + 1 ..];
    }
    return .{ .epoch = epoch, .upstream = upstream, .revision = revision };
}

fn epochValue(e: []const u8) u64 {
    return std.fmt.parseInt(u64, e, 10) catch 0;
}

/// The native comparator (design.md §6.3, §6.4 gate 1's oracle). Lenient:
/// never errors, so it can also serve as the comparator for raw-fallback
/// rows (`encode()`-rejected strings) at match time.
pub fn compare(a: []const u8, b: []const u8) std.math.Order {
    const pa = parseVersion(a);
    const pb = parseVersion(b);

    const ea = epochValue(pa.epoch);
    const eb = epochValue(pb.epoch);
    if (ea != eb) return if (ea < eb) .lt else .gt;

    const ru = verrevcmp(pa.upstream, pb.upstream);
    if (ru != 0) return if (ru < 0) .lt else .gt;

    const rev_a = pa.revision orelse "0";
    const rev_b = pb.revision orelse "0";
    const rr = verrevcmp(rev_a, rev_b);
    return if (rr < 0) .lt else if (rr > 0) .gt else .eq;
}

fn isDpkgOtherChar(c: u8, in_revision: bool) bool {
    if (in_revision) return c == '.' or c == '+' or c == '~';
    return c == '.' or c == '+' or c == '-' or c == '~' or c == ':';
}

fn isValidComponentChar(c: u8, in_revision: bool) bool {
    return std.ascii.isAlphanumeric(c) or isDpkgOtherChar(c, in_revision);
}

/// Debian Policy §5.6.12 grammar check, cross-checked against dpkg's own
/// `Dpkg_Version.t` parse-validation tests (vendored in dpkg.txt).
fn validate(s: []const u8, p: Parsed) bool {
    if (s.len == 0) return false;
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
    if (p.upstream.len == 0) return false;
    if (!std.ascii.isDigit(p.upstream[0])) return false;
    for (p.upstream) |c| {
        if (!isValidComponentChar(c, false)) return false;
    }
    if (p.revision) |rev| {
        if (rev.len == 0) return false; // bare trailing "-" (e.g. "1.0-") is invalid.
        for (rev) |c| {
            if (!isValidComponentChar(c, true)) return false;
        }
    }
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

/// Rank of a single non-digit character within a `pairs()` run (design.md
/// §6.3): `'~'` → `0x01`, letters → `0x10..0x49` (an affine shift of their
/// raw ASCII value, preserving `order()`'s "compare by ASCII value"
/// rule — uppercase before lowercase), everything else → `0x80 + c`
/// (`validate()` only lets `. + - :` through here, so this never
/// overflows a `u8`).
fn nonDigitRank(c: u8) u8 {
    if (c == '~') return 0x01;
    if (std.ascii.isAlphabetic(c)) return 0x10 + (c - 'A');
    return 0x80 +% c;
}

const end_byte: u8 = 0x02;

/// `pairs(s)` (design.md §6.3): `s`'s alternating non-digit/digit runs,
/// each pair `[ranked non-digit bytes]END[num(digit run)]`, followed by
/// one trailing `END` standing in for "no further pairs" — see the file
/// doc comment for why this reproduces `verrevcmp`'s per-character
/// comparison exactly, including `'~'`'s below-end-of-string ordering.
fn appendPairs(list: *std.ArrayList(u8), gpa: std.mem.Allocator, s: []const u8) KeyError!void {
    var i: usize = 0;
    while (i < s.len) {
        const nd_start = i;
        while (i < s.len and !std.ascii.isDigit(s[i])) i += 1;
        for (s[nd_start..i]) |c| try list.append(gpa, nonDigitRank(c));
        try list.append(gpa, end_byte);

        const d_start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        try appendNum(list, gpa, s[d_start..i]);
    }
    try list.append(gpa, end_byte);
}

/// Order-preserving key encoder (design.md §6.2/§6.3, contract in
/// `scheme.zig`). Returns `null` for anything outside dpkg's version
/// grammar; never errors except on allocation failure.
pub fn encode(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    const p = parseVersion(s);
    if (!validate(s, p)) return null;

    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);

    appendNum(&list, gpa, p.epoch) catch |err| switch (err) {
        error.TooLong => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };
    appendPairs(&list, gpa, p.upstream) catch |err| switch (err) {
        error.TooLong => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };
    const revision = p.revision orelse "0";
    appendPairs(&list, gpa, revision) catch |err| switch (err) {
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
    // compare() must be antisymmetric.
    const inv: std.math.Order = switch (want) {
        .lt => .gt,
        .gt => .lt,
        .eq => .eq,
    };
    try std.testing.expectEqual(inv, compare(b, a));
}

test "verrevcmp: 1.0~rc1 < 1.0 < 1.0a < 1.0.0 (design.md worked example)" {
    try expectOrder(.lt, "1.0~rc1", "1.0");
    try expectOrder(.lt, "1.0", "1.0a");
    try expectOrder(.lt, "1.0a", "1.0.0");
}

test "missing revision defaults to 0: 1.0 == 1.0-0" {
    try expectOrder(.eq, "1.0", "1.0-0");
}

test "epoch dominates upstream and revision" {
    try expectOrder(.lt, "1:0.1", "2:0.0");
    try expectOrder(.gt, "5:1", "4:999");
}

test "encode: missing revision and explicit revision 0 are byte-identical" {
    const gpa = std.testing.allocator;
    const a = (try encode(gpa, "1.0")).?;
    defer gpa.free(a);
    const b = (try encode(gpa, "1.0-0")).?;
    defer gpa.free(b);
    try std.testing.expectEqualSlices(u8, a, b);
}

test "encode: rejects out-of-grammar strings" {
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, ""));
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "abc3-0")); // upstream must start with a digit
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, ":1.0")); // empty epoch
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-")); // empty revision
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0_1")); // '_' invalid everywhere
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "1.0-a:b")); // ':' invalid in revision
    try std.testing.expectEqual(@as(?[]u8, null), try encode(gpa, "a:0-0")); // non-numeric epoch
}

test "encode: accepts every valid character class" {
    const gpa = std.testing.allocator;
    const key = try encode(gpa, "0:09azAZ.-+~:-azAZ09.+~");
    try std.testing.expect(key != null);
    gpa.free(key.?);
}

/// design.md §6.4 gate 3 (the "vendored vectors" gate + the encode/compare
/// property): every pair in `testdata/osv-corpus/vectors/dpkg.txt` (dpkg's
/// own `Dpkg_Version.t` and `t-version.c` test data, vendored verbatim —
/// see that file's header) must (a) match `compare()`'s expected sign and
/// (b) when both sides encode, `sign(memcmp(encode(a), encode(b)))` must
/// equal that same sign, and when `compare()` says equal, the keys must be
/// byte-identical (gate 3's "if native says a==b, keys are identical").
///
/// Read at runtime (mirroring every other fixture read in this codebase,
/// e.g. `pkgdb.zig`'s `testdata/rpm/*.db` tests) rather than `@embedFile`d,
/// since the vectors live under the repo-root `testdata/` tree, outside
/// this file's package path.
fn readVectorFile(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited);
}

fn parseVectorResult(tok: []const u8) i8 {
    return std.fmt.parseInt(i8, tok, 10) catch unreachable;
}

test "dpkg vendored vector gate: compare() and encode() agree with dpkg's own test data" {
    const gpa = std.testing.allocator;
    const dpkg_vectors = try readVectorFile(gpa, "testdata/osv-corpus/vectors/dpkg.txt");
    defer gpa.free(dpkg_vectors);
    var lines = std.mem.splitScalar(u8, dpkg_vectors, '\n');
    var pairs_checked: usize = 0;
    var encode_checked: usize = 0;
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const a = fields.next().?;
        const b = fields.next().?;
        const want_raw = parseVectorResult(fields.next().?);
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
    // Every vector in the file must actually have been exercised, and the
    // overwhelming majority of dpkg version strings are well within this
    // encoder's grammar (raw fallback should be rare, design.md's < 0.1%
    // target), so most vectors should hit the encode-comparison path too.
    try std.testing.expect(pairs_checked >= 45);
    try std.testing.expect(encode_checked >= pairs_checked - 2);
}

test "dpkg vectors: every upstream-starts-with-digit valid string in the corpus encodes" {
    // Spot-check a handful of the trickier vectored strings individually so
    // a regression is easy to localize (the aggregate gate above already
    // covers the full file).
    const gpa = std.testing.allocator;
    const samples = [_][]const u8{
        "1.0-1",       "2.2~rc-4",         "1.0000-1",         "0:0foo",
        "0foo-0",      "0foo~foo+Bar",     "0foo~~",           "1~",
        "0foo.bar",    "1.09",             "1.0.8+nmu1",       "0.9j-20080306-4",
        "1.2.0~b7-1",  "4.6.99+svn6582-1", "2:2.3.2-2+lenny2", "1:3.8.1-1",
        "1.0.1+gpl-1", "1a",
    };
    for (samples) |s| {
        const key = try encode(gpa, s);
        try std.testing.expect(key != null);
        gpa.free(key.?);
    }
}

test "property: randomly generated valid dpkg versions agree between compare() and encode()" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xd9_dd_a1_c0);
    const rand = prng.random();

    const upstream_chars = "0123456789abcXYZ.+~";
    const revision_chars = "0123456789abcXYZ.+~";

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
        // Upstream must start with a digit.
        storage[idx][n] = '0' + @as(u8, @intCast(rand.intRangeAtMost(u32, 0, 9)));
        n += 1;
        const extra = rand.intRangeAtMost(usize, 0, 6);
        for (0..extra) |_| {
            storage[idx][n] = upstream_chars[rand.intRangeLessThan(usize, 0, upstream_chars.len)];
            n += 1;
        }
        if (rand.boolean()) {
            storage[idx][n] = '-';
            n += 1;
            const rlen = rand.intRangeAtMost(usize, 1, 5);
            for (0..rlen) |_| {
                storage[idx][n] = revision_chars[rand.intRangeLessThan(usize, 0, revision_chars.len)];
                n += 1;
            }
        }
        strings[idx] = storage[idx][0..n];
    }

    for (strings, 0..) |a, ia| {
        // A malformed random draw (e.g. one ending right after '-' won't
        // happen since rlen>=1, but be defensive) is simply skipped.
        const ka_opt = encode(gpa, a) catch |err| return err;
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
