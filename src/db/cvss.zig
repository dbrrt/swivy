//! CVSS 3.x and 4.0 base-score calculators (design.md §3.5 `ADVISORY.
//! cvss_x10`/`severity_class`/`severity_source`; §6.5 "computed at build
//! time"). Build-time only: called once per advisory while writing a
//! shard, never on the match path.
//!
//! ## CVSS 3.0/3.1 (`baseScoreV3`)
//!
//! A direct port of the Base Score formula from the CVSS v3.1
//! specification (FIRST.org). CVSS 3.0 and 3.1 share the same Base Score
//! formula and metric weights — 3.1 clarified wording and worked
//! examples but did not change the Base metric group's arithmetic — so
//! one implementation serves both `CVSS:3.0/…` and `CVSS:3.1/…` vectors.
//! Verified by hand against three published reference scores (see the
//! tests): Heartbleed (CVE-2014-0160, 7.5), Log4Shell (CVE-2021-44228,
//! 10.0) and the canonical reflected-XSS vector (6.1) — the last of
//! these specifically exercises the Scope-Changed impact formula and the
//! spec's "Roundup" ceiling behaviour (6.00697 → 6.1, not 6.0).
//!
//! ## CVSS 4.0 (`baseScoreV4`)
//!
//! Deviation note (per the task's "say so explicitly" instruction): §6.5
//! only says CVSS 4.0 scores are "computed at build time" — design.md
//! does not reproduce the algorithm, because CVSS 4.0's Base Score is not
//! a closed-form formula like 3.x's. It is a ~270-entry expert-assigned
//! "MacroVector" lookup table plus a geometric interpolation between
//! table entries, published by FIRST as a reference implementation
//! rather than as spec pseudocode, and reproducing it from memory would
//! risk silently wrong scores. Since the task explicitly invites looking
//! up "the official CVSS calculator's published example vectors" for
//! this file, this implementation instead ports FIRST's own reference
//! algorithm and its full lookup table verbatim from
//! <https://github.com/FIRSTdotorg/cvss-v4-calculator> (`cvss_score.js`,
//! `cvss_lookup.js`, `max_composed.js`, `max_severity.js`, `metrics.js`;
//! Copyright FIRST, Red Hat and contributors, BSD-2-Clause), fetched
//! during this wave's implementation and transcribed field-for-field
//! below (`cvss4_lookup`, `cvss4_eq1_candidates`, etc.) — this is the
//! "closest faithful equivalent" available without vendoring the
//! JavaScript itself into a Zig-only stdlib codebase. It is verified
//! against that same table at both extremes (score 10.0 and score 0.1,
//! see the tests) rather than against an independently-sourced CVE, since
//! the table *is* the authority here.

const std = @import("std");
const format = @import("format.zig");

pub const Error = error{ InvalidVector, UnsupportedVersion };

pub const Version = enum { v3, v4 };

const Token = struct { key: []const u8, value: []const u8 };

const TokenIter = struct {
    it: std.mem.SplitIterator(u8, .scalar),

    fn next(self: *TokenIter) ?Token {
        while (self.it.next()) |tok| {
            if (tok.len == 0) continue;
            const colon = std.mem.indexOfScalar(u8, tok, ':') orelse continue;
            if (colon + 1 > tok.len) continue;
            return .{ .key = tok[0..colon], .value = tok[colon + 1 ..] };
        }
        return null;
    }
};

fn tokenize(vector: []const u8) TokenIter {
    return .{ .it = std.mem.splitScalar(u8, vector, '/') };
}

/// Detects the CVSS major version from a vector's leading `CVSS:x.y`
/// component.
pub fn detectVersion(vector: []const u8) Error!Version {
    var toks = tokenize(vector);
    const first = toks.next() orelse return error.InvalidVector;
    if (!std.mem.eql(u8, first.key, "CVSS")) return error.InvalidVector;
    if (std.mem.startsWith(u8, first.value, "3.")) return .v3;
    if (std.mem.startsWith(u8, first.value, "4.")) return .v4;
    return error.UnsupportedVersion;
}

/// Computes the Base Score (0.0–10.0, one decimal place) for a CVSS
/// 3.0/3.1 or 4.0 vector string, dispatching on its `CVSS:x.y` prefix.
pub fn baseScore(vector: []const u8) Error!f64 {
    return switch (try detectVersion(vector)) {
        .v3 => baseScoreV3(vector),
        .v4 => baseScoreV4(vector),
    };
}

/// `score` (0.0–10.0) as `ADVISORY.cvss_x10` (score × 10, rounded).
pub fn scoreX10(score: f64) u16 {
    const clamped = std.math.clamp(score, 0.0, 10.0);
    return @intFromFloat(@round(clamped * 10.0));
}

/// The CVSS Qualitative Severity Rating Scale (identical for 3.x and 4.0):
/// None 0.0, Low 0.1–3.9, Medium 4.0–6.9, High 7.0–8.9, Critical 9.0–10.0.
/// `format.SeverityClass` has no distinct "None" bucket (design.md §3.5),
/// so an exact 0.0 — meaning either no CVSS data or a genuinely
/// zero-impact vector — maps to `.unknown`.
pub fn severityClass(score: f64) format.SeverityClass {
    if (score <= 0.0) return .unknown;
    if (score < 4.0) return .low;
    if (score < 7.0) return .medium;
    if (score < 9.0) return .high;
    return .critical;
}

// ---------------------------------------------------------------------
// CVSS 3.0 / 3.1 Base Score
// ---------------------------------------------------------------------

fn findLetter(vector: []const u8, key: []const u8) ?u8 {
    var toks = tokenize(vector);
    while (toks.next()) |t| {
        if (std.mem.eql(u8, t.key, key) and t.value.len > 0) return t.value[0];
    }
    return null;
}

fn av3(c: u8) ?f64 {
    return switch (c) {
        'N' => 0.85,
        'A' => 0.62,
        'L' => 0.55,
        'P' => 0.2,
        else => null,
    };
}
fn ac3(c: u8) ?f64 {
    return switch (c) {
        'L' => 0.77,
        'H' => 0.44,
        else => null,
    };
}
fn pr3(c: u8, scope_changed: bool) ?f64 {
    return switch (c) {
        'N' => 0.85,
        'L' => if (scope_changed) @as(f64, 0.68) else @as(f64, 0.62),
        'H' => if (scope_changed) @as(f64, 0.50) else @as(f64, 0.27),
        else => null,
    };
}
fn ui3(c: u8) ?f64 {
    return switch (c) {
        'N' => 0.85,
        'R' => 0.62,
        else => null,
    };
}
fn cia3(c: u8) ?f64 {
    return switch (c) {
        'H' => 0.56,
        'L' => 0.22,
        'N' => 0.0,
        else => null,
    };
}

/// `(iss - 0.02)^15`, via repeated multiplication rather than
/// `std.math.pow` — the odd integer exponent must preserve the sign of a
/// (rare, near-zero-impact) negative base, which a general `pow`
/// implemented as `exp(log(x) * y)` cannot do for `x < 0`.
fn pow15(x: f64) f64 {
    var result: f64 = 1.0;
    var i: u32 = 0;
    while (i < 15) : (i += 1) result *= x;
    return result;
}

/// The CVSS v3.1 spec's own "Roundup" algorithm (Appendix A): round up
/// to the nearest 0.1, via integer arithmetic on `x * 100000` to sidestep
/// the binary floating-point representation error that a naive
/// `ceil(x * 10) / 10` hits for inputs that should land exactly on a
/// tenth (e.g. `7.0`).
fn roundup(x: f64) f64 {
    const int_input: i64 = @intFromFloat(@round(x * 100000.0));
    if (@mod(int_input, 10000) == 0) {
        return @as(f64, @floatFromInt(int_input)) / 100000.0;
    }
    return @as(f64, @floatFromInt(@divFloor(int_input, 10000) + 1)) / 10.0;
}

pub fn baseScoreV3(vector: []const u8) Error!f64 {
    const av_c = findLetter(vector, "AV") orelse return error.InvalidVector;
    const ac_c = findLetter(vector, "AC") orelse return error.InvalidVector;
    const pr_c = findLetter(vector, "PR") orelse return error.InvalidVector;
    const ui_c = findLetter(vector, "UI") orelse return error.InvalidVector;
    const s_c = findLetter(vector, "S") orelse return error.InvalidVector;
    const c_c = findLetter(vector, "C") orelse return error.InvalidVector;
    const i_c = findLetter(vector, "I") orelse return error.InvalidVector;
    const a_c = findLetter(vector, "A") orelse return error.InvalidVector;

    const scope_changed = switch (s_c) {
        'C' => true,
        'U' => false,
        else => return error.InvalidVector,
    };

    const av_v = av3(av_c) orelse return error.InvalidVector;
    const ac_v = ac3(ac_c) orelse return error.InvalidVector;
    const pr_v = pr3(pr_c, scope_changed) orelse return error.InvalidVector;
    const ui_v = ui3(ui_c) orelse return error.InvalidVector;
    const c_v = cia3(c_c) orelse return error.InvalidVector;
    const i_v = cia3(i_c) orelse return error.InvalidVector;
    const a_v = cia3(a_c) orelse return error.InvalidVector;

    const iss = 1.0 - (1.0 - c_v) * (1.0 - i_v) * (1.0 - a_v);
    const impact: f64 = if (!scope_changed)
        6.42 * iss
    else
        7.52 * (iss - 0.029) - 3.25 * pow15(iss - 0.02);

    if (impact <= 0.0) return 0.0;

    const exploitability = 8.22 * av_v * ac_v * pr_v * ui_v;

    const raw: f64 = if (!scope_changed)
        @min(impact + exploitability, 10.0)
    else
        @min(1.08 * (impact + exploitability), 10.0);

    return roundup(raw);
}

// ---------------------------------------------------------------------
// CVSS 4.0 Base Score — ported from FIRSTdotorg/cvss-v4-calculator
// (see the file doc comment for provenance).
// ---------------------------------------------------------------------

const Metrics4 = struct {
    av: u8 = 'X',
    ac: u8 = 'X',
    at: u8 = 'X',
    pr: u8 = 'X',
    ui: u8 = 'X',
    vc: u8 = 'X',
    vi: u8 = 'X',
    va: u8 = 'X',
    sc: u8 = 'X',
    si: u8 = 'X',
    sa: u8 = 'X',
    e: u8 = 'X',
    cr: u8 = 'X',
    ir: u8 = 'X',
    ar: u8 = 'X',
    mav: u8 = 'X',
    mac: u8 = 'X',
    mat: u8 = 'X',
    mpr: u8 = 'X',
    mui: u8 = 'X',
    mvc: u8 = 'X',
    mvi: u8 = 'X',
    mva: u8 = 'X',
    msc: u8 = 'X',
    msi: u8 = 'X',
    msa: u8 = 'X',
};

fn oneOf(c: u8, comptime letters: []const u8) bool {
    return std.mem.indexOfScalar(u8, letters, c) != null;
}

fn parse4(vector: []const u8) Error!Metrics4 {
    var mx = Metrics4{};
    var toks = tokenize(vector);
    while (toks.next()) |t| {
        if (t.value.len == 0) continue;
        const c = t.value[0];
        const k = t.key;
        if (std.mem.eql(u8, k, "AV")) mx.av = c //
        else if (std.mem.eql(u8, k, "AC")) mx.ac = c //
        else if (std.mem.eql(u8, k, "AT")) mx.at = c //
        else if (std.mem.eql(u8, k, "PR")) mx.pr = c //
        else if (std.mem.eql(u8, k, "UI")) mx.ui = c //
        else if (std.mem.eql(u8, k, "VC")) mx.vc = c //
        else if (std.mem.eql(u8, k, "VI")) mx.vi = c //
        else if (std.mem.eql(u8, k, "VA")) mx.va = c //
        else if (std.mem.eql(u8, k, "SC")) mx.sc = c //
        else if (std.mem.eql(u8, k, "SI")) mx.si = c //
        else if (std.mem.eql(u8, k, "SA")) mx.sa = c //
        else if (std.mem.eql(u8, k, "E")) mx.e = c //
        else if (std.mem.eql(u8, k, "CR")) mx.cr = c //
        else if (std.mem.eql(u8, k, "IR")) mx.ir = c //
        else if (std.mem.eql(u8, k, "AR")) mx.ar = c //
        else if (std.mem.eql(u8, k, "MAV")) mx.mav = c //
        else if (std.mem.eql(u8, k, "MAC")) mx.mac = c //
        else if (std.mem.eql(u8, k, "MAT")) mx.mat = c //
        else if (std.mem.eql(u8, k, "MPR")) mx.mpr = c //
        else if (std.mem.eql(u8, k, "MUI")) mx.mui = c //
        else if (std.mem.eql(u8, k, "MVC")) mx.mvc = c //
        else if (std.mem.eql(u8, k, "MVI")) mx.mvi = c //
        else if (std.mem.eql(u8, k, "MVA")) mx.mva = c //
        else if (std.mem.eql(u8, k, "MSC")) mx.msc = c //
        else if (std.mem.eql(u8, k, "MSI")) mx.msi = c //
        else if (std.mem.eql(u8, k, "MSA")) mx.msa = c;
        // Anything else (`CVSS:`, or a supplemental metric: S, AU, R, V,
        // RE, U) does not affect the Base Score and is ignored here.
    }

    if (!oneOf(mx.av, "NALP")) return error.InvalidVector;
    if (!oneOf(mx.ac, "LH")) return error.InvalidVector;
    if (!oneOf(mx.at, "NP")) return error.InvalidVector;
    if (!oneOf(mx.pr, "NLH")) return error.InvalidVector;
    if (!oneOf(mx.ui, "NPA")) return error.InvalidVector;
    if (!oneOf(mx.vc, "HLN")) return error.InvalidVector;
    if (!oneOf(mx.vi, "HLN")) return error.InvalidVector;
    if (!oneOf(mx.va, "HLN")) return error.InvalidVector;
    if (!oneOf(mx.sc, "HLN")) return error.InvalidVector;
    if (!oneOf(mx.si, "HLN")) return error.InvalidVector;
    if (!oneOf(mx.sa, "HLN")) return error.InvalidVector;
    return mx;
}

// `m()` in cvss_score.js: environmental/threat metrics that default to
// their worst case when unset ("X"), and base metrics that a defined
// "M"-prefixed modified metric overrides.
fn mE(mx: Metrics4) u8 {
    return if (mx.e == 'X') 'A' else mx.e;
}
fn mCR(mx: Metrics4) u8 {
    return if (mx.cr == 'X') 'H' else mx.cr;
}
fn mIR(mx: Metrics4) u8 {
    return if (mx.ir == 'X') 'H' else mx.ir;
}
fn mAR(mx: Metrics4) u8 {
    return if (mx.ar == 'X') 'H' else mx.ar;
}
fn mAV(mx: Metrics4) u8 {
    return if (mx.mav != 'X') mx.mav else mx.av;
}
fn mAC(mx: Metrics4) u8 {
    return if (mx.mac != 'X') mx.mac else mx.ac;
}
fn mAT(mx: Metrics4) u8 {
    return if (mx.mat != 'X') mx.mat else mx.at;
}
fn mPR(mx: Metrics4) u8 {
    return if (mx.mpr != 'X') mx.mpr else mx.pr;
}
fn mUI(mx: Metrics4) u8 {
    return if (mx.mui != 'X') mx.mui else mx.ui;
}
fn mVC(mx: Metrics4) u8 {
    return if (mx.mvc != 'X') mx.mvc else mx.vc;
}
fn mVI(mx: Metrics4) u8 {
    return if (mx.mvi != 'X') mx.mvi else mx.vi;
}
fn mVA(mx: Metrics4) u8 {
    return if (mx.mva != 'X') mx.mva else mx.va;
}
fn mSC(mx: Metrics4) u8 {
    return if (mx.msc != 'X') mx.msc else mx.sc;
}
fn mSI(mx: Metrics4) u8 {
    return if (mx.msi != 'X') mx.msi else mx.si;
}
fn mSA(mx: Metrics4) u8 {
    return if (mx.msa != 'X') mx.msa else mx.sa;
}

/// `macroVector()` in cvss_score.js: the six equivalence-class digits
/// `EQ1..EQ6`, as ASCII characters `'0'..'2'`.
fn macroVector4(mx: Metrics4) [6]u8 {
    const av = mAV(mx);
    const pr = mPR(mx);
    const ui = mUI(mx);
    const eq1: u8 = if (av == 'N' and pr == 'N' and ui == 'N')
        '0'
    else if ((av == 'N' or pr == 'N' or ui == 'N') and av != 'P')
        '1'
    else
        '2';

    const ac = mAC(mx);
    const at = mAT(mx);
    const eq2: u8 = if (ac == 'L' and at == 'N') '0' else '1';

    const vc = mVC(mx);
    const vi = mVI(mx);
    const va = mVA(mx);
    const eq3: u8 = if (vc == 'H' and vi == 'H')
        '0'
    else if (vc == 'H' or vi == 'H' or va == 'H')
        '1'
    else
        '2';

    const eq4: u8 = if (mx.msi == 'S' or mx.msa == 'S')
        '0'
    else if (mSC(mx) == 'H' or mSI(mx) == 'H' or mSA(mx) == 'H')
        '1'
    else
        '2';

    const eq5: u8 = switch (mE(mx)) {
        'A' => '0',
        'P' => '1',
        else => '2', // 'U'
    };

    const cr = mCR(mx);
    const ir = mIR(mx);
    const ar = mAR(mx);
    const eq6: u8 = if ((cr == 'H' and vc == 'H') or (ir == 'H' and vi == 'H') or (ar == 'H' and va == 'H'))
        '0'
    else
        '1';

    return .{ eq1, eq2, eq3, eq4, eq5, eq6 };
}

fn withDigit(macro: [6]u8, index: usize, digit: u8) [6]u8 {
    var m = macro;
    m[index] = '0' + digit;
    return m;
}

const LookupEntry = struct { key: [6]u8, score_x10: u16 };

/// The full CVSS v4.0 MacroVector → Base Score table (270 entries),
/// transcribed verbatim from FIRSTdotorg/cvss-v4-calculator's
/// `cvss_lookup.js` (see the file doc comment).
const cvss4_lookup = [_]LookupEntry{
    .{ .key = "000000".*, .score_x10 = 100 },
    .{ .key = "000001".*, .score_x10 = 99 },
    .{ .key = "000010".*, .score_x10 = 98 },
    .{ .key = "000011".*, .score_x10 = 95 },
    .{ .key = "000020".*, .score_x10 = 95 },
    .{ .key = "000021".*, .score_x10 = 92 },
    .{ .key = "000100".*, .score_x10 = 100 },
    .{ .key = "000101".*, .score_x10 = 96 },
    .{ .key = "000110".*, .score_x10 = 93 },
    .{ .key = "000111".*, .score_x10 = 87 },
    .{ .key = "000120".*, .score_x10 = 91 },
    .{ .key = "000121".*, .score_x10 = 81 },
    .{ .key = "000200".*, .score_x10 = 93 },
    .{ .key = "000201".*, .score_x10 = 90 },
    .{ .key = "000210".*, .score_x10 = 89 },
    .{ .key = "000211".*, .score_x10 = 80 },
    .{ .key = "000220".*, .score_x10 = 81 },
    .{ .key = "000221".*, .score_x10 = 68 },
    .{ .key = "001000".*, .score_x10 = 98 },
    .{ .key = "001001".*, .score_x10 = 95 },
    .{ .key = "001010".*, .score_x10 = 95 },
    .{ .key = "001011".*, .score_x10 = 92 },
    .{ .key = "001020".*, .score_x10 = 90 },
    .{ .key = "001021".*, .score_x10 = 84 },
    .{ .key = "001100".*, .score_x10 = 93 },
    .{ .key = "001101".*, .score_x10 = 92 },
    .{ .key = "001110".*, .score_x10 = 89 },
    .{ .key = "001111".*, .score_x10 = 81 },
    .{ .key = "001120".*, .score_x10 = 81 },
    .{ .key = "001121".*, .score_x10 = 65 },
    .{ .key = "001200".*, .score_x10 = 88 },
    .{ .key = "001201".*, .score_x10 = 80 },
    .{ .key = "001210".*, .score_x10 = 78 },
    .{ .key = "001211".*, .score_x10 = 70 },
    .{ .key = "001220".*, .score_x10 = 69 },
    .{ .key = "001221".*, .score_x10 = 48 },
    .{ .key = "002001".*, .score_x10 = 92 },
    .{ .key = "002011".*, .score_x10 = 82 },
    .{ .key = "002021".*, .score_x10 = 72 },
    .{ .key = "002101".*, .score_x10 = 79 },
    .{ .key = "002111".*, .score_x10 = 69 },
    .{ .key = "002121".*, .score_x10 = 50 },
    .{ .key = "002201".*, .score_x10 = 69 },
    .{ .key = "002211".*, .score_x10 = 55 },
    .{ .key = "002221".*, .score_x10 = 27 },
    .{ .key = "010000".*, .score_x10 = 99 },
    .{ .key = "010001".*, .score_x10 = 97 },
    .{ .key = "010010".*, .score_x10 = 95 },
    .{ .key = "010011".*, .score_x10 = 92 },
    .{ .key = "010020".*, .score_x10 = 92 },
    .{ .key = "010021".*, .score_x10 = 85 },
    .{ .key = "010100".*, .score_x10 = 95 },
    .{ .key = "010101".*, .score_x10 = 91 },
    .{ .key = "010110".*, .score_x10 = 90 },
    .{ .key = "010111".*, .score_x10 = 83 },
    .{ .key = "010120".*, .score_x10 = 84 },
    .{ .key = "010121".*, .score_x10 = 71 },
    .{ .key = "010200".*, .score_x10 = 92 },
    .{ .key = "010201".*, .score_x10 = 81 },
    .{ .key = "010210".*, .score_x10 = 82 },
    .{ .key = "010211".*, .score_x10 = 71 },
    .{ .key = "010220".*, .score_x10 = 72 },
    .{ .key = "010221".*, .score_x10 = 53 },
    .{ .key = "011000".*, .score_x10 = 95 },
    .{ .key = "011001".*, .score_x10 = 93 },
    .{ .key = "011010".*, .score_x10 = 92 },
    .{ .key = "011011".*, .score_x10 = 85 },
    .{ .key = "011020".*, .score_x10 = 85 },
    .{ .key = "011021".*, .score_x10 = 73 },
    .{ .key = "011100".*, .score_x10 = 92 },
    .{ .key = "011101".*, .score_x10 = 82 },
    .{ .key = "011110".*, .score_x10 = 80 },
    .{ .key = "011111".*, .score_x10 = 72 },
    .{ .key = "011120".*, .score_x10 = 70 },
    .{ .key = "011121".*, .score_x10 = 59 },
    .{ .key = "011200".*, .score_x10 = 84 },
    .{ .key = "011201".*, .score_x10 = 70 },
    .{ .key = "011210".*, .score_x10 = 71 },
    .{ .key = "011211".*, .score_x10 = 52 },
    .{ .key = "011220".*, .score_x10 = 50 },
    .{ .key = "011221".*, .score_x10 = 30 },
    .{ .key = "012001".*, .score_x10 = 86 },
    .{ .key = "012011".*, .score_x10 = 75 },
    .{ .key = "012021".*, .score_x10 = 52 },
    .{ .key = "012101".*, .score_x10 = 71 },
    .{ .key = "012111".*, .score_x10 = 52 },
    .{ .key = "012121".*, .score_x10 = 29 },
    .{ .key = "012201".*, .score_x10 = 63 },
    .{ .key = "012211".*, .score_x10 = 29 },
    .{ .key = "012221".*, .score_x10 = 17 },
    .{ .key = "100000".*, .score_x10 = 98 },
    .{ .key = "100001".*, .score_x10 = 95 },
    .{ .key = "100010".*, .score_x10 = 94 },
    .{ .key = "100011".*, .score_x10 = 87 },
    .{ .key = "100020".*, .score_x10 = 91 },
    .{ .key = "100021".*, .score_x10 = 81 },
    .{ .key = "100100".*, .score_x10 = 94 },
    .{ .key = "100101".*, .score_x10 = 89 },
    .{ .key = "100110".*, .score_x10 = 86 },
    .{ .key = "100111".*, .score_x10 = 74 },
    .{ .key = "100120".*, .score_x10 = 77 },
    .{ .key = "100121".*, .score_x10 = 64 },
    .{ .key = "100200".*, .score_x10 = 87 },
    .{ .key = "100201".*, .score_x10 = 75 },
    .{ .key = "100210".*, .score_x10 = 74 },
    .{ .key = "100211".*, .score_x10 = 63 },
    .{ .key = "100220".*, .score_x10 = 63 },
    .{ .key = "100221".*, .score_x10 = 49 },
    .{ .key = "101000".*, .score_x10 = 94 },
    .{ .key = "101001".*, .score_x10 = 89 },
    .{ .key = "101010".*, .score_x10 = 88 },
    .{ .key = "101011".*, .score_x10 = 77 },
    .{ .key = "101020".*, .score_x10 = 76 },
    .{ .key = "101021".*, .score_x10 = 67 },
    .{ .key = "101100".*, .score_x10 = 86 },
    .{ .key = "101101".*, .score_x10 = 76 },
    .{ .key = "101110".*, .score_x10 = 74 },
    .{ .key = "101111".*, .score_x10 = 58 },
    .{ .key = "101120".*, .score_x10 = 59 },
    .{ .key = "101121".*, .score_x10 = 50 },
    .{ .key = "101200".*, .score_x10 = 72 },
    .{ .key = "101201".*, .score_x10 = 57 },
    .{ .key = "101210".*, .score_x10 = 57 },
    .{ .key = "101211".*, .score_x10 = 52 },
    .{ .key = "101220".*, .score_x10 = 52 },
    .{ .key = "101221".*, .score_x10 = 25 },
    .{ .key = "102001".*, .score_x10 = 83 },
    .{ .key = "102011".*, .score_x10 = 70 },
    .{ .key = "102021".*, .score_x10 = 54 },
    .{ .key = "102101".*, .score_x10 = 65 },
    .{ .key = "102111".*, .score_x10 = 58 },
    .{ .key = "102121".*, .score_x10 = 26 },
    .{ .key = "102201".*, .score_x10 = 53 },
    .{ .key = "102211".*, .score_x10 = 21 },
    .{ .key = "102221".*, .score_x10 = 13 },
    .{ .key = "110000".*, .score_x10 = 95 },
    .{ .key = "110001".*, .score_x10 = 90 },
    .{ .key = "110010".*, .score_x10 = 88 },
    .{ .key = "110011".*, .score_x10 = 76 },
    .{ .key = "110020".*, .score_x10 = 76 },
    .{ .key = "110021".*, .score_x10 = 70 },
    .{ .key = "110100".*, .score_x10 = 90 },
    .{ .key = "110101".*, .score_x10 = 77 },
    .{ .key = "110110".*, .score_x10 = 75 },
    .{ .key = "110111".*, .score_x10 = 62 },
    .{ .key = "110120".*, .score_x10 = 61 },
    .{ .key = "110121".*, .score_x10 = 53 },
    .{ .key = "110200".*, .score_x10 = 77 },
    .{ .key = "110201".*, .score_x10 = 66 },
    .{ .key = "110210".*, .score_x10 = 68 },
    .{ .key = "110211".*, .score_x10 = 59 },
    .{ .key = "110220".*, .score_x10 = 52 },
    .{ .key = "110221".*, .score_x10 = 30 },
    .{ .key = "111000".*, .score_x10 = 89 },
    .{ .key = "111001".*, .score_x10 = 78 },
    .{ .key = "111010".*, .score_x10 = 76 },
    .{ .key = "111011".*, .score_x10 = 67 },
    .{ .key = "111020".*, .score_x10 = 62 },
    .{ .key = "111021".*, .score_x10 = 58 },
    .{ .key = "111100".*, .score_x10 = 74 },
    .{ .key = "111101".*, .score_x10 = 59 },
    .{ .key = "111110".*, .score_x10 = 57 },
    .{ .key = "111111".*, .score_x10 = 57 },
    .{ .key = "111120".*, .score_x10 = 47 },
    .{ .key = "111121".*, .score_x10 = 23 },
    .{ .key = "111200".*, .score_x10 = 61 },
    .{ .key = "111201".*, .score_x10 = 52 },
    .{ .key = "111210".*, .score_x10 = 57 },
    .{ .key = "111211".*, .score_x10 = 29 },
    .{ .key = "111220".*, .score_x10 = 24 },
    .{ .key = "111221".*, .score_x10 = 16 },
    .{ .key = "112001".*, .score_x10 = 71 },
    .{ .key = "112011".*, .score_x10 = 59 },
    .{ .key = "112021".*, .score_x10 = 30 },
    .{ .key = "112101".*, .score_x10 = 58 },
    .{ .key = "112111".*, .score_x10 = 26 },
    .{ .key = "112121".*, .score_x10 = 15 },
    .{ .key = "112201".*, .score_x10 = 23 },
    .{ .key = "112211".*, .score_x10 = 13 },
    .{ .key = "112221".*, .score_x10 = 6 },
    .{ .key = "200000".*, .score_x10 = 93 },
    .{ .key = "200001".*, .score_x10 = 87 },
    .{ .key = "200010".*, .score_x10 = 86 },
    .{ .key = "200011".*, .score_x10 = 72 },
    .{ .key = "200020".*, .score_x10 = 75 },
    .{ .key = "200021".*, .score_x10 = 58 },
    .{ .key = "200100".*, .score_x10 = 86 },
    .{ .key = "200101".*, .score_x10 = 74 },
    .{ .key = "200110".*, .score_x10 = 74 },
    .{ .key = "200111".*, .score_x10 = 61 },
    .{ .key = "200120".*, .score_x10 = 56 },
    .{ .key = "200121".*, .score_x10 = 34 },
    .{ .key = "200200".*, .score_x10 = 70 },
    .{ .key = "200201".*, .score_x10 = 54 },
    .{ .key = "200210".*, .score_x10 = 52 },
    .{ .key = "200211".*, .score_x10 = 40 },
    .{ .key = "200220".*, .score_x10 = 40 },
    .{ .key = "200221".*, .score_x10 = 22 },
    .{ .key = "201000".*, .score_x10 = 85 },
    .{ .key = "201001".*, .score_x10 = 75 },
    .{ .key = "201010".*, .score_x10 = 74 },
    .{ .key = "201011".*, .score_x10 = 55 },
    .{ .key = "201020".*, .score_x10 = 62 },
    .{ .key = "201021".*, .score_x10 = 51 },
    .{ .key = "201100".*, .score_x10 = 72 },
    .{ .key = "201101".*, .score_x10 = 57 },
    .{ .key = "201110".*, .score_x10 = 55 },
    .{ .key = "201111".*, .score_x10 = 41 },
    .{ .key = "201120".*, .score_x10 = 46 },
    .{ .key = "201121".*, .score_x10 = 19 },
    .{ .key = "201200".*, .score_x10 = 53 },
    .{ .key = "201201".*, .score_x10 = 36 },
    .{ .key = "201210".*, .score_x10 = 34 },
    .{ .key = "201211".*, .score_x10 = 19 },
    .{ .key = "201220".*, .score_x10 = 19 },
    .{ .key = "201221".*, .score_x10 = 8 },
    .{ .key = "202001".*, .score_x10 = 64 },
    .{ .key = "202011".*, .score_x10 = 51 },
    .{ .key = "202021".*, .score_x10 = 20 },
    .{ .key = "202101".*, .score_x10 = 47 },
    .{ .key = "202111".*, .score_x10 = 21 },
    .{ .key = "202121".*, .score_x10 = 11 },
    .{ .key = "202201".*, .score_x10 = 24 },
    .{ .key = "202211".*, .score_x10 = 9 },
    .{ .key = "202221".*, .score_x10 = 4 },
    .{ .key = "210000".*, .score_x10 = 88 },
    .{ .key = "210001".*, .score_x10 = 75 },
    .{ .key = "210010".*, .score_x10 = 73 },
    .{ .key = "210011".*, .score_x10 = 53 },
    .{ .key = "210020".*, .score_x10 = 60 },
    .{ .key = "210021".*, .score_x10 = 50 },
    .{ .key = "210100".*, .score_x10 = 73 },
    .{ .key = "210101".*, .score_x10 = 55 },
    .{ .key = "210110".*, .score_x10 = 59 },
    .{ .key = "210111".*, .score_x10 = 40 },
    .{ .key = "210120".*, .score_x10 = 41 },
    .{ .key = "210121".*, .score_x10 = 20 },
    .{ .key = "210200".*, .score_x10 = 54 },
    .{ .key = "210201".*, .score_x10 = 43 },
    .{ .key = "210210".*, .score_x10 = 45 },
    .{ .key = "210211".*, .score_x10 = 22 },
    .{ .key = "210220".*, .score_x10 = 20 },
    .{ .key = "210221".*, .score_x10 = 11 },
    .{ .key = "211000".*, .score_x10 = 75 },
    .{ .key = "211001".*, .score_x10 = 55 },
    .{ .key = "211010".*, .score_x10 = 58 },
    .{ .key = "211011".*, .score_x10 = 45 },
    .{ .key = "211020".*, .score_x10 = 40 },
    .{ .key = "211021".*, .score_x10 = 21 },
    .{ .key = "211100".*, .score_x10 = 61 },
    .{ .key = "211101".*, .score_x10 = 51 },
    .{ .key = "211110".*, .score_x10 = 48 },
    .{ .key = "211111".*, .score_x10 = 18 },
    .{ .key = "211120".*, .score_x10 = 20 },
    .{ .key = "211121".*, .score_x10 = 9 },
    .{ .key = "211200".*, .score_x10 = 46 },
    .{ .key = "211201".*, .score_x10 = 18 },
    .{ .key = "211210".*, .score_x10 = 17 },
    .{ .key = "211211".*, .score_x10 = 7 },
    .{ .key = "211220".*, .score_x10 = 8 },
    .{ .key = "211221".*, .score_x10 = 2 },
    .{ .key = "212001".*, .score_x10 = 53 },
    .{ .key = "212011".*, .score_x10 = 24 },
    .{ .key = "212021".*, .score_x10 = 14 },
    .{ .key = "212101".*, .score_x10 = 24 },
    .{ .key = "212111".*, .score_x10 = 12 },
    .{ .key = "212121".*, .score_x10 = 5 },
    .{ .key = "212201".*, .score_x10 = 10 },
    .{ .key = "212211".*, .score_x10 = 3 },
    .{ .key = "212221".*, .score_x10 = 1 },
};

comptime {
    std.debug.assert(cvss4_lookup.len == 270);
}

fn lookupScore(macro: [6]u8) ?f64 {
    for (cvss4_lookup) |entry| {
        if (std.mem.eql(u8, &entry.key, &macro)) {
            return @as(f64, @floatFromInt(entry.score_x10)) / 10.0;
        }
    }
    return null;
}

// --- max_composed.js / max_severity.js -----------------------------------
//
// `eq5` is deliberately omitted: cvss_score.js composes an `eq5max` into
// each candidate `max_vector` but never checks a severity distance for it
// (there is no `severity_distance_E`) and `current_severity_distance_eq5`
// is hardcoded to 0 — so which `E` value a candidate carries is inert for
// scoring and every candidate combination is equivalent for our purposes.

const Eq1Cand = struct { av: u8, pr: u8, ui: u8 };
const cvss4_eq1_candidates = [3][]const Eq1Cand{
    &.{.{ .av = 'N', .pr = 'N', .ui = 'N' }},
    &.{
        .{ .av = 'A', .pr = 'N', .ui = 'N' },
        .{ .av = 'N', .pr = 'L', .ui = 'N' },
        .{ .av = 'N', .pr = 'N', .ui = 'P' },
    },
    &.{
        .{ .av = 'P', .pr = 'N', .ui = 'N' },
        .{ .av = 'A', .pr = 'L', .ui = 'P' },
    },
};

const Eq2Cand = struct { ac: u8, at: u8 };
const cvss4_eq2_candidates = [2][]const Eq2Cand{
    &.{.{ .ac = 'L', .at = 'N' }},
    &.{
        .{ .ac = 'H', .at = 'N' },
        .{ .ac = 'L', .at = 'P' },
    },
};

const Eq3Eq6Cand = struct { vc: u8, vi: u8, va: u8, cr: u8, ir: u8, ar: u8 };
/// Indexed `[eq3][eq6]`; `null` where design.md/the reference table has
/// no such combination (`eq3 == 2, eq6 == 0` cannot arise: see
/// `macroVector4`'s and `max_composed.js`'s comments).
const cvss4_eq3eq6_candidates = [3][2]?[]const Eq3Eq6Cand{
    .{
        &.{.{ .vc = 'H', .vi = 'H', .va = 'H', .cr = 'H', .ir = 'H', .ar = 'H' }},
        &.{
            .{ .vc = 'H', .vi = 'H', .va = 'L', .cr = 'M', .ir = 'M', .ar = 'H' },
            .{ .vc = 'H', .vi = 'H', .va = 'H', .cr = 'M', .ir = 'M', .ar = 'M' },
        },
    },
    .{
        &.{
            .{ .vc = 'L', .vi = 'H', .va = 'H', .cr = 'H', .ir = 'H', .ar = 'H' },
            .{ .vc = 'H', .vi = 'L', .va = 'H', .cr = 'H', .ir = 'H', .ar = 'H' },
        },
        &.{
            .{ .vc = 'L', .vi = 'H', .va = 'L', .cr = 'H', .ir = 'M', .ar = 'H' },
            .{ .vc = 'L', .vi = 'H', .va = 'H', .cr = 'H', .ir = 'M', .ar = 'M' },
            .{ .vc = 'H', .vi = 'L', .va = 'H', .cr = 'M', .ir = 'H', .ar = 'M' },
            .{ .vc = 'H', .vi = 'L', .va = 'L', .cr = 'M', .ir = 'H', .ar = 'H' },
            .{ .vc = 'L', .vi = 'L', .va = 'H', .cr = 'H', .ir = 'H', .ar = 'M' },
        },
    },
    .{
        null,
        &.{.{ .vc = 'L', .vi = 'L', .va = 'L', .cr = 'H', .ir = 'H', .ar = 'H' }},
    },
};

const Eq4Cand = struct { sc: u8, si: u8, sa: u8 };
const cvss4_eq4_candidates = [3][]const Eq4Cand{
    &.{.{ .sc = 'H', .si = 'S', .sa = 'S' }},
    &.{.{ .sc = 'H', .si = 'H', .sa = 'H' }},
    &.{.{ .sc = 'L', .si = 'L', .sa = 'L' }},
};

const cvss4_max_severity_eq1 = [3]u8{ 1, 4, 5 };
const cvss4_max_severity_eq2 = [2]u8{ 1, 2 };
const cvss4_max_severity_eq3eq6 = [3][2]?u8{ .{ 7, 6 }, .{ 8, 8 }, .{ null, 10 } };
const cvss4_max_severity_eq4 = [3]u8{ 6, 5, 4 };

// --- severity-distance level tables (cvss_score.js's *_levels) -----------

fn avLevel(c: u8) f64 {
    return switch (c) {
        'N' => 0.0,
        'A' => 0.1,
        'L' => 0.2,
        'P' => 0.3,
        else => 0.0,
    };
}
fn prLevel(c: u8) f64 {
    return switch (c) {
        'N' => 0.0,
        'L' => 0.1,
        'H' => 0.2,
        else => 0.0,
    };
}
fn uiLevel(c: u8) f64 {
    return switch (c) {
        'N' => 0.0,
        'P' => 0.1,
        'A' => 0.2,
        else => 0.0,
    };
}
fn acLevel(c: u8) f64 {
    return switch (c) {
        'L' => 0.0,
        'H' => 0.1,
        else => 0.0,
    };
}
fn atLevel(c: u8) f64 {
    return switch (c) {
        'N' => 0.0,
        'P' => 0.1,
        else => 0.0,
    };
}
fn vLevel(c: u8) f64 { // VC/VI/VA share one table
    return switch (c) {
        'H' => 0.0,
        'L' => 0.1,
        'N' => 0.2,
        else => 0.0,
    };
}
fn scLevel(c: u8) f64 { // note: no 'S' entry, matching cvss_score.js exactly
    return switch (c) {
        'H' => 0.1,
        'L' => 0.2,
        'N' => 0.3,
        else => 0.0,
    };
}
fn siSaLevel(c: u8) f64 { // SI/SA share one table, and it does include 'S'
    return switch (c) {
        'S' => 0.0,
        'H' => 0.1,
        'L' => 0.2,
        'N' => 0.3,
        else => 0.0,
    };
}
fn crIrArLevel(c: u8) f64 { // CR/IR/AR share one table
    return switch (c) {
        'H' => 0.0,
        'M' => 0.1,
        'L' => 0.2,
        else => 0.0,
    };
}

const Distances14 = struct {
    av: f64,
    pr: f64,
    ui: f64,
    ac: f64,
    at: f64,
    vc: f64,
    vi: f64,
    va: f64,
    sc: f64,
    si: f64,
    sa: f64,
    cr: f64,
    ir: f64,
    ar: f64,

    fn allNonNegative(self: Distances14) bool {
        return self.av >= 0 and self.pr >= 0 and self.ui >= 0 and
            self.ac >= 0 and self.at >= 0 and
            self.vc >= 0 and self.vi >= 0 and self.va >= 0 and
            self.sc >= 0 and self.si >= 0 and self.sa >= 0 and
            self.cr >= 0 and self.ir >= 0 and self.ar >= 0;
    }
};

fn score4(mx: Metrics4) f64 {
    // Exception for no impact on the system (cvss_score.js's shortcut).
    if (mVC(mx) == 'N' and mVI(mx) == 'N' and mVA(mx) == 'N' and
        mSC(mx) == 'N' and mSI(mx) == 'N' and mSA(mx) == 'N')
    {
        return 0.0;
    }

    const av = mAV(mx);
    const pr = mPR(mx);
    const ui = mUI(mx);
    const ac = mAC(mx);
    const at = mAT(mx);
    const vc = mVC(mx);
    const vi = mVI(mx);
    const va = mVA(mx);
    const sc = mSC(mx);
    const si = mSI(mx);
    const sa = mSA(mx);
    const cr = mCR(mx);
    const ir = mIR(mx);
    const ar = mAR(mx);

    const macro = macroVector4(mx);
    const eq1: usize = macro[0] - '0';
    const eq2: usize = macro[1] - '0';
    const eq3: usize = macro[2] - '0';
    const eq4: usize = macro[3] - '0';
    const eq5: usize = macro[4] - '0';
    const eq6: usize = macro[5] - '0';

    const value = lookupScore(macro) orelse return 0.0; // should always exist for a legitimate macrovector

    // 1a. Next-lower MacroVector per EQ (design.md's port of
    // cvss_score.js's branching for the linked eq3/eq6 pair).
    const score_eq1_next = lookupScore(withDigit(macro, 0, @intCast(eq1 + 1)));
    const score_eq2_next = lookupScore(withDigit(macro, 1, @intCast(eq2 + 1)));
    const score_eq4_next = lookupScore(withDigit(macro, 3, @intCast(eq4 + 1)));
    const score_eq5_next = lookupScore(withDigit(macro, 4, @intCast(eq5 + 1)));

    const score_eq3eq6_next: ?f64 = blk: {
        if (eq3 == 1 and eq6 == 1) {
            break :blk lookupScore(withDigit(macro, 2, @intCast(eq3 + 1)));
        } else if (eq3 == 0 and eq6 == 1) {
            break :blk lookupScore(withDigit(macro, 2, @intCast(eq3 + 1)));
        } else if (eq3 == 1 and eq6 == 0) {
            break :blk lookupScore(withDigit(macro, 5, @intCast(eq6 + 1)));
        } else if (eq3 == 0 and eq6 == 0) {
            const left = lookupScore(withDigit(macro, 5, @intCast(eq6 + 1)));
            const right = lookupScore(withDigit(macro, 2, @intCast(eq3 + 1)));
            if (left != null and right != null) {
                break :blk @max(left.?, right.?);
            } else if (left != null) {
                break :blk left;
            } else {
                break :blk right;
            }
        } else {
            // eq3 == 2, eq6 == 1 (the only remaining combination): both
            // steps would go out of range ("21 --> 32", does not exist).
            break :blk null;
        }
    };

    // 1b. Severity distance from the highest-severity vector sharing this
    // MacroVector: search the composed candidates for the first one that
    // is dominated by (or equal to) the to-be-scored vector on every one
    // of the 14 metrics that matter for distance (design.md's port of
    // cvss_score.js's `max_vectors` loop; the `eq5` dimension is dropped,
    // see the comment above `Eq1Cand`).
    const eq1_cands = cvss4_eq1_candidates[eq1];
    const eq2_cands = cvss4_eq2_candidates[eq2];
    const eq3eq6_cands = cvss4_eq3eq6_candidates[eq3][eq6] orelse &[_]Eq3Eq6Cand{};
    const eq4_cands = cvss4_eq4_candidates[eq4];

    var dist = Distances14{ .av = 0, .pr = 0, .ui = 0, .ac = 0, .at = 0, .vc = 0, .vi = 0, .va = 0, .sc = 0, .si = 0, .sa = 0, .cr = 0, .ir = 0, .ar = 0 };
    search: for (eq1_cands) |c1| {
        for (eq2_cands) |c2| {
            for (eq3eq6_cands) |c36| {
                for (eq4_cands) |c4| {
                    const candidate = Distances14{
                        .av = avLevel(av) - avLevel(c1.av),
                        .pr = prLevel(pr) - prLevel(c1.pr),
                        .ui = uiLevel(ui) - uiLevel(c1.ui),
                        .ac = acLevel(ac) - acLevel(c2.ac),
                        .at = atLevel(at) - atLevel(c2.at),
                        .vc = vLevel(vc) - vLevel(c36.vc),
                        .vi = vLevel(vi) - vLevel(c36.vi),
                        .va = vLevel(va) - vLevel(c36.va),
                        .sc = scLevel(sc) - scLevel(c4.sc),
                        .si = siSaLevel(si) - siSaLevel(c4.si),
                        .sa = siSaLevel(sa) - siSaLevel(c4.sa),
                        .cr = crIrArLevel(cr) - crIrArLevel(c36.cr),
                        .ir = crIrArLevel(ir) - crIrArLevel(c36.ir),
                        .ar = crIrArLevel(ar) - crIrArLevel(c36.ar),
                    };
                    if (candidate.allNonNegative()) {
                        dist = candidate;
                        break :search;
                    }
                }
            }
        }
    }

    const current_eq1 = dist.av + dist.pr + dist.ui;
    const current_eq2 = dist.ac + dist.at;
    const current_eq3eq6 = dist.vc + dist.vi + dist.va + dist.cr + dist.ir + dist.ar;
    const current_eq4 = dist.sc + dist.si + dist.sa;

    const step = 0.1;
    const max_sev_eq1 = @as(f64, @floatFromInt(cvss4_max_severity_eq1[eq1])) * step;
    const max_sev_eq2 = @as(f64, @floatFromInt(cvss4_max_severity_eq2[eq2])) * step;
    const max_sev_eq3eq6_raw = cvss4_max_severity_eq3eq6[eq3][eq6];
    const max_sev_eq4 = @as(f64, @floatFromInt(cvss4_max_severity_eq4[eq4])) * step;

    var n_existing_lower: u32 = 0;
    var normalized_sum: f64 = 0;

    if (score_eq1_next) |s| {
        n_existing_lower += 1;
        normalized_sum += (value - s) * (current_eq1 / max_sev_eq1);
    }
    if (score_eq2_next) |s| {
        n_existing_lower += 1;
        normalized_sum += (value - s) * (current_eq2 / max_sev_eq2);
    }
    if (score_eq3eq6_next) |s| {
        n_existing_lower += 1;
        if (max_sev_eq3eq6_raw) |raw| {
            const max_sev_eq3eq6 = @as(f64, @floatFromInt(raw)) * step;
            normalized_sum += (value - s) * (current_eq3eq6 / max_sev_eq3eq6);
        }
    }
    if (score_eq4_next) |s| {
        n_existing_lower += 1;
        normalized_sum += (value - s) * (current_eq4 / max_sev_eq4);
    }
    if (score_eq5_next) |_| {
        // percent_to_next_eq5_severity is always 0 in cvss_score.js:
        // eq5/E has no severity-distance metric, so it only ever
        // contributes to the denominator, never the numerator.
        n_existing_lower += 1;
    }

    const mean_distance: f64 = if (n_existing_lower == 0) 0.0 else normalized_sum / @as(f64, @floatFromInt(n_existing_lower));

    var result = value - mean_distance;
    if (result < 0.0) result = 0.0;
    if (result > 10.0) result = 10.0;
    return @round(result * 10.0) / 10.0;
}

pub fn baseScoreV4(vector: []const u8) Error!f64 {
    const mx = try parse4(vector);
    return score4(mx);
}

// --- tests -----------------------------------------------------------

const testing = std.testing;

test "detectVersion" {
    try testing.expectEqual(Version.v3, try detectVersion("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"));
    try testing.expectEqual(Version.v3, try detectVersion("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"));
    try testing.expectEqual(Version.v4, try detectVersion("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"));
    try testing.expectError(error.InvalidVector, detectVersion("not a vector"));
    try testing.expectError(error.UnsupportedVersion, detectVersion("CVSS:2.0/AV:N"));
}

test "CVSS 3.1: no impact scores 0.0" {
    const s = try baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N");
    try testing.expectApproxEqAbs(@as(f64, 0.0), s, 0.0001);
}

test "CVSS 3.1: Heartbleed (CVE-2014-0160) scores 7.5" {
    const s = try baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    try testing.expectApproxEqAbs(@as(f64, 7.5), s, 0.0001);
    try testing.expectEqual(@as(u16, 75), scoreX10(s));
    try testing.expectEqual(format.SeverityClass.high, severityClass(s));
}

test "CVSS 3.0 and 3.1 share the Base Score formula" {
    const s31 = try baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    const s30 = try baseScoreV3("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    try testing.expectEqual(s31, s30);
}

test "CVSS 3.1: Log4Shell (CVE-2021-44228) scores 10.0" {
    const s = try baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H");
    try testing.expectApproxEqAbs(@as(f64, 10.0), s, 0.0001);
    try testing.expectEqual(format.SeverityClass.critical, severityClass(s));
}

test "CVSS 3.1: canonical reflected-XSS vector scores 6.1 (Scope Changed + Roundup ceiling)" {
    const s = try baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N");
    try testing.expectApproxEqAbs(@as(f64, 6.1), s, 0.0001);
    try testing.expectEqual(format.SeverityClass.medium, severityClass(s));
}

test "CVSS 3.1: baseScore() dispatches on the CVSS: prefix" {
    const s = try baseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N");
    try testing.expectApproxEqAbs(@as(f64, 7.5), s, 0.0001);
}

test "CVSS 3.1: missing a required metric is InvalidVector" {
    try testing.expectError(error.InvalidVector, baseScoreV3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N"));
}

test "CVSS 4.0: no impact on the system scores 0.0 regardless of exploitability" {
    const s = try baseScoreV4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N");
    try testing.expectApproxEqAbs(@as(f64, 0.0), s, 0.0001);
    try testing.expectEqual(format.SeverityClass.unknown, severityClass(s));
}

test "CVSS 4.0: the MacroVector-000100 max representative scores exactly the table's 10.0" {
    // eq1=0 (AV:N/PR:N/UI:N), eq2=0 (AC:L/AT:N), eq3=0&eq6=0
    // (VC:H/VI:H/VA:H with CR/IR/AR defaulting to H), eq4=1 (SC:H/SI:H/
    // SA:H), eq5=0 (E defaults to A) -- macrovector "000100", table
    // score 10.0, and this vector *is* that MacroVector's highest-
    // severity representative, so the interpolation distance is exactly
    // zero and the result equals the table value exactly.
    const s = try baseScoreV4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H");
    try testing.expectApproxEqAbs(@as(f64, 10.0), s, 0.0001);
    try testing.expectEqual(@as(u16, 100), scoreX10(s));
    try testing.expectEqual(format.SeverityClass.critical, severityClass(s));
}

test "CVSS 4.0: the MacroVector-212221 max representative scores exactly the table's 0.1" {
    // eq1=2 (AV:P/PR:N/UI:N), eq2=1 (AC:H/AT:N), eq3=2&eq6=1
    // (VC:L/VI:L/VA:L, CR/IR/AR:H), eq4=2 (SC:L/SI:L/SA:L), eq5=2 (E:U)
    // -- macrovector "212221", table score 0.1, again the exact
    // representative so the interpolation distance is zero.
    const s = try baseScoreV4("CVSS:4.0/AV:P/AC:H/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L/E:U/CR:H/IR:H/AR:H");
    try testing.expectApproxEqAbs(@as(f64, 0.1), s, 0.0001);
    try testing.expectEqual(@as(u16, 1), scoreX10(s));
    try testing.expectEqual(format.SeverityClass.low, severityClass(s));
}

test "CVSS 4.0: baseScore() dispatches on the CVSS: prefix" {
    const s = try baseScore("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H");
    try testing.expectApproxEqAbs(@as(f64, 10.0), s, 0.0001);
}

test "CVSS 4.0: an invalid metric letter is InvalidVector, not a silent zero" {
    try testing.expectError(error.InvalidVector, baseScoreV4("CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"));
}

test "CVSS 4.0: a missing required base metric is InvalidVector" {
    try testing.expectError(error.InvalidVector, baseScoreV4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"));
}

test "scoreX10 clamps and rounds" {
    try testing.expectEqual(@as(u16, 100), scoreX10(10.0));
    try testing.expectEqual(@as(u16, 0), scoreX10(0.0));
    try testing.expectEqual(@as(u16, 75), scoreX10(7.5));
    try testing.expectEqual(@as(u16, 100), scoreX10(11.0)); // clamped
    try testing.expectEqual(@as(u16, 0), scoreX10(-1.0)); // clamped
}
