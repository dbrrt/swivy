//! Maps trivy-db's own bucket shapes (`bolt.zig`'s `(bucket_path, key,
//! value)` triples) into `partition.zig`'s `Record`/`Row`/`ExactVersion`
//! shape, so a database built (in whole or part) from trivy-db flows into
//! the exact same `shard_writer.zig` pack-file path OSV.dev already uses
//! (spec 013 FR-004/FR-005, data-model.md).
//!
//! This file owns only the *parsing* (JSON value -> typed record) and
//! *mapping* (typed record -> `partition.Record`) steps (tasks T008,
//! T010-T012); driving `bolt.zig`'s cursor over every real top-level
//! bucket and every package's nested bucket (T013/T014) is a later task's
//! job and is not implemented here.

const std = @import("std");
const partition = @import("../partition.zig");
const format = @import("../format.zig");
const names_mod = @import("../names.zig");
const scheme_mod = @import("../version/scheme.zig");

// ---------------------------------------------------------------------
// data-model.md: typed records
// ---------------------------------------------------------------------

pub const CvssEntry = struct {
    vendor: []const u8,
    v2_vector: ?[]const u8 = null,
    v2_score: ?f32 = null,
    v3_vector: ?[]const u8 = null,
    v3_score: ?f32 = null,
};

/// The `vulnerability` bucket's shared advisory metadata (data-model.md).
pub const SharedAdvisory = struct {
    id: []const u8,
    title: ?[]const u8 = null,
    description: ?[]const u8 = null,
    severity: ?[]const u8 = null,
    cvss: []const CvssEntry = &.{},
    references: []const []const u8 = &.{},
};

/// The `data-source` bucket's per-top-level-bucket attribution
/// (data-model.md).
pub const DataSourceEntry = struct {
    bucket_name: []const u8,
    source_id: []const u8,
    source_name: []const u8,
    url: ?[]const u8 = null,
};

/// One entry inside an OS-distro nested package bucket. `fixed_version`
/// is already normalised at parse time: the wolfi `"0"` sentinel (spec.md's
/// edge case) becomes `null` here, indistinguishable from an ordinary
/// "no known fix" record from this point on — the normalisation belongs
/// at parse time, not in `bolt.zig` (which passes `"0"` through
/// uninterpreted, per its own tests) and not at map time (every caller of
/// `OsAdvisoryRecord` should already see the normalised value).
pub const OsAdvisoryRecord = struct {
    package: []const u8,
    advisory_id: []const u8,
    fixed_version: ?[]const u8 = null,
    severity_num: ?u8 = null,
};

/// One entry inside a language-ecosystem nested package bucket.
pub const EcosystemAdvisoryRecord = struct {
    package: []const u8,
    advisory_id: []const u8,
    vendor_ids: []const []const u8 = &.{},
    vulnerable_versions: []const []const u8 = &.{},
};

// ---------------------------------------------------------------------
// JSON value shapes (matching partition.zig's `parseFromSliceLeaky` +
// `ignore_unknown_fields` idiom -- a field this reader doesn't declare,
// e.g. `VendorSeverity`, is simply skipped rather than causing a parse
// error)
// ---------------------------------------------------------------------

const RawCvssEntry = struct {
    V2Vector: ?[]const u8 = null,
    V2Score: ?f32 = null,
    V3Vector: ?[]const u8 = null,
    V3Score: ?f32 = null,
};

const RawVulnerability = struct {
    Title: ?[]const u8 = null,
    Description: ?[]const u8 = null,
    Severity: ?[]const u8 = null,
    CVSS: std.json.ArrayHashMap(RawCvssEntry) = .{},
    References: []const []const u8 = &.{},
};

const RawDataSource = struct {
    ID: []const u8 = "",
    Name: []const u8 = "",
    URL: ?[]const u8 = null,
};

const RawOsAdvisory = struct {
    FixedVersion: ?[]const u8 = null,
    Severity: ?u8 = null,
};

const RawEcosystemAdvisory = struct {
    VendorIDs: []const []const u8 = &.{},
    VulnerableVersions: []const []const u8 = &.{},
};

/// Parses a `vulnerability` bucket value (`id` is the bucket key, not part
/// of the JSON). `gpa` should be a per-advisory scratch arena (matching
/// `partition.zig`'s `forEachRecord` idiom) — every string this returns is
/// either borrowed from `json_bytes` or allocated from `gpa`.
pub fn parseSharedAdvisory(gpa: std.mem.Allocator, id: []const u8, json_bytes: []const u8) !SharedAdvisory {
    const raw = try std.json.parseFromSliceLeaky(RawVulnerability, gpa, json_bytes, .{
        .ignore_unknown_fields = true,
    });

    const entries = try gpa.alloc(CvssEntry, raw.CVSS.map.count());
    var it = raw.CVSS.map.iterator();
    var i: usize = 0;
    while (it.next()) |kv| : (i += 1) {
        entries[i] = .{
            .vendor = kv.key_ptr.*,
            .v2_vector = kv.value_ptr.V2Vector,
            .v2_score = kv.value_ptr.V2Score,
            .v3_vector = kv.value_ptr.V3Vector,
            .v3_score = kv.value_ptr.V3Score,
        };
    }

    return .{
        .id = id,
        .title = raw.Title,
        .description = raw.Description,
        .severity = raw.Severity,
        .cvss = entries,
        .references = raw.References,
    };
}

/// Parses a `data-source` bucket value. `bucket_name` is the key it
/// describes. Both `bucket_name` and `json_bytes` are `bolt.Cursor`
/// entries, which alias the read-only `trivy.db` mmap directly rather than
/// copying (`bolt.zig`'s own doc comment: `leafElemAt`/`branchElemAt`
/// "never copy") -- but `DataSourceEntry` is carried in `IngestResult.
/// data_sources` well past this bucket's own task returning, at which
/// point `bolt.BoltDb.close` has already unmapped the file
/// (`trivyDbEcoTaskFallible`'s `defer bolt_db.close()`), so every string
/// here must be a `gpa`-owned copy, never an mmap alias: `bucket_name` is
/// explicitly duped, and `.allocate = .alloc_always` forces the JSON
/// parser to copy every string field instead of its default
/// `.alloc_if_needed` shortcut (which returns an unescaped string
/// verbatim as a slice straight into `json_bytes` -- exactly the mmap
/// alias this function must not produce).
pub fn parseDataSourceEntry(gpa: std.mem.Allocator, bucket_name: []const u8, json_bytes: []const u8) !DataSourceEntry {
    const raw = try std.json.parseFromSliceLeaky(RawDataSource, gpa, json_bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    return .{
        .bucket_name = try gpa.dupe(u8, bucket_name),
        .source_id = raw.ID,
        .source_name = raw.Name,
        .url = raw.URL,
    };
}

/// Parses one OS-distro nested-package-bucket record. Normalises wolfi's
/// `"FixedVersion":"0"` sentinel to `null` (spec.md's edge case: treated
/// as "no known fix", equivalent to omitting `FixedVersion`).
pub fn parseOsAdvisoryRecord(
    gpa: std.mem.Allocator,
    package: []const u8,
    advisory_id: []const u8,
    json_bytes: []const u8,
) !OsAdvisoryRecord {
    const raw = try std.json.parseFromSliceLeaky(RawOsAdvisory, gpa, json_bytes, .{
        .ignore_unknown_fields = true,
    });
    const fixed = if (raw.FixedVersion) |fv| (if (std.mem.eql(u8, fv, "0")) null else fv) else null;
    return .{
        .package = package,
        .advisory_id = advisory_id,
        .fixed_version = fixed,
        .severity_num = raw.Severity,
    };
}

/// Parses one language-ecosystem nested-package-bucket record.
pub fn parseEcosystemAdvisoryRecord(
    gpa: std.mem.Allocator,
    package: []const u8,
    advisory_id: []const u8,
    json_bytes: []const u8,
) !EcosystemAdvisoryRecord {
    const raw = try std.json.parseFromSliceLeaky(RawEcosystemAdvisory, gpa, json_bytes, .{
        .ignore_unknown_fields = true,
    });
    return .{
        .package = package,
        .advisory_id = advisory_id,
        .vendor_ids = raw.VendorIDs,
        .vulnerable_versions = raw.VulnerableVersions,
    };
}

// ---------------------------------------------------------------------
// Top-level bucket name -> base ecosystem (nativeSchemeForBase's own
// family names)
// ---------------------------------------------------------------------

/// `bucket_name` minus a trailing version-looking token (all digits and
/// `.`), e.g. `"debian 12"` -> `("debian", "12")`, `"wolfi"` ->
/// `("wolfi", null)`. This is trivy-db's own convention (spec.md: "e.g.
/// `debian 12`, `ubuntu 22.04`"), distinct from OSV's `Eco:Version`
/// strings, so this reader derives the split itself rather than reusing
/// `partition.zig`'s `baseEcoOf` (which only splits an *already*
/// `Eco:Version`-shaped string on `:`).
fn splitTrailingVersion(bucket_name: []const u8) struct { base_raw: []const u8, version: ?[]const u8 } {
    const last_space = std.mem.lastIndexOfScalar(u8, bucket_name, ' ') orelse
        return .{ .base_raw = bucket_name, .version = null };
    const candidate = bucket_name[last_space + 1 ..];
    if (candidate.len == 0) return .{ .base_raw = bucket_name, .version = null };
    for (candidate) |c| {
        if (!(std.ascii.isDigit(c) or c == '.')) return .{ .base_raw = bucket_name, .version = null };
    }
    return .{ .base_raw = bucket_name[0..last_space], .version = candidate };
}

/// Known aliases for the base-ecosystem families `nativeSchemeForBase`
/// (partition.zig) already resolves, keyed by the lowercased prefix
/// trivy-db's own top-level bucket names use. Not exhaustive over every
/// real trivy-db bucket name (~100+, including third-party rebuild
/// prefixes like `"rapidfort ubuntu 22.04"`/`"root.io alpine
/// 3.20"`/`"seal Red Hat 9"`, which a real driver (T013/T014) would need
/// to strip before this lookup) — scoped to what this wave's tests
/// exercise plus every OS family spec.md names, so an unrecognised bucket
/// counts as `unresolvable_ecosystems` (counted, not silently mis-mapped)
/// rather than guessed at.
const base_eco_aliases = [_]struct { alias: []const u8, canon: []const u8 }{
    .{ .alias = "debian", .canon = "Debian" },
    .{ .alias = "ubuntu", .canon = "Ubuntu" },
    .{ .alias = "alpine", .canon = "Alpine" },
    .{ .alias = "wolfi", .canon = "Wolfi" },
    .{ .alias = "chainguard", .canon = "Chainguard" },
    .{ .alias = "red hat", .canon = "Red Hat" },
    .{ .alias = "centos", .canon = "CentOS" },
    .{ .alias = "fedora", .canon = "Fedora" },
    .{ .alias = "rocky", .canon = "Rocky Linux" },
    .{ .alias = "rocky linux", .canon = "Rocky Linux" },
    .{ .alias = "almalinux", .canon = "AlmaLinux" },
    .{ .alias = "amazon linux", .canon = "Amazon Linux" },
    .{ .alias = "opensuse", .canon = "openSUSE" },
    .{ .alias = "suse linux enterprise", .canon = "SUSE" },
    .{ .alias = "suse", .canon = "SUSE" },
    .{ .alias = "mageia", .canon = "Mageia" },
    .{ .alias = "photon os", .canon = "Photon OS" },
};

const BucketEco = struct {
    /// The canonical base ecosystem string `nativeSchemeForBase` resolves
    /// (`null` when the bucket name's prefix isn't one of the known
    /// aliases above).
    base: ?[]const u8,
    /// `"Debian:12"`-shaped exact ecosystem string (matching
    /// `partition.zig`'s `Record.eco_string` convention) when a version
    /// suffix was present, else just the base name (`"Wolfi"`).
    eco_string: []const u8,
};

/// Resolves an OS-distro top-level bucket name to its base ecosystem and
/// an OSV-convention `eco_string`. Allocates `eco_string` from `gpa` only
/// when a version suffix needs joining in; otherwise returns the known
/// canonical string directly (no allocation).
fn bucketEco(gpa: std.mem.Allocator, bucket_name: []const u8) !BucketEco {
    const split = splitTrailingVersion(bucket_name);
    var canon: ?[]const u8 = null;
    for (base_eco_aliases) |a| {
        if (std.ascii.eqlIgnoreCase(a.alias, split.base_raw)) {
            canon = a.canon;
            break;
        }
    }
    const base = canon orelse return .{ .base = null, .eco_string = bucket_name };
    if (split.version) |v| {
        return .{ .base = base, .eco_string = try std.fmt.allocPrint(gpa, "{s}:{s}", .{ base, v }) };
    }
    return .{ .base = base, .eco_string = base };
}

// ---------------------------------------------------------------------
// CVSS/severity precedence (data-model.md: reuse `pickCvssCore`)
// ---------------------------------------------------------------------

/// Picks which vendor's CVSS v3 vector to feed into `pickCvssCore` when
/// `SharedAdvisory.cvss` has more than one vendor (trivy-db's own `CVSS`
/// map is per-vendor, unlike OSV's single `severity[]` list): prefer
/// `"nvd"` (the vendor Trivy itself prioritises for its own CLI output),
/// falling back to the first vendor entry that has a V3 vector at all.
/// Documented choice, not an arbitrary one — see data-model.md's "a real,
/// defensible priority" requirement.
fn pickVendorV3Vector(entries: []const CvssEntry) ?[]const u8 {
    for (entries) |e| {
        if (std.mem.eql(u8, e.vendor, "nvd") and e.v3_vector != null) return e.v3_vector;
    }
    for (entries) |e| {
        if (e.v3_vector != null) return e.v3_vector;
    }
    return null;
}

/// `severity_num`'s ordinal happens to line up with `format.SeverityClass`
/// (trivy-db's own `dbTypes.Severity` int: `UNKNOWN=0, LOW=1, MEDIUM=2,
/// HIGH=3, CRITICAL=4`, the exact same order `format.SeverityClass`
/// already uses) — this is trivy-db's on-disk convention, not a
/// coincidence this reader invented, so a direct enum cast is correct
/// here rather than a second string-keyed table.
fn severityClassFromNum(n: u8) format.SeverityClass {
    return std.enums.fromInt(format.SeverityClass, n) orelse .unknown;
}

/// The source-agnostic precedence entry point for trivy-db records:
/// `shared` (the joined `vulnerability` bucket entry, when present) wins,
/// via `pickCvssCore` exactly as OSV.dev's own `severity`/`CVSS` fields do;
/// when no `vulnerability` bucket entry exists at all (spec.md's edge
/// case: "an advisory ID present in a distro bucket but absent from
/// `vulnerability` still ingests"), the distro record's own numeric
/// `Severity` (when present) is the only signal available.
fn pickCvssInfo(shared: ?SharedAdvisory, own_severity_num: ?u8) partition.CvssInfo {
    if (shared) |s| {
        return partition.pickCvssCore(s.severity, pickVendorV3Vector(s.cvss), null);
    }
    if (own_severity_num) |n| {
        return .{ .class = severityClassFromNum(n), .source = .database_specific };
    }
    return .{};
}

fn subBucketOf(name_hash: u64) u16 {
    return @intCast(name_hash >> (64 - format.sub_bucket_bits));
}

// ---------------------------------------------------------------------
// OsAdvisoryRecord -> partition.Record
// ---------------------------------------------------------------------

/// Maps one `OsAdvisoryRecord` (already joined with its `SharedAdvisory`
/// by the caller, when the vulnerability bucket had one) to the same
/// `partition.Record` shape OSV.dev's `partitionAdvisory` produces for a
/// single fixed version. `null` when the bucket name's ecosystem doesn't
/// resolve to a known scheme (`stats.unresolvable_ecosystems` counts
/// this, per FR-004's "counted, not dropped silently" requirement) —
/// there is no `.none`-scheme row to emit, matching `partitionAdvisory`'s
/// own `if (scheme == .none) continue;` for `ECOSYSTEM`-typed OSV ranges.
///
/// A record's single row is `.fixed` (`hi_raw` = the encoded fixed
/// version) when `rec.fixed_version` is set, or `.open` (unbounded both
/// ends — "affected, no known fix") otherwise, covering both edge cases
/// spec.md documents: a `Severity`-only record (no `FixedVersion`) still
/// produces exactly this `.open` row, carrying only the severity signal;
/// the wolfi `"0"` sentinel was already normalised to `null` by
/// `parseOsAdvisoryRecord`, so it takes the same `.open` path as an
/// ordinary unfixed record.
pub fn mapOsAdvisoryToRecord(
    gpa: std.mem.Allocator,
    top_level_bucket_name: []const u8,
    rec: OsAdvisoryRecord,
    shared: ?SharedAdvisory,
    stats: *partition.Stats,
) !?partition.Record {
    const eco = try bucketEco(gpa, top_level_bucket_name);
    const base = eco.base orelse {
        stats.unresolvable_ecosystems += 1;
        return null;
    };
    const scheme = partition.nativeSchemeForBase(base);
    if (scheme == .none) {
        stats.unresolvable_ecosystems += 1;
        return null;
    }

    var name_buf: [names_mod.max_name_len]u8 = undefined;
    const normalised = names_mod.normalise(base, rec.package, &name_buf) catch return null;
    const name = try gpa.dupe(u8, normalised);
    const h = std.hash.XxHash3.hash(format.hash_seed, name);

    var row: partition.Row = .{ .kind = .open, .scheme = scheme };
    if (rec.fixed_version) |fv| {
        const key = scheme_mod.encode(gpa, scheme, fv) catch null;
        if (key == null) stats.raw_fallback_rows += 1;
        row = .{
            .kind = .fixed,
            .scheme = scheme,
            .hi_raw = try gpa.dupe(u8, fv),
            .hi_key = key,
            .hi_is_raw_fallback = key == null,
        };
    }
    const rows = try gpa.alloc(partition.Row, 1);
    rows[0] = row;

    const cvss_info = pickCvssInfo(shared, rec.severity_num);
    const advisory_id = try gpa.dupe(u8, rec.advisory_id);

    return partition.Record{
        .name_hash = h,
        .sub_bucket = subBucketOf(h),
        .eco_string = try gpa.dupe(u8, eco.eco_string),
        .base_eco = try gpa.dupe(u8, base),
        .name = name,
        .advisory_id = advisory_id,
        .aliases = &.{},
        .modified = "",
        .published_unix = 0,
        .summary = if (shared) |s| (if (s.title) |t| try gpa.dupe(u8, t) else null) else null,
        .cvss_vector = if (cvss_info.vector) |v| try gpa.dupe(u8, v) else null,
        .severity_class = cvss_info.class,
        .severity_source = cvss_info.source,
        .cvss_x10 = cvss_info.x10,
        .rows = rows,
    };
}

// ---------------------------------------------------------------------
// EcosystemAdvisoryRecord -> partition.Record
// ---------------------------------------------------------------------

/// One parsed `VulnerableVersions` clause-pair: at most one lower bound
/// (from a `>=`/`>` clause) and one upper bound (from a `<=`/`<` clause),
/// `hi_inclusive` telling `rangeStringToEvents` which `partition.OsvEvent`
/// field the upper bound becomes.
const ParsedRange = struct {
    lo: ?[]const u8 = null,
    hi: ?[]const u8 = null,
    hi_inclusive: bool = false,
};

/// Parses one `VulnerableVersions` range string's comma-separated clauses
/// (`">=1.0.0, <2.0.0"`) into a `ParsedRange`. `null` — never an error —
/// for anything this wave's parser doesn't confidently recognise (a
/// second clause for the same bound, an unrecognised operator, `||`
/// alternation, a wildcard, ...): the caller raw-falls-back such a string
/// exactly as `partition.zig` already does for a version its scheme
/// encoder rejects (counted in `Stats.raw_fallback_rows`, never dropped
/// silently, per spec.md's Edge Cases).
fn parseVulnerableVersionRange(s: []const u8) ?ParsedRange {
    var out: ParsedRange = .{};
    var it = std.mem.splitScalar(u8, s, ',');
    var clauses: usize = 0;
    while (it.next()) |part_raw| {
        clauses += 1;
        const part = std.mem.trim(u8, part_raw, " \t");
        if (part.len == 0) return null;
        if (std.mem.startsWith(u8, part, ">=")) {
            if (out.lo != null) return null;
            out.lo = std.mem.trim(u8, part[2..], " \t");
        } else if (std.mem.startsWith(u8, part, "<=")) {
            if (out.hi != null) return null;
            out.hi = std.mem.trim(u8, part[2..], " \t");
            out.hi_inclusive = true;
        } else if (std.mem.startsWith(u8, part, "<")) {
            if (out.hi != null) return null;
            out.hi = std.mem.trim(u8, part[1..], " \t");
            out.hi_inclusive = false;
        } else {
            // `>` (exclusive lower bound), bare `=`/exact versions, and
            // anything else this wave doesn't confidently encode as a
            // clean introduced/fixed pair: raw-fallback rather than guess.
            return null;
        }
        if (out.lo != null and out.lo.?.len == 0) return null;
        if (out.hi != null and out.hi.?.len == 0) return null;
    }
    if (out.lo == null and out.hi == null) return null;
    return out;
}

/// Maps one `EcosystemAdvisoryRecord` to a `partition.Record`, flattening
/// `vulnerable_versions` through `partition.sweepRange` per range string
/// (each `VulnerableVersions` entry is a fully self-contained alternative,
/// so this calls `sweepRange` once per string rather than pooling every
/// string's events into one pending stack, which could mispair an
/// unrelated pair of strings' bounds). A string `parseVulnerableVersionRange`
/// can't confidently parse is instead added to the exact-list membership
/// (`ExactVersion{ .raw = s, .key = null }`), the same raw-fallback shape
/// `partitionAdvisory` already uses for an OSV `versions[]` entry its
/// scheme encoder rejects — counted in `stats.raw_fallback_rows`, never
/// dropped.
pub fn mapEcosystemAdvisoryToRecord(
    gpa: std.mem.Allocator,
    ecosystem_bucket_name: []const u8,
    rec: EcosystemAdvisoryRecord,
    shared: ?SharedAdvisory,
    stats: *partition.Stats,
) !?partition.Record {
    const base = baseEcoOfEcosystemBucket(ecosystem_bucket_name);
    const scheme = partition.nativeSchemeForBase(base);
    if (scheme == .none) {
        stats.unresolvable_ecosystems += 1;
        return null;
    }

    var name_buf: [names_mod.max_name_len]u8 = undefined;
    const normalised = names_mod.normalise(base, rec.package, &name_buf) catch return null;
    const name = try gpa.dupe(u8, normalised);
    const h = std.hash.XxHash3.hash(format.hash_seed, name);

    var rows: std.ArrayList(partition.Row) = .empty;
    var exact_list: std.ArrayList(partition.ExactVersion) = .empty;

    for (rec.vulnerable_versions) |vv| {
        if (parseVulnerableVersionRange(vv)) |parsed| {
            var events: std.ArrayList(partition.OsvEvent) = .empty;
            if (parsed.lo) |lo| try events.append(gpa, .{ .introduced = lo });
            if (parsed.hi) |hi| {
                if (parsed.hi_inclusive)
                    try events.append(gpa, .{ .last_affected = hi })
                else
                    try events.append(gpa, .{ .fixed = hi });
            }
            try partition.sweepRange(gpa, gpa, scheme, events.items, &rows, stats);
        } else {
            const key = scheme_mod.encode(gpa, scheme, vv) catch null;
            if (key == null) stats.raw_fallback_rows += 1;
            try exact_list.append(gpa, .{ .raw = try gpa.dupe(u8, vv), .key = key });
        }
    }
    if (exact_list.items.len > 0) {
        try rows.append(gpa, .{ .kind = .exact_list, .scheme = scheme, .exact_versions = try exact_list.toOwnedSlice(gpa) });
    }
    if (rows.items.len == 0) return null;

    const cvss_info = pickCvssInfo(shared, null);

    return partition.Record{
        .name_hash = h,
        .sub_bucket = subBucketOf(h),
        .eco_string = try gpa.dupe(u8, base),
        .base_eco = try gpa.dupe(u8, base),
        .name = name,
        .advisory_id = try gpa.dupe(u8, rec.advisory_id),
        .aliases = try dupeStringSlice(gpa, rec.vendor_ids),
        .modified = "",
        .published_unix = 0,
        .summary = if (shared) |s| (if (s.title) |t| try gpa.dupe(u8, t) else null) else null,
        .cvss_vector = if (cvss_info.vector) |v| try gpa.dupe(u8, v) else null,
        .severity_class = cvss_info.class,
        .severity_source = cvss_info.source,
        .cvss_x10 = cvss_info.x10,
        .rows = try rows.toOwnedSlice(gpa),
    };
}

/// A language-ecosystem bucket is named `"<ecosystem>::<source name>"`
/// (spec.md); the base ecosystem is the text before `"::"`, e.g.
/// `"npm::GitHub Security Advisory npm"` -> `"npm"`.
fn baseEcoOfEcosystemBucket(bucket_name: []const u8) []const u8 {
    const i = std.mem.indexOf(u8, bucket_name, "::") orelse return bucket_name;
    return bucket_name[0..i];
}

fn dupeStringSlice(gpa: std.mem.Allocator, in: []const []const u8) ![]const []const u8 {
    const out = try gpa.alloc([]const u8, in.len);
    for (in, out) |s, *o| o.* = try gpa.dupe(u8, s);
    return out;
}
