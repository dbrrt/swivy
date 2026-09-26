//! Mirror distribution of prebuilt generations (spec 008 US1/US2/US4,
//! FR-001..FR-003, FR-006): `pack` turns the current local generation into
//! a content-addressed, Ed25519-signed static-file layout, and `install`
//! fetches the newest compatible generation from such a mirror (a local
//! directory or an `http(s)://` base URL), verifies it, downloads only the
//! shards the local database does not already have, and publishes it
//! through `publish.zig`'s ordinary P2–P4 sequence.
//!
//! Mirror layout (spec 008 FR-001):
//!
//! ```
//! index.json                       generations[] + key_id (see `Index`)
//! gen-<seq>/MANIFEST.z2m           the packed generation's manifest, verbatim
//! gen-<seq>/MANIFEST.sig           64-byte Ed25519 signature ++ 32 B × shard_count
//! shards/<body_blake3 hex>.z2s     one immutable shard file per distinct body hash
//! ```
//!
//! What the signature covers. The manifest's SHARD rows pin each shard's
//! `body_blake3`, which covers bytes `[4096, file_len)` — but not the
//! 256-byte header, the 256-byte section table or the page-0 padding
//! (design.md §3.5): a mirror that could rewrite a section table would
//! silently redirect NAMES/KEYS lookups. So the signed message is the
//! manifest bytes followed by every shard's *whole-file* BLAKE3 in SHARD
//! table order, and `MANIFEST.sig` stores the signature followed by those
//! digests. Verifying a downloaded shard is then: length equals the row's
//! `file_len`, whole-file BLAKE3 equals the signed digest, body BLAKE3
//! equals the row (one read, two hashers). A single flipped byte anywhere
//! in the manifest, the signature file or a shard is rejected before
//! anything is published (spec SC-003).
//!
//! Generation numbers. The mirror's manifest carries the *publisher's*
//! generation and `previous_generation`; the local database has its own
//! sequence (`CURRENT`, design.md §7.1). `install` therefore claims a local
//! generation with `publish.claimGeneration`, re-encodes the verified
//! manifest's tables verbatim under the local `generation`/`previous_
//! generation` (rows, strings, `built_unix_ns`, the encoding triple and
//! totals are untouched — only the two chain fields differ, plus
//! `BASE_ECO.zent_len`, zeroed because the mirror carries no `entries.zent`
//! tables) and publishes that. The shards are byte-identical to the publisher's, so a later
//! `db update` against OSV.dev carries them forward like any local build.
//! The provenance lives in a `SOURCE` sidecar next to `MANIFEST.z2m`
//! (`db status` prints it): the manifest header has no free string field
//! and `format.zig` is out of this wave's scope.
//!
//! Every download task owns its slot and its `.part` file exclusively; the
//! parent verifies and links after `await` (Constitution II). Partial
//! downloads live in `cache/mirror/<hash>.z2s.part` so a rerun resumes them
//! with `Range` (design.md §8.2's pattern, as `fetch.zig` does for zips).

const std = @import("std");
const Io = std.Io;
const Ed25519 = std.crypto.sign.Ed25519;
const format = @import("format.zig");
const current_mod = @import("current.zig");
const manifest_mod = @import("manifest.zig");
const publish = @import("publish.zig");
const names_mod = @import("names.zig");

pub const index_name = "index.json";
pub const manifest_name = "MANIFEST.z2m";
pub const sig_name = "MANIFEST.sig";
pub const shards_dir_name = "shards";
/// Provenance sidecar written into an installed generation directory.
pub const source_name = "SOURCE";
/// Where resumable `.part` downloads live, relative to the database dir.
pub const part_cache_path = "cache/mirror";

pub const signature_len = Ed25519.Signature.encoded_length;
pub const public_key_len = Ed25519.PublicKey.encoded_length;
pub const seed_len = Ed25519.KeyPair.seed_length;

/// Built-in mirror public key (spec 008 FR-003's "a built-in default that
/// the maintainer can rotate"), as 64 lowercase hex characters. `null`
/// until the project publishes an official mirror: `db update --mirror`
/// then needs `--mirror-key`, `Z2_MIRROR_KEY` or `--insecure-mirror`.
pub const default_public_key_hex: ?[]const u8 = null;

/// First line of a `db keygen` secret-key file; the second line is the
/// 32-byte Ed25519 seed as hex (std's own advice: store the seed and
/// regenerate the key pair deterministically).
pub const secret_key_file_tag = "z2-mirror-ed25519-seed-v1";

const stream_buffer_len = 256 * 1024;
const max_attempts = 3;
const index_limit = 16 * 1024 * 1024;
const manifest_limit = 512 * 1024 * 1024;

// ---------------------------------------------------------------------
// index.json
// ---------------------------------------------------------------------

pub const IndexGeneration = struct {
    seq: u64,
    built_unix: u64,
    format_major: u8,
    format_minor: u16,
    /// 64 lowercase hex chars: BLAKE3-256 of the whole `MANIFEST.z2m`.
    manifest_blake3: []const u8,
    manifest_len: u64,
    shard_count: u32,
    /// Sum of every shard's `file_len`.
    total_bytes: u64,
};

pub const Index = struct {
    generations: []IndexGeneration,
    /// `keyId` of the public key every listed generation is signed with.
    key_id: []const u8,
};

/// 16 hex chars: the first 8 bytes of BLAKE3(public key). Lets `install`
/// name the mismatch when a mirror is signed with a key other than the one
/// the user pinned, before downloading anything.
pub fn keyId(public_key: Ed25519.PublicKey) [16]u8 {
    const digest = format.blake3(&public_key.toBytes());
    return std.fmt.bytesToHex(digest[0..8].*, .lower);
}

pub fn publicKeyHex(public_key: Ed25519.PublicKey) [public_key_len * 2]u8 {
    return std.fmt.bytesToHex(public_key.toBytes(), .lower);
}

pub fn parsePublicKeyHex(hex: []const u8) error{InvalidPublicKey}!Ed25519.PublicKey {
    const trimmed = std.mem.trim(u8, hex, " \t\r\n");
    if (trimmed.len != public_key_len * 2) return error.InvalidPublicKey;
    var bytes: [public_key_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, trimmed) catch return error.InvalidPublicKey;
    return Ed25519.PublicKey.fromBytes(bytes) catch error.InvalidPublicKey;
}

// ---------------------------------------------------------------------
// Secret key file (`db keygen` / `db pack --sign`)
// ---------------------------------------------------------------------

pub fn encodeSecretKeyFile(key_pair: Ed25519.KeyPair) [secret_key_file_tag.len + 1 + seed_len * 2 + 1]u8 {
    var out: [secret_key_file_tag.len + 1 + seed_len * 2 + 1]u8 = undefined;
    @memcpy(out[0..secret_key_file_tag.len], secret_key_file_tag);
    out[secret_key_file_tag.len] = '\n';
    const seed_hex = std.fmt.bytesToHex(key_pair.secret_key.seed(), .lower);
    @memcpy(out[secret_key_file_tag.len + 1 ..][0 .. seed_len * 2], &seed_hex);
    out[out.len - 1] = '\n';
    return out;
}

pub fn decodeSecretKeyFile(bytes: []const u8) error{InvalidSecretKey}!Ed25519.KeyPair {
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    const tag = std.mem.trim(u8, lines.next() orelse return error.InvalidSecretKey, " \t\r");
    if (!std.mem.eql(u8, tag, secret_key_file_tag)) return error.InvalidSecretKey;
    const hex = std.mem.trim(u8, lines.next() orelse return error.InvalidSecretKey, " \t\r");
    if (hex.len != seed_len * 2) return error.InvalidSecretKey;
    var seed: [seed_len]u8 = undefined;
    _ = std.fmt.hexToBytes(&seed, hex) catch return error.InvalidSecretKey;
    return Ed25519.KeyPair.generateDeterministic(seed) catch error.InvalidSecretKey;
}

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

fn ecoSlug(buf: []u8, name: []const u8) []const u8 {
    for (name, 0..) |c, i| {
        buf[i] = switch (c) {
            ' ', ':', '/' => '_',
            else => c,
        };
    }
    return buf[0..name.len];
}

const shard_file_name_len = 12;

fn shardFileName(buf: *[shard_file_name_len]u8, idx: u16) []const u8 {
    return std.fmt.bufPrint(buf, "s{d:0>3}.z2s", .{idx}) catch unreachable;
}

const mirror_shard_name_len = 64 + ".z2s".len;

fn mirrorShardName(buf: *[mirror_shard_name_len]u8, body_blake3: [32]u8) []const u8 {
    const hex = std.fmt.bytesToHex(body_blake3, .lower);
    return std.fmt.bufPrint(buf, "{s}.z2s", .{&hex}) catch unreachable;
}

fn readManifestBytes(gpa: std.mem.Allocator, io: Io, gen_dir: Io.Dir) ![]align(@alignOf(format.ManifestHeader)) u8 {
    return gen_dir.readFileAllocOptions(io, manifest_name, gpa, .limited(manifest_limit), .of(format.ManifestHeader), null);
}

fn baseNameOf(m: manifest_mod.Manifest, base_eco_id: u16) ![]const u8 {
    for (m.base_ecos) |b| {
        if (b.base_eco_id == base_eco_id) return m.name(b.name_off);
    }
    return error.CorruptShard;
}

const ShardDigests = struct {
    file: [32]u8,
    body: [32]u8,
    len: u64,
};

/// One streaming pass over a shard file feeding two hashers: whole-file
/// (the signed digest) and body-only (`[4096, len)`, the manifest row's
/// `body_blake3`). Also checks the magic/major of the first bytes so an
/// obviously foreign file is named as such.
fn hashShardFile(io: Io, dir: Io.Dir, name: []const u8) !ShardDigests {
    const file = try dir.openFile(io, name, .{ .mode = .read_only });
    defer file.close(io);
    var whole: std.crypto.hash.Blake3 = .init(.{});
    var body: std.crypto.hash.Blake3 = .init(.{});
    var buf: [stream_buffer_len]u8 = undefined;
    var pos: u64 = 0;
    while (true) {
        const n = try file.readPositionalAll(io, &buf, pos);
        if (n == 0) break;
        const chunk = buf[0..n];
        whole.update(chunk);
        if (pos + n > format.shard_body_off) {
            const skip: usize = if (pos >= format.shard_body_off) 0 else @intCast(format.shard_body_off - pos);
            body.update(chunk[skip..]);
        }
        pos += n;
        if (n < buf.len) break;
    }
    var out: ShardDigests = .{ .file = undefined, .body = undefined, .len = pos };
    whole.final(&out.file);
    body.final(&out.body);
    return out;
}

fn verifyShardFile(io: Io, dir: Io.Dir, name: []const u8, row: format.ShardRow, expected_file_digest: [32]u8) !void {
    const d = hashShardFile(io, dir, name) catch return error.ShardMismatch;
    if (d.len != row.file_len) return error.ShardMismatch;
    if (!std.mem.eql(u8, &d.file, &expected_file_digest)) return error.ShardMismatch;
    if (!std.mem.eql(u8, &d.body, &row.body_blake3)) return error.ShardMismatch;
}

fn nowUnixSecs(io: Io) u64 {
    const ns: i96 = Io.Clock.real.now(io).nanoseconds;
    if (ns <= 0) return 0;
    return @intCast(@divTrunc(ns, std.time.ns_per_s));
}

// ---------------------------------------------------------------------
// pack
// ---------------------------------------------------------------------

pub const PackResult = struct {
    generation: u64,
    shard_count: u32,
    /// Shard files newly linked/copied into `shards/`.
    shards_written: u32,
    /// Shard files the mirror already had (content-addressed skip).
    shards_present: u32,
    total_bytes: u64,
};

/// Packs `db_dir`'s current generation into `out_dir` (spec 008 US2):
/// `gen-<seq>/MANIFEST.z2m` (verbatim), `gen-<seq>/MANIFEST.sig`, every
/// shard as `shards/<body_blake3>.z2s` (hard-linked, copy fallback;
/// skipped when already present with the right length) and an updated
/// `index.json` (existing entries kept, this generation's replaced or
/// added, sorted by `seq`). Refuses (`error.CorruptShard`) to ship a local
/// shard whose length or body hash disagrees with the manifest.
pub fn pack(gpa: std.mem.Allocator, io: Io, db_dir: Io.Dir, out_dir: Io.Dir, key_pair: Ed25519.KeyPair) !PackResult {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const current = try current_mod.read(io, db_dir);
    var gen_name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const gen_name = current_mod.formatGenDir(&gen_name_buf, current.generation);
    var gen_dir = try db_dir.openDir(io, gen_name, .{});
    defer gen_dir.close(io);

    const manifest_bytes = try readManifestBytes(arena, io, gen_dir);
    if (manifest_bytes.len != current.manifest_len or !format.verifyBlake3(manifest_bytes, current.manifest_blake3)) return error.CorruptShard;
    const m = try manifest_mod.parse(manifest_bytes);

    var shards_out = try out_dir.createDirPathOpen(io, shards_dir_name, .{});
    defer shards_out.close(io);

    const digests = try arena.alloc(u8, 32 * m.shards.len);
    var written: u32 = 0;
    var present: u32 = 0;
    var total_bytes: u64 = 0;

    for (m.shards, 0..) |row, i| {
        const base_name = try baseNameOf(m, row.base_eco_id);
        if (base_name.len > names_mod.max_name_len) return error.CorruptShard;
        var slug_buf: [names_mod.max_name_len]u8 = undefined;
        const slug = ecoSlug(&slug_buf, base_name);
        var eco_dir = try gen_dir.openDir(io, slug, .{});
        defer eco_dir.close(io);
        var fbuf: [shard_file_name_len]u8 = undefined;
        const fname = shardFileName(&fbuf, row.shard_index);

        const d = try hashShardFile(io, eco_dir, fname);
        if (d.len != row.file_len or !std.mem.eql(u8, &d.body, &row.body_blake3)) return error.CorruptShard;
        @memcpy(digests[i * 32 ..][0..32], &d.file);
        total_bytes += row.file_len;

        var mbuf: [mirror_shard_name_len]u8 = undefined;
        const mname = mirrorShardName(&mbuf, row.body_blake3);
        if (shards_out.statFile(io, mname, .{})) |st| {
            if (st.size == row.file_len) {
                present += 1;
                continue;
            }
            shards_out.deleteFile(io, mname) catch {};
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => |e| return e,
        }
        eco_dir.hardLink(fname, shards_out, mname, io, .{}) catch |err| switch (err) {
            error.PathAlreadyExists => {
                present += 1;
                continue;
            },
            else => try eco_dir.copyFile(fname, shards_out, mname, io, .{}),
        };
        written += 1;
    }

    // gen-<seq>/: manifest verbatim, then the signature file.
    var pack_gen_dir = try out_dir.createDirPathOpen(io, gen_name, .{});
    defer pack_gen_dir.close(io);
    {
        var atomic = try pack_gen_dir.createFileAtomic(io, manifest_name, .{ .replace = true });
        defer atomic.deinit(io);
        try atomic.file.writePositionalAll(io, manifest_bytes, 0);
        try atomic.file.sync(io);
        try atomic.replace(io);
    }
    {
        var signer = try key_pair.signer(null, io);
        signer.update(manifest_bytes);
        signer.update(digests);
        const sig = signer.finalize();
        var atomic = try pack_gen_dir.createFileAtomic(io, sig_name, .{ .replace = true });
        defer atomic.deinit(io);
        try atomic.file.writePositionalAll(io, &sig.toBytes(), 0);
        try atomic.file.writePositionalAll(io, digests, signature_len);
        try atomic.file.sync(io);
        try atomic.replace(io);
    }

    // index.json: merge with whatever the mirror already lists.
    var gens: std.ArrayList(IndexGeneration) = .empty;
    if (out_dir.readFileAlloc(io, index_name, arena, .limited(index_limit))) |old_bytes| {
        const old = std.json.parseFromSliceLeaky(Index, arena, old_bytes, .{ .ignore_unknown_fields = true }) catch return error.IndexCorrupt;
        for (old.generations) |g| {
            if (g.seq == current.generation) continue;
            try gens.append(arena, g);
        }
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => |e| return e,
    }
    const manifest_hex = std.fmt.bytesToHex(format.blake3(manifest_bytes), .lower);
    try gens.append(arena, .{
        .seq = current.generation,
        .built_unix = m.header.built_unix_ns / std.time.ns_per_s,
        .format_major = format.format_major,
        .format_minor = m.header.format_minor,
        .manifest_blake3 = try arena.dupe(u8, &manifest_hex),
        .manifest_len = manifest_bytes.len,
        .shard_count = @intCast(m.shards.len),
        .total_bytes = total_bytes,
    });
    std.mem.sort(IndexGeneration, gens.items, {}, struct {
        fn lessThan(_: void, a: IndexGeneration, b: IndexGeneration) bool {
            return a.seq < b.seq;
        }
    }.lessThan);
    const key_id = keyId(key_pair.public_key);
    const index: Index = .{ .generations = gens.items, .key_id = &key_id };
    const json = try std.json.Stringify.valueAlloc(arena, index, .{ .whitespace = .indent_2 });
    {
        var atomic = try out_dir.createFileAtomic(io, index_name, .{ .replace = true });
        defer atomic.deinit(io);
        try atomic.file.writePositionalAll(io, json, 0);
        try atomic.file.writePositionalAll(io, "\n", json.len);
        try atomic.file.sync(io);
        try atomic.replace(io);
    }

    return .{
        .generation = current.generation,
        .shard_count = @intCast(m.shards.len),
        .shards_written = written,
        .shards_present = present,
        .total_bytes = total_bytes,
    };
}

// ---------------------------------------------------------------------
// Mirror source: a local directory or an http(s) base URL
// ---------------------------------------------------------------------

pub fn isHttpUrl(s: []const u8) bool {
    return std.mem.startsWith(u8, s, "http://") or std.mem.startsWith(u8, s, "https://");
}

const Source = union(enum) {
    dir: Io.Dir,
    http: []const u8,

    fn open(io: Io, mirror: []const u8) !Source {
        if (isHttpUrl(mirror)) return .{ .http = std.mem.trimEnd(u8, mirror, "/") };
        const dir = Io.Dir.cwd().openDir(io, mirror, .{}) catch return error.MirrorUnreachable;
        return .{ .dir = dir };
    }

    fn close(self: *Source, io: Io) void {
        switch (self.*) {
            .dir => |*d| d.close(io),
            .http => {},
        }
    }

    /// Reads one small mirror file whole (index, manifest, signature),
    /// 8-byte aligned so the manifest bytes can be parsed in place.
    fn fetchAlloc(self: Source, gpa: std.mem.Allocator, io: Io, rel_path: []const u8, limit: usize) ![]align(@alignOf(format.ManifestHeader)) u8 {
        switch (self) {
            // `Io.Limit` is "reached or exceeded → StreamTooLong", so a file
            // of exactly `limit` bytes needs one more.
            .dir => |d| return d.readFileAllocOptions(io, rel_path, gpa, .limited(limit + 1), .of(format.ManifestHeader), null) catch |err| switch (err) {
                error.FileNotFound => error.MirrorFileMissing,
                error.StreamTooLong => error.MirrorFileTooLarge,
                else => error.MirrorUnreachable,
            },
            .http => |base| {
                var attempt: usize = 0;
                while (true) : (attempt += 1) {
                    return httpFetchAlloc(gpa, io, base, rel_path, limit) catch |err| {
                        if (err == error.MirrorFileMissing or attempt + 1 >= max_attempts) return err;
                        std.log.warn("db mirror: fetching {s} failed ({t}), retrying", .{ rel_path, err });
                        try backoff(io, attempt);
                        continue;
                    };
                }
            },
        }
    }

    /// Brings `rel_path` (a shard) into `part_dir/part_name`, resuming a
    /// previous partial copy over HTTP with `Range`. Returns the bytes
    /// transferred by this call.
    fn fetchToPart(self: Source, gpa: std.mem.Allocator, io: Io, rel_path: []const u8, part_dir: Io.Dir, part_name: []const u8, expected_len: u64) !u64 {
        switch (self) {
            .dir => |d| {
                part_dir.deleteFile(io, part_name) catch {};
                d.hardLink(rel_path, part_dir, part_name, io, .{}) catch |err| switch (err) {
                    error.FileNotFound => return error.MirrorFileMissing,
                    else => d.copyFile(rel_path, part_dir, part_name, io, .{}) catch |err2| switch (err2) {
                        error.FileNotFound => return error.MirrorFileMissing,
                        else => return error.MirrorUnreachable,
                    },
                };
                return expected_len;
            },
            .http => |base| {
                var total: u64 = 0;
                var attempt: usize = 0;
                while (true) : (attempt += 1) {
                    const got = httpFetchToPart(gpa, io, base, rel_path, part_dir, part_name, expected_len) catch |err| {
                        if (err == error.MirrorFileMissing or attempt + 1 >= max_attempts) return err;
                        std.log.warn("db mirror: downloading {s} failed ({t}), retrying", .{ rel_path, err });
                        try backoff(io, attempt);
                        continue;
                    };
                    total += got;
                    return total;
                }
            },
        }
    }
};

fn backoff(io: Io, attempt: usize) !void {
    const shift: u6 = @intCast(@min(attempt, 8));
    const d: Io.Clock.Duration = .{ .raw = .fromMilliseconds(@as(i64, 200) << shift), .clock = .awake };
    try d.sleep(io);
}

fn httpUri(buf: []u8, base: []const u8, rel_path: []const u8) !std.Uri {
    const url = try std.fmt.bufPrint(buf, "{s}/{s}", .{ base, rel_path });
    return std.Uri.parse(url) catch error.MirrorUnreachable;
}

fn httpFetchAlloc(gpa: std.mem.Allocator, io: Io, base: []const u8, rel_path: []const u8, limit: usize) ![]align(@alignOf(format.ManifestHeader)) u8 {
    var url_buf: [2048]u8 = undefined;
    const uri = try httpUri(&url_buf, base, rel_path);
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();
    var req = client.request(.GET, uri, .{}) catch return error.MirrorUnreachable;
    defer req.deinit();
    req.sendBodiless() catch return error.MirrorUnreachable;
    var redirect_buf: [4096]u8 = undefined;
    var resp = req.receiveHead(&redirect_buf) catch return error.MirrorUnreachable;
    switch (resp.head.status) {
        .ok => {},
        .not_found => return error.MirrorFileMissing,
        else => return error.MirrorUnreachable,
    }
    var transfer_buf: [64 * 1024]u8 = undefined;
    const body = resp.reader(&transfer_buf);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    var buf: [stream_buffer_len]u8 = undefined;
    while (true) {
        const n = body.readSliceShort(&buf) catch return error.MirrorUnreachable;
        if (n == 0) break;
        if (list.items.len + n > limit) return error.MirrorFileTooLarge;
        try list.appendSlice(gpa, buf[0..n]);
        if (n < buf.len) break;
    }
    const out = try gpa.alignedAlloc(u8, .of(format.ManifestHeader), list.items.len);
    @memcpy(out, list.items);
    return out;
}

fn httpFetchToPart(gpa: std.mem.Allocator, io: Io, base: []const u8, rel_path: []const u8, part_dir: Io.Dir, part_name: []const u8, expected_len: u64) !u64 {
    var have: u64 = if (part_dir.statFile(io, part_name, .{})) |st| st.size else |_| 0;
    if (have > expected_len) {
        part_dir.deleteFile(io, part_name) catch {};
        have = 0;
    }
    if (have == expected_len) return 0; // verified (or rejected and deleted) by the caller

    var url_buf: [2048]u8 = undefined;
    const uri = try httpUri(&url_buf, base, rel_path);
    var client: std.http.Client = .{ .allocator = gpa, .io = io };
    defer client.deinit();

    var range_buf: [64]u8 = undefined;
    var headers: [1]std.http.Header = undefined;
    var header_count: usize = 0;
    if (have > 0) {
        headers[0] = .{ .name = "Range", .value = try std.fmt.bufPrint(&range_buf, "bytes={d}-", .{have}) };
        header_count = 1;
    }
    var req = client.request(.GET, uri, .{ .extra_headers = headers[0..header_count] }) catch return error.MirrorUnreachable;
    defer req.deinit();
    req.sendBodiless() catch return error.MirrorUnreachable;
    var redirect_buf: [4096]u8 = undefined;
    var resp = req.receiveHead(&redirect_buf) catch return error.MirrorUnreachable;

    const start: u64 = switch (resp.head.status) {
        .ok => 0, // full body (server ignored Range, or nothing to resume)
        .partial_content => if (have > 0) have else return error.MirrorUnreachable,
        .not_found => return error.MirrorFileMissing,
        else => return error.MirrorUnreachable,
    };

    const part = if (start > 0)
        try part_dir.openFile(io, part_name, .{ .mode = .read_write })
    else
        try part_dir.createFile(io, part_name, .{ .truncate = true, .read = true });
    defer part.close(io);

    var transfer_buf: [64 * 1024]u8 = undefined;
    const body = resp.reader(&transfer_buf);
    var buf: [stream_buffer_len]u8 = undefined;
    var offset = start;
    var transferred: u64 = 0;
    while (offset < expected_len) {
        const want: usize = @intCast(@min(@as(u64, buf.len), expected_len - offset));
        const n = body.readSliceShort(buf[0..want]) catch return error.MirrorUnreachable;
        if (n == 0) break;
        try part.writePositionalAll(io, buf[0..n], offset);
        offset += n;
        transferred += n;
        if (n < want) break;
    }
    if (offset < expected_len) return error.MirrorUnreachable; // short body: keep the .part, retry resumes it
    try part.sync(io);
    return transferred;
}

// ---------------------------------------------------------------------
// SOURCE sidecar
// ---------------------------------------------------------------------

pub const SourceInfo = struct {
    mirror: []const u8,
    mirror_generation: u64,
    /// Hex BLAKE3 of the mirror's manifest as listed in its index.
    manifest_blake3: []const u8,
    key_id: []const u8,
    installed_unix: u64,
};

fn writeSource(io: Io, gen_dir: Io.Dir, info: SourceInfo) !void {
    var buf: [4096]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "mirror={s}\nmirror_generation={d}\nmanifest_blake3={s}\nkey_id={s}\ninstalled_unix={d}\n", .{
        info.mirror, info.mirror_generation, info.manifest_blake3, info.key_id, info.installed_unix,
    });
    var atomic = try gen_dir.createFileAtomic(io, source_name, .{ .replace = true });
    defer atomic.deinit(io);
    try atomic.file.writePositionalAll(io, text, 0);
    try atomic.file.sync(io);
    try atomic.replace(io);
}

/// Reads a generation directory's `SOURCE` sidecar; `null` when the
/// generation was built locally (no sidecar). Strings are `arena`-owned.
pub fn readSource(arena: std.mem.Allocator, io: Io, gen_dir: Io.Dir) !?SourceInfo {
    const bytes = gen_dir.readFileAlloc(io, source_name, arena, .limited(64 * 1024)) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => |e| return e,
    };
    var info: SourceInfo = .{ .mirror = "", .mirror_generation = 0, .manifest_blake3 = "", .key_id = "", .installed_unix = 0 };
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = line[0..eq];
        const value = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "mirror")) {
            info.mirror = value;
        } else if (std.mem.eql(u8, key, "mirror_generation")) {
            info.mirror_generation = std.fmt.parseInt(u64, value, 10) catch 0;
        } else if (std.mem.eql(u8, key, "manifest_blake3")) {
            info.manifest_blake3 = value;
        } else if (std.mem.eql(u8, key, "key_id")) {
            info.key_id = value;
        } else if (std.mem.eql(u8, key, "installed_unix")) {
            info.installed_unix = std.fmt.parseInt(u64, value, 10) catch 0;
        }
    }
    return info;
}

// ---------------------------------------------------------------------
// install
// ---------------------------------------------------------------------

pub const InstallOptions = struct {
    /// Concurrent shard downloads (one task per shard, in waves).
    parallel: u32 = 4,
    gc_grace_ns: u64 = 10 * std.time.ns_per_min,
    /// `--insecure-mirror`: install without a public key (no signature
    /// check). Ignored when a key is given.
    insecure: bool = false,
};

pub const InstallStatus = enum { installed, already_current };

pub const InstallResult = struct {
    status: InstallStatus,
    /// Local generation number now (or still) named by `CURRENT`.
    generation: u64,
    mirror_generation: u64,
    shards_total: u32,
    shards_downloaded: u32,
    /// Shards hard-linked from the local current generation (same signed
    /// whole-file digest), never fetched.
    shards_linked: u32,
    bytes_downloaded: u64,
    /// Newest generation the index lists with a format major newer than
    /// this binary's, when one exists (spec 008 edge case: upgrade hint).
    skipped_newer_major: ?u64,
};

pub const InstallError = error{
    /// The index, manifest or a shard could not be fetched.
    MirrorUnreachable,
    MirrorFileMissing,
    MirrorFileTooLarge,
    IndexCorrupt,
    /// Every listed generation has an incompatible format major.
    NoCompatibleGeneration,
    /// `index.key_id` names a key other than the pinned one.
    KeyIdMismatch,
    /// No public key and `insecure` not set.
    NoPublicKey,
    /// The manifest's length/BLAKE3 disagree with the index entry, or it
    /// does not parse, or its generation is not the listed one.
    ManifestMismatch,
    SignatureInvalid,
    /// A shard's length, whole-file digest or body BLAKE3 disagrees with
    /// the signed manifest.
    ShardMismatch,
    /// The mirror's encoding identity (hash/name-norm/encoders versions)
    /// is not this binary's: its keys would not compare correctly.
    IncompatibleEncoding,
    AnotherUpdateRunning,
};

const DownloadSlot = struct {
    row_idx: usize,
    err: ?anyerror = null,
    bytes: u64 = 0,
};

const DownloadCtx = struct {
    gpa: std.mem.Allocator,
    io: Io,
    source: Source,
    part_dir: Io.Dir,
    rows: []const format.ShardRow,
    digests: []const u8,
};

fn downloadTask(ctx: *const DownloadCtx, slot: *DownloadSlot) void {
    downloadTaskFallible(ctx, slot) catch |err| {
        slot.err = err;
    };
}

fn downloadTaskFallible(ctx: *const DownloadCtx, slot: *DownloadSlot) !void {
    const row = ctx.rows[slot.row_idx];
    var mbuf: [mirror_shard_name_len]u8 = undefined;
    const mname = mirrorShardName(&mbuf, row.body_blake3);
    var rel_buf: [shards_dir_name.len + 1 + mirror_shard_name_len]u8 = undefined;
    const rel = try std.fmt.bufPrint(&rel_buf, "{s}/{s}", .{ shards_dir_name, mname });
    var part_buf: [mirror_shard_name_len + ".part".len]u8 = undefined;
    const part_name = try std.fmt.bufPrint(&part_buf, "{s}.part", .{mname});

    slot.bytes = try ctx.source.fetchToPart(ctx.gpa, ctx.io, rel, ctx.part_dir, part_name, row.file_len);
    verifyShardFile(ctx.io, ctx.part_dir, part_name, row, ctx.digests[slot.row_idx * 32 ..][0..32].*) catch |err| {
        // A rejected partial file must not be resumed next time.
        ctx.part_dir.deleteFile(ctx.io, part_name) catch {};
        return err;
    };
}

fn spawn(group: *Io.Group, io: Io, function: anytype, args: std.meta.ArgsTuple(@TypeOf(function))) void {
    group.concurrent(io, function, args) catch group.async(io, function, args);
}

/// Installs the newest compatible generation of `mirror` into `db_dir`
/// (spec 008 US1, FR-002). `db_dir` must be opened with `.iterate = true`
/// (GC lists it). Nothing under `db_dir` visible to readers changes unless
/// every check passes; on any error the claimed generation directory is
/// removed again and `CURRENT` is untouched.
pub fn install(gpa: std.mem.Allocator, io: Io, mirror: []const u8, db_dir: Io.Dir, public_key: ?Ed25519.PublicKey, opts: InstallOptions) !InstallResult {
    if (public_key == null and !opts.insecure) return error.NoPublicKey;

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var source = try Source.open(io, mirror);
    defer source.close(io);

    // 1. index.json → newest compatible generation.
    const index_bytes = source.fetchAlloc(arena, io, index_name, index_limit) catch |err| switch (err) {
        error.MirrorFileMissing => return error.MirrorUnreachable,
        else => |e| return e,
    };
    const index = std.json.parseFromSliceLeaky(Index, arena, index_bytes, .{ .ignore_unknown_fields = true }) catch return error.IndexCorrupt;
    var chosen: ?IndexGeneration = null;
    var skipped_newer: ?u64 = null;
    for (index.generations) |g| {
        if (g.format_major == format.format_major) {
            if (chosen == null or g.seq > chosen.?.seq) chosen = g;
        } else if (g.format_major > format.format_major) {
            if (skipped_newer == null or g.seq > skipped_newer.?) skipped_newer = g.seq;
        }
    }
    if (skipped_newer) |seq| {
        std.log.warn("db mirror: generation {d} needs a newer z2 (database format major > {d}); skipping it — upgrade z2 to install it", .{ seq, format.format_major });
    }
    const entry = chosen orelse return error.NoCompatibleGeneration;
    if (entry.manifest_blake3.len != 64) return error.IndexCorrupt;

    var expected_key_id: [16]u8 = undefined;
    if (public_key) |pk| {
        expected_key_id = keyId(pk);
        if (index.key_id.len > 0 and !std.mem.eql(u8, index.key_id, &expected_key_id)) return error.KeyIdMismatch;
    } else {
        @memset(&expected_key_id, '-');
    }

    // 2. Writer lock, local state.
    const lock = try publish.acquireUpdateLock(io, db_dir);
    defer publish.releaseUpdateLock(io, lock);

    const prev_current = current_mod.read(io, db_dir) catch |err| switch (err) {
        error.NoDatabase => null,
        else => |e| return e,
    };
    var prev_manifest: ?manifest_mod.Manifest = null;
    var prev_gen_dir: ?Io.Dir = null;
    defer if (prev_gen_dir) |*d| d.close(io);
    if (prev_current) |cur| {
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        if (db_dir.openDir(io, current_mod.formatGenDir(&gbuf, cur.generation), .{})) |d| {
            prev_gen_dir = d;
            if (readManifestBytes(arena, io, d)) |bytes| {
                prev_manifest = manifest_mod.parse(bytes) catch null;
            } else |_| {}
            if (try readSource(arena, io, d)) |src| {
                if (std.mem.eql(u8, src.manifest_blake3, entry.manifest_blake3)) {
                    return .{
                        .status = .already_current,
                        .generation = cur.generation,
                        .mirror_generation = entry.seq,
                        .shards_total = entry.shard_count,
                        .shards_downloaded = 0,
                        .shards_linked = 0,
                        .bytes_downloaded = 0,
                        .skipped_newer_major = skipped_newer,
                    };
                }
            }
        } else |_| {}
    }

    // 3. Manifest + signature.
    var gen_name_buf: [current_mod.gen_dir_name_len]u8 = undefined;
    const mirror_gen_name = current_mod.formatGenDir(&gen_name_buf, entry.seq);
    var rel_buf: [current_mod.gen_dir_name_len + 1 + 16]u8 = undefined;
    const manifest_rel = try std.fmt.bufPrint(&rel_buf, "{s}/{s}", .{ mirror_gen_name, manifest_name });
    const manifest_bytes = source.fetchAlloc(arena, io, manifest_rel, manifest_limit) catch |err| switch (err) {
        error.MirrorFileMissing => return error.ManifestMismatch,
        else => |e| return e,
    };
    if (manifest_bytes.len != entry.manifest_len) return error.ManifestMismatch;
    var expected_manifest_hash: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&expected_manifest_hash, entry.manifest_blake3) catch return error.IndexCorrupt;
    if (!format.verifyBlake3(manifest_bytes, expected_manifest_hash)) return error.ManifestMismatch;

    // The signature is checked on the raw bytes before the manifest is
    // parsed: nothing from the mirror is interpreted beyond the index's
    // few JSON fields until Ed25519 has vouched for it. The signature
    // file's expected length comes from the index's `shard_count`, which
    // the parsed manifest is then held to.
    var sig_rel_buf: [current_mod.gen_dir_name_len + 1 + 16]u8 = undefined;
    const sig_rel = try std.fmt.bufPrint(&sig_rel_buf, "{s}/{s}", .{ mirror_gen_name, sig_name });
    const expected_sig_len = signature_len + 32 * @as(usize, entry.shard_count);
    const sig_bytes = source.fetchAlloc(arena, io, sig_rel, expected_sig_len) catch |err| switch (err) {
        error.MirrorFileMissing => return error.SignatureInvalid,
        error.MirrorFileTooLarge => return error.SignatureInvalid,
        else => |e| return e,
    };
    if (sig_bytes.len != expected_sig_len) return error.SignatureInvalid;
    const digests = sig_bytes[signature_len..];
    if (public_key) |pk| {
        const sig = Ed25519.Signature.fromBytes(sig_bytes[0..signature_len].*);
        var verifier = sig.verifier(pk) catch return error.SignatureInvalid;
        verifier.update(manifest_bytes);
        verifier.update(digests);
        verifier.verify() catch return error.SignatureInvalid;
    } else {
        std.log.warn("db mirror: --insecure-mirror: installing {s} generation {d} without verifying its signature", .{ mirror, entry.seq });
    }

    const m = manifest_mod.parse(manifest_bytes) catch return error.ManifestMismatch;
    if (m.header.generation != entry.seq) return error.ManifestMismatch;
    if (m.shards.len != entry.shard_count) return error.ManifestMismatch;

    if (m.header.hash_algo != format.hash_algo_xxhash3_64 or
        m.header.name_norm_version != format.current_name_norm_version or
        m.header.encoders_version != format.current_encoders_version)
    {
        std.log.warn("db mirror: generation {d} was built with encoding identity (hash_algo={d}, name_norm_version={d}, encoders_version={d}); this z2 uses ({d}, {d}, {d})", .{
            entry.seq,                   m.header.hash_algo,               m.header.name_norm_version,      m.header.encoders_version,
            format.hash_algo_xxhash3_64, format.current_name_norm_version, format.current_encoders_version,
        });
        return error.IncompatibleEncoding;
    }

    // 4. Shard set: reuse local files whose signed whole-file digest we
    // already hold; download the rest.
    const Reuse = struct { slug: []const u8, shard_index: u16 };
    const reuse = try arena.alloc(?Reuse, m.shards.len);
    @memset(reuse, null);
    if (prev_manifest) |pm| {
        if (prev_gen_dir) |pgd| {
            for (m.shards, 0..) |row, i| {
                for (pm.shards) |prow| {
                    if (prow.file_len != row.file_len or !std.mem.eql(u8, &prow.body_blake3, &row.body_blake3)) continue;
                    const pname = baseNameOf(pm, prow.base_eco_id) catch continue;
                    if (pname.len > names_mod.max_name_len) continue;
                    const slug = try arena.alloc(u8, pname.len);
                    _ = ecoSlug(slug, pname);
                    var peco = pgd.openDir(io, slug, .{}) catch continue;
                    defer peco.close(io);
                    var fbuf: [shard_file_name_len]u8 = undefined;
                    const fname = shardFileName(&fbuf, prow.shard_index);
                    const d = hashShardFile(io, peco, fname) catch continue;
                    if (d.len == row.file_len and std.mem.eql(u8, &d.file, digests[i * 32 ..][0..32])) {
                        reuse[i] = .{ .slug = slug, .shard_index = prow.shard_index };
                        break;
                    }
                }
            }
        }
    }

    // 5. Claim the local generation; every failure from here removes it.
    var claimed = try publish.claimGeneration(io, db_dir, (if (prev_current) |c| c.generation else 0) + 1);
    var claim_open = true;
    errdefer if (claim_open) {
        claimed.building.unlock(io);
        claimed.building.close(io);
        claimed.dir.close(io);
        var cbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        db_dir.deleteTree(io, current_mod.formatGenDir(&cbuf, claimed.generation)) catch {};
    };

    // Per-ecosystem directories, created serially before any task runs.
    for (m.base_ecos) |b| {
        const name = m.name(b.name_off) catch return error.ManifestMismatch;
        if (name.len > names_mod.max_name_len) return error.ManifestMismatch;
        var slug_buf: [names_mod.max_name_len]u8 = undefined;
        var d = try claimed.dir.createDirPathOpen(io, ecoSlug(&slug_buf, name), .{});
        d.close(io);
    }

    var part_dir = try db_dir.createDirPathOpen(io, part_cache_path, .{});
    defer part_dir.close(io);

    var to_download: std.ArrayList(usize) = .empty;
    for (reuse, 0..) |r, i| if (r == null) try to_download.append(arena, i);

    const ctx: DownloadCtx = .{ .gpa = gpa, .io = io, .source = source, .part_dir = part_dir, .rows = m.shards, .digests = digests };
    const slots = try arena.alloc(DownloadSlot, to_download.items.len);
    for (slots, to_download.items) |*s, idx| s.* = .{ .row_idx = idx };
    const width: usize = @max(@as(usize, 1), opts.parallel);
    var wave_start: usize = 0;
    while (wave_start < slots.len) {
        const wave_end = @min(slots.len, wave_start + width);
        var group: Io.Group = .init;
        for (slots[wave_start..wave_end]) |*s| spawn(&group, io, downloadTask, .{ &ctx, s });
        try group.await(io);
        wave_start = wave_end;
    }
    var bytes_downloaded: u64 = 0;
    for (slots) |s| {
        if (s.err) |err| {
            std.log.warn("db mirror: shard {d} of generation {d} rejected: {t}", .{ s.row_idx, entry.seq, err });
            return switch (err) {
                error.ShardMismatch, error.MirrorUnreachable, error.MirrorFileMissing => |e| e,
                else => error.ShardMismatch,
            };
        }
        bytes_downloaded += s.bytes;
    }

    // 6. Move verified downloads and hard-link reused shards into place.
    var linked: u32 = 0;
    for (m.shards, 0..) |row, i| {
        const base_name = baseNameOf(m, row.base_eco_id) catch return error.ManifestMismatch;
        if (base_name.len > names_mod.max_name_len) return error.ManifestMismatch;
        var slug_buf: [names_mod.max_name_len]u8 = undefined;
        const slug = ecoSlug(&slug_buf, base_name);
        var eco_dir = try claimed.dir.openDir(io, slug, .{});
        defer eco_dir.close(io);
        var fbuf: [shard_file_name_len]u8 = undefined;
        const fname = shardFileName(&fbuf, row.shard_index);
        if (reuse[i]) |r| {
            var peco = try prev_gen_dir.?.openDir(io, r.slug, .{});
            defer peco.close(io);
            var pbuf: [shard_file_name_len]u8 = undefined;
            const pname = shardFileName(&pbuf, r.shard_index);
            peco.hardLink(pname, eco_dir, fname, io, .{}) catch try peco.copyFile(pname, eco_dir, fname, io, .{});
            linked += 1;
        } else {
            var mbuf: [mirror_shard_name_len]u8 = undefined;
            const mname = mirrorShardName(&mbuf, row.body_blake3);
            var part_buf: [mirror_shard_name_len + ".part".len]u8 = undefined;
            const part_name = try std.fmt.bufPrint(&part_buf, "{s}.part", .{mname});
            // Two rows sharing one body hash (possible only across base
            // ecosystems) both consume the same `.part`: link, then unlink.
            part_dir.hardLink(part_name, eco_dir, fname, io, .{}) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => try part_dir.copyFile(part_name, eco_dir, fname, io, .{}),
            };
        }
    }
    for (m.shards) |row| {
        var mbuf: [mirror_shard_name_len]u8 = undefined;
        const mname = mirrorShardName(&mbuf, row.body_blake3);
        var part_buf: [mirror_shard_name_len + ".part".len]u8 = undefined;
        const part_name = try std.fmt.bufPrint(&part_buf, "{s}.part", .{mname});
        part_dir.deleteFile(io, part_name) catch {};
    }

    // 7. Provenance, manifest under the local chain, publish, GC.
    try writeSource(io, claimed.dir, .{
        .mirror = mirror,
        .mirror_generation = entry.seq,
        .manifest_blake3 = entry.manifest_blake3,
        .key_id = &expected_key_id,
        .installed_unix = nowUnixSecs(io),
    });
    // The mirror ships shards, not the publisher's `<slug>/entries.zent`
    // central-directory tables (`zent.zig`, format minor 1), so the
    // installed manifest must not reference them: `zent_len` reads 0 and a
    // later local `db update` parses those ecosystems in full instead of
    // looking for a table that was never downloaded.
    const base_ecos = try arena.dupe(format.BaseEcoRow, m.base_ecos);
    for (base_ecos) |*b| b.zent_len = 0;
    const local_manifest = try manifest_mod.encode(arena, .{
        .generation = claimed.generation,
        .previous_generation = if (prev_current) |c| c.generation else 0,
        .built_unix_ns = m.header.built_unix_ns,
        .hash_algo = m.header.hash_algo,
        .name_norm_version = m.header.name_norm_version,
        .encoders_version = m.header.encoders_version,
        .z2_version = m.header.z2_version,
        .sub_bucket_bits = m.header.sub_bucket_bits,
        .total_advisories = m.header.total_advisories,
        .total_packages = m.header.total_packages,
        .total_ranges = m.header.total_ranges,
        .base_ecos = base_ecos,
        .ecos = m.ecos,
        .shards = m.shards,
        .strings = m.strings,
    });
    claim_open = false; // `publish` consumes `.building`; a failure past here is an ordinary orphan for GC
    try publish.publish(io, db_dir, claimed, local_manifest);
    claimed.dir.close(io);
    try publish.gc(gpa, io, db_dir, .{ .grace_ns = opts.gc_grace_ns });

    return .{
        .status = .installed,
        .generation = claimed.generation,
        .mirror_generation = entry.seq,
        .shards_total = @intCast(m.shards.len),
        .shards_downloaded = @intCast(to_download.items.len),
        .shards_linked = linked,
        .bytes_downloaded = bytes_downloaded,
        .skipped_newer_major = skipped_newer,
    };
}

// --- tests ---------------------------------------------------------------

const testing = std.testing;
const testutil = @import("testutil.zig");
const reader = @import("reader.zig");
const match_mod = @import("match.zig");
const types = @import("../types.zig");
const net = Io.net;

test {
    testing.refAllDecls(@This());
}

fn tmpPath(buf: []u8, tmp: *testing.TmpDir) ![]const u8 {
    return std.fmt.bufPrint(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
}

fn openIter(tmp: *testing.TmpDir, io: Io) !Io.Dir {
    return tmp.dir.openDir(io, ".", .{ .iterate = true });
}

/// Deterministic test key (never a real mirror's): seed of all 0x42.
fn testKeyPair() Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic([_]u8{0x42} ** seed_len) catch unreachable;
}

/// Two base ecosystems, one shard each, built with this binary's own
/// encoding identity so `install`'s compatibility gate accepts them.
fn buildSourceDb(io: Io, dir: Io.Dir, generation: u64, previous: u64) !void {
    _ = try testutil.buildFixtureDb(testing.allocator, io, dir, .{
        .generation = generation,
        .previous_generation = previous,
        .built_unix_ns = 1_700_000_000 * std.time.ns_per_s,
        .name_norm_version = format.current_name_norm_version,
        .encoders_version = format.current_encoders_version,
        .base_ecos = &.{
            .{
                .name = "Debian",
                .default_scheme = .dpkg,
                .ecos = &.{.{ .name = "Debian:12", .scheme = .dpkg }},
                .packages = &.{.{
                    .name = "openssl",
                    .runs = &.{.{ .eco_id = 0, .scheme = .dpkg, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "1.1.1n-1" }, .scheme = .dpkg }} }},
                }},
                .advisories = &.{.{ .id = "DSA-1111-1" }},
            },
            .{
                .name = "PyPI",
                .default_scheme = .pep440,
                .name_norm = .{ .casefold = true, .pep503_collapse = true },
                .ecos = &.{.{ .name = "PyPI", .scheme = .pep440 }},
                .packages = &.{.{
                    .name = "django",
                    .runs = &.{.{ .eco_id = 1, .scheme = .pep440, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "4.2.11" }, .scheme = .pep440 }} }},
                }},
                .advisories = &.{.{ .id = "PYSEC-4444-4" }},
            },
        },
    });
}

/// Every shard of `db_dir`'s current generation as (base name, shard
/// index, whole-file BLAKE3), arena-owned, sorted by (name, index).
const ShardIdentity = struct { base: []const u8, index: u16, file_blake3: [32]u8 };

fn shardIdentities(arena: std.mem.Allocator, io: Io, db_dir: Io.Dir) ![]ShardIdentity {
    const current = try current_mod.read(io, db_dir);
    var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
    var gen_dir = try db_dir.openDir(io, current_mod.formatGenDir(&gbuf, current.generation), .{});
    defer gen_dir.close(io);
    const bytes = try readManifestBytes(arena, io, gen_dir);
    const m = try manifest_mod.parse(bytes);
    var out: std.ArrayList(ShardIdentity) = .empty;
    for (m.shards) |row| {
        const base = try baseNameOf(m, row.base_eco_id);
        var slug_buf: [names_mod.max_name_len]u8 = undefined;
        var eco_dir = try gen_dir.openDir(io, ecoSlug(&slug_buf, base), .{});
        defer eco_dir.close(io);
        var fbuf: [shard_file_name_len]u8 = undefined;
        const d = try hashShardFile(io, eco_dir, shardFileName(&fbuf, row.shard_index));
        try out.append(arena, .{ .base = try arena.dupe(u8, base), .index = row.shard_index, .file_blake3 = d.file });
    }
    std.mem.sort(ShardIdentity, out.items, {}, struct {
        fn lessThan(_: void, a: ShardIdentity, b: ShardIdentity) bool {
            return switch (std.mem.order(u8, a.base, b.base)) {
                .lt => true,
                .gt => false,
                .eq => a.index < b.index,
            };
        }
    }.lessThan);
    return out.items;
}

fn expectSameShards(arena: std.mem.Allocator, io: Io, a: Io.Dir, b: Io.Dir) !void {
    const ia = try shardIdentities(arena, io, a);
    const ib = try shardIdentities(arena, io, b);
    try testing.expectEqual(ia.len, ib.len);
    for (ia, ib) |x, y| {
        try testing.expectEqualStrings(x.base, y.base);
        try testing.expectEqual(x.index, y.index);
        try testing.expectEqualSlices(u8, &x.file_blake3, &y.file_blake3);
    }
}

/// Matches the fixture's two vulnerable packages and returns the advisory
/// ids found, arena-owned, in package order.
fn matchIds(arena: std.mem.Allocator, io: Io, db_path: []const u8) ![]const []const u8 {
    var db = try reader.open(testing.allocator, io, db_path, .{});
    defer db.close();
    const packages = [_]types.Package{
        .{ .name = "openssl", .version = "1.1.1m-1", .ecosystem = .debian },
        .{ .name = "openssl", .version = "1.1.1n-1", .ecosystem = .debian },
        .{ .name = "Django", .version = "4.2.10", .ecosystem = .pypi },
    };
    const result = try match_mod.match(arena, testing.allocator, io, &db, &packages, null, .{ .parallel = 1 });
    var ids: std.ArrayList([]const u8) = .empty;
    for (result.findings) |f| {
        for (f.vulns) |v| try ids.append(arena, try std.fmt.allocPrint(arena, "{s}@{s}:{s}", .{ f.package.name, f.package.version, v.id }));
    }
    std.mem.sort([]const u8, ids.items, {}, struct {
        fn lessThan(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.lessThan);
    return ids.items;
}

fn expectNothingPublished(io: Io, db_dir: Io.Dir) !void {
    try testing.expectError(error.FileNotFound, db_dir.access(io, current_mod.current_path, .{}));
    var it = db_dir.iterate();
    while (try it.next(io)) |entry| {
        if (current_mod.parseGenDir(entry.name) != null) return error.OrphanGenerationLeftBehind;
    }
}

test "pack then install from a directory mirror: layout, byte-identical shards, identical matches, idempotent" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();

    const src_db = try openIter(&src_tmp, io);
    try buildSourceDb(io, src_db, 1, 0);
    const key_pair = testKeyPair();

    const packed_ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    try testing.expectEqual(@as(u64, 1), packed_.generation);
    try testing.expectEqual(@as(u32, 2), packed_.shard_count);
    try testing.expectEqual(@as(u32, 2), packed_.shards_written);
    try testing.expectEqual(@as(u32, 0), packed_.shards_present);

    // Layout (spec 008 FR-001).
    const index_bytes = try mirror_tmp.dir.readFileAlloc(io, index_name, arena, .unlimited);
    const index = try std.json.parseFromSliceLeaky(Index, arena, index_bytes, .{});
    try testing.expectEqual(@as(usize, 1), index.generations.len);
    try testing.expectEqual(@as(u64, 1), index.generations[0].seq);
    try testing.expectEqual(format.format_major, index.generations[0].format_major);
    try testing.expectEqual(@as(u32, 2), index.generations[0].shard_count);
    try testing.expectEqualStrings(&keyId(key_pair.public_key), index.key_id);
    try mirror_tmp.dir.access(io, "gen-0000000000000001/MANIFEST.z2m", .{});
    const sig_stat = try mirror_tmp.dir.statFile(io, "gen-0000000000000001/MANIFEST.sig", .{});
    try testing.expectEqual(@as(u64, signature_len + 2 * 32), sig_stat.size);
    {
        var shards = try mirror_tmp.dir.openDir(io, shards_dir_name, .{ .iterate = true });
        defer shards.close(io);
        var it = shards.iterate();
        var n: usize = 0;
        while (try it.next(io)) |e| {
            try testing.expect(std.mem.endsWith(u8, e.name, ".z2s"));
            try testing.expectEqual(@as(usize, 64 + 4), e.name.len);
            n += 1;
        }
        try testing.expectEqual(@as(usize, 2), n);
    }

    // Packing again is a no-op on the shard store.
    const again = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    try testing.expectEqual(@as(u32, 0), again.shards_written);
    try testing.expectEqual(@as(u32, 2), again.shards_present);

    var mirror_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const mirror_path = try tmpPath(&mirror_path_buf, &mirror_tmp);
    const dst_db = try openIter(&dst_tmp, io);
    const installed = try install(gpa, io, mirror_path, dst_db, key_pair.public_key, .{ .parallel = 2 });
    try testing.expectEqual(InstallStatus.installed, installed.status);
    try testing.expectEqual(@as(u64, 1), installed.mirror_generation);
    try testing.expectEqual(@as(u32, 2), installed.shards_total);
    try testing.expectEqual(@as(u32, 2), installed.shards_downloaded);
    try testing.expectEqual(@as(u32, 0), installed.shards_linked);
    try testing.expectEqual(@as(?u64, null), installed.skipped_newer_major);

    try expectSameShards(arena, io, src_db, dst_db);

    // Provenance sidecar + local chain fields.
    {
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try dst_db.openDir(io, current_mod.formatGenDir(&gbuf, installed.generation), .{});
        defer gen_dir.close(io);
        const src = (try readSource(arena, io, gen_dir)).?;
        try testing.expectEqualStrings(mirror_path, src.mirror);
        try testing.expectEqual(@as(u64, 1), src.mirror_generation);
        try testing.expectEqualStrings(index.generations[0].manifest_blake3, src.manifest_blake3);
        const m = try manifest_mod.parse(try readManifestBytes(arena, io, gen_dir));
        try testing.expectEqual(installed.generation, m.header.generation);
        try testing.expectEqual(@as(u64, 0), m.header.previous_generation);
        try testing.expectEqual(@as(u64, 1_700_000_000 * std.time.ns_per_s), m.header.built_unix_ns);
    }

    // Identical match results.
    var src_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var dst_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const src_ids = try matchIds(arena, io, try tmpPath(&src_path_buf, &src_tmp));
    const dst_ids = try matchIds(arena, io, try tmpPath(&dst_path_buf, &dst_tmp));
    try testing.expectEqual(@as(usize, 2), src_ids.len);
    try testing.expectEqual(src_ids.len, dst_ids.len);
    for (src_ids, dst_ids) |a, b| try testing.expectEqualStrings(a, b);
    try testing.expectEqualStrings("Django@4.2.10:PYSEC-4444-4", dst_ids[0]);
    try testing.expectEqualStrings("openssl@1.1.1m-1:DSA-1111-1", dst_ids[1]);

    // A second install of the same generation is a no-op.
    const second = try install(gpa, io, mirror_path, dst_db, key_pair.public_key, .{});
    try testing.expectEqual(InstallStatus.already_current, second.status);
    try testing.expectEqual(installed.generation, second.generation);
    try testing.expectEqual((try current_mod.read(io, dst_db)).generation, installed.generation);
}

test "install: shards already held locally are hard-linked, only changed ones are fetched; index gains an entry" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();
    const src_db = try openIter(&src_tmp, io);
    const dst_db = try openIter(&dst_tmp, io);
    const key_pair = testKeyPair();
    var mirror_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const mirror_path = try tmpPath(&mirror_path_buf, &mirror_tmp);

    try buildSourceDb(io, src_db, 1, 0);
    _ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    const first = try install(gpa, io, mirror_path, dst_db, key_pair.public_key, .{});
    try testing.expectEqual(@as(u32, 2), first.shards_downloaded);

    // Source generation 2: Debian carried forward (hard link, exactly what
    // `update.zig` does on a 304), PyPI rebuilt with a new advisory.
    {
        const bytes1 = blk: {
            var g1 = try src_db.openDir(io, "gen-0000000000000001", .{});
            defer g1.close(io);
            break :blk try readManifestBytes(arena, io, g1);
        };
        const m1 = try manifest_mod.parse(bytes1);
        const claimed = try publish.claimGeneration(io, src_db, 2);
        {
            var g1 = try src_db.openDir(io, "gen-0000000000000001/Debian", .{});
            defer g1.close(io);
            var d2 = try claimed.dir.createDirPathOpen(io, "Debian", .{});
            defer d2.close(io);
            try g1.hardLink("s000.z2s", d2, "s000.z2s", io, .{});
        }
        const built = try testutil.buildShard(gpa, .{
            .base_eco_id = 1,
            .default_scheme = .pep440,
            .name_norm = .{ .casefold = true, .pep503_collapse = true },
            .base_eco_name = "PyPI",
            .name_norm_version = format.current_name_norm_version,
            .encoders_version = format.current_encoders_version,
            .built_generation = 2,
            .built_unix_ns = 1_700_000_100 * std.time.ns_per_s,
            .packages = &.{.{
                .name = "django",
                .runs = &.{.{ .eco_id = 1, .scheme = .pep440, .ranges = &.{.{ .advisory = 0, .bound = .{ .fixed = "4.2.12" }, .scheme = .pep440 }} }},
            }},
            .advisories = &.{.{ .id = "PYSEC-5555-5" }},
        });
        defer gpa.free(built.bytes);
        {
            var p2 = try claimed.dir.createDirPathOpen(io, "PyPI", .{});
            defer p2.close(io);
            try p2.writeFile(io, .{ .sub_path = "s000.z2s", .data = built.bytes });
        }
        const debian_row = m1.shards[m1.base_ecos[0].shard_first];
        const manifest2 = try publish.buildManifestBytes(gpa, .{
            .generation = 2,
            .previous_generation = 1,
            .built_unix_ns = 1_700_000_100 * std.time.ns_per_s,
            .bases = &.{
                .{
                    .name = "Debian",
                    .default_scheme = .dpkg,
                    .status = .carried_forward,
                    .built_generation = 1,
                    .built_unix_ns = 1_700_000_000 * std.time.ns_per_s,
                    .ecos = &.{.{ .name = "Debian:12", .eco_id = 0, .scheme = .dpkg, .advisory_count = 1 }},
                    .shards = &.{debian_row},
                },
                .{
                    .name = "PyPI",
                    .default_scheme = .pep440,
                    .name_norm = 0b11,
                    .status = .fresh,
                    .built_generation = 2,
                    .built_unix_ns = 1_700_000_100 * std.time.ns_per_s,
                    .ecos = &.{.{ .name = "PyPI", .eco_id = 1, .scheme = .pep440, .advisory_count = 1 }},
                    .shards = &.{built.row},
                },
            },
        });
        defer gpa.free(manifest2);
        try publish.publish(io, src_db, claimed, manifest2);
        claimed.dir.close(io);
    }

    const packed2 = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    try testing.expectEqual(@as(u64, 2), packed2.generation);
    try testing.expectEqual(@as(u32, 1), packed2.shards_written);
    try testing.expectEqual(@as(u32, 1), packed2.shards_present);
    {
        const index_bytes = try mirror_tmp.dir.readFileAlloc(io, index_name, arena, .unlimited);
        const index = try std.json.parseFromSliceLeaky(Index, arena, index_bytes, .{});
        try testing.expectEqual(@as(usize, 2), index.generations.len);
        try testing.expectEqual(@as(u64, 1), index.generations[0].seq);
        try testing.expectEqual(@as(u64, 2), index.generations[1].seq);
    }

    const second = try install(gpa, io, mirror_path, dst_db, key_pair.public_key, .{ .gc_grace_ns = 0 });
    try testing.expectEqual(InstallStatus.installed, second.status);
    try testing.expectEqual(@as(u64, 2), second.mirror_generation);
    try testing.expectEqual(@as(u32, 1), second.shards_downloaded);
    try testing.expectEqual(@as(u32, 1), second.shards_linked);
    try testing.expectEqual(first.generation + 1, second.generation);
    try expectSameShards(arena, io, src_db, dst_db);
    {
        var gbuf: [current_mod.gen_dir_name_len]u8 = undefined;
        var gen_dir = try dst_db.openDir(io, current_mod.formatGenDir(&gbuf, second.generation), .{});
        defer gen_dir.close(io);
        const m = try manifest_mod.parse(try readManifestBytes(arena, io, gen_dir));
        try testing.expectEqual(first.generation, m.header.previous_generation);
    }
    var dst_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const ids = try matchIds(arena, io, try tmpPath(&dst_path_buf, &dst_tmp));
    try testing.expectEqual(@as(usize, 2), ids.len);
    try testing.expectEqualStrings("Django@4.2.10:PYSEC-5555-5", ids[0]);
}

// --- loopback HTTP mirror ------------------------------------------------

/// Serves a mirror directory over HTTP with `Range` support; optionally
/// truncates one response (first request for `truncate_once`) halfway
/// through its body to simulate a dropped connection. Runs until a
/// request for `/__stop`.
const HttpMirror = struct {
    server: net.Server,
    root: Io.Dir,
    group: Io.Group = .init,
    truncate_once: ?[]const u8 = null,
    truncated: bool = false,
    range_requests: usize = 0,
    last_range_buf: [64]u8 = undefined,
    last_range_len: usize = 0,
    err: ?anyerror = null,
    base_url: []const u8,

    fn start(arena: std.mem.Allocator, io: Io, root: Io.Dir) !*HttpMirror {
        const self = try arena.create(HttpMirror);
        var addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try addr.listen(io, .{ .reuse_address = true });
        self.* = .{ .server = server, .root = root, .base_url = try std.fmt.allocPrint(arena, "http://127.0.0.1:{d}", .{server.socket.address.getPort()}) };
        return self;
    }

    fn serve(self: *HttpMirror, io: Io) void {
        self.group.concurrent(io, serveLoop, .{ self, io }) catch self.group.async(io, serveLoop, .{ self, io });
    }

    fn serveLoop(self: *HttpMirror, io: Io) void {
        while (true) {
            const should_stop = self.serveOne(io) catch |err| {
                self.err = err;
                return;
            };
            if (should_stop) return;
        }
    }

    fn serveOne(self: *HttpMirror, io: Io) !bool {
        var stream = try self.server.accept(io);
        defer stream.close(io);
        var recv_buffer: [8192]u8 = undefined;
        var send_buffer: [8192]u8 = undefined;
        var conn_reader = stream.reader(io, &recv_buffer);
        var conn_writer = stream.writer(io, &send_buffer);
        var http_server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);
        var request = try http_server.receiveHead();
        const target = request.head.target;
        if (std.mem.eql(u8, target, "/__stop")) {
            try request.respond("", .{ .keep_alive = false });
            return true;
        }
        const rel = if (target.len > 0 and target[0] == '/') target[1..] else target;
        const body = self.root.readFileAlloc(io, rel, testing.allocator, .unlimited) catch {
            try request.respond("", .{ .status = .not_found, .keep_alive = false });
            return false;
        };
        defer testing.allocator.free(body);

        var range_start: usize = 0;
        {
            var it = request.iterateHeaders();
            while (it.next()) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, "range") and std.mem.startsWith(u8, h.value, "bytes=") and std.mem.endsWith(u8, h.value, "-")) {
                    range_start = try std.fmt.parseInt(usize, h.value["bytes=".len .. h.value.len - 1], 10);
                    self.range_requests += 1;
                    const n = @min(h.value.len, self.last_range_buf.len);
                    @memcpy(self.last_range_buf[0..n], h.value[0..n]);
                    self.last_range_len = n;
                }
            }
        }
        if (range_start > body.len) {
            try request.respond("", .{ .status = .range_not_satisfiable, .keep_alive = false });
            return false;
        }
        const slice = body[range_start..];
        var cr_buf: [96]u8 = undefined;
        const content_range = try std.fmt.bufPrint(&cr_buf, "bytes {d}-{d}/{d}", .{ range_start, body.len - 1, body.len });
        const extra: []const std.http.Header = if (range_start > 0) &.{.{ .name = "Content-Range", .value = content_range }} else &.{};
        const status: std.http.Status = if (range_start > 0) .partial_content else .ok;

        if (self.truncate_once != null and !self.truncated and std.mem.eql(u8, target, self.truncate_once.?)) {
            self.truncated = true;
            var stream_buf: [4096]u8 = undefined;
            var bw = try request.respondStreaming(&stream_buf, .{
                .content_length = slice.len,
                .respond_options = .{ .status = status, .extra_headers = extra, .keep_alive = false },
            });
            try bw.writer.writeAll(slice[0 .. slice.len / 2]);
            try bw.flush();
            return false; // connection closes with the body incomplete
        }
        try request.respond(slice, .{ .status = status, .extra_headers = extra, .keep_alive = false });
        return false;
    }

    fn stop(self: *HttpMirror, io: Io) !void {
        {
            var client: std.http.Client = .{ .allocator = testing.allocator, .io = io };
            defer client.deinit();
            var url_buf: [128]u8 = undefined;
            const uri = try std.Uri.parse(try std.fmt.bufPrint(&url_buf, "{s}/__stop", .{self.base_url}));
            var req = try client.request(.GET, uri, .{});
            defer req.deinit();
            try req.sendBodiless();
            var redirect_buf: [1024]u8 = undefined;
            _ = try req.receiveHead(&redirect_buf);
        }
        try self.group.await(io);
        self.server.deinit(io);
        if (self.err) |err| return err;
    }
};

test "install over loopback HTTP: an interrupted shard download is resumed with Range and verified" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();
    const src_db = try openIter(&src_tmp, io);
    const dst_db = try openIter(&dst_tmp, io);
    const key_pair = testKeyPair();
    try buildSourceDb(io, src_db, 1, 0);
    _ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);

    // Pick the Debian shard's mirror file as the one to truncate once.
    const debian_target = blk: {
        var g1 = try src_db.openDir(io, "gen-0000000000000001", .{});
        defer g1.close(io);
        const m = try manifest_mod.parse(try readManifestBytes(arena, io, g1));
        const row = m.shards[m.base_ecos[0].shard_first];
        var mbuf: [mirror_shard_name_len]u8 = undefined;
        break :blk try std.fmt.allocPrint(arena, "/{s}/{s}", .{ shards_dir_name, mirrorShardName(&mbuf, row.body_blake3) });
    };
    const expected_len = (try mirror_tmp.dir.statFile(io, debian_target[1..], .{})).size;

    var mirror_root = try mirror_tmp.dir.openDir(io, ".", .{});
    defer mirror_root.close(io);
    const srv = try HttpMirror.start(arena, io, mirror_root);
    srv.truncate_once = debian_target;
    srv.serve(io);

    const installed = try install(gpa, io, srv.base_url, dst_db, key_pair.public_key, .{ .parallel = 1 });
    try srv.stop(io);

    try testing.expectEqual(InstallStatus.installed, installed.status);
    try testing.expectEqual(@as(u32, 2), installed.shards_downloaded);
    try testing.expect(srv.truncated);
    try testing.expectEqual(@as(usize, 1), srv.range_requests);
    var want_range_buf: [64]u8 = undefined;
    const want_range = try std.fmt.bufPrint(&want_range_buf, "bytes={d}-", .{expected_len / 2});
    try testing.expectEqualStrings(want_range, srv.last_range_buf[0..srv.last_range_len]);
    try expectSameShards(arena, io, src_db, dst_db);
    // No `.part` leftovers once every shard is in place.
    {
        var parts = try dst_db.openDir(io, part_cache_path, .{ .iterate = true });
        defer parts.close(io);
        var it = parts.iterate();
        try testing.expectEqual(@as(?Io.Dir.Entry, null), try it.next(io));
    }
    var dst_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const ids = try matchIds(arena, io, try tmpPath(&dst_path_buf, &dst_tmp));
    try testing.expectEqual(@as(usize, 2), ids.len);
}

// --- tamper fuzz (spec 008 SC-003) ---------------------------------------

fn copyTree(io: Io, src: Io.Dir, dst: Io.Dir) !void {
    var it = src.iterate();
    while (try it.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                var s = try src.openDir(io, entry.name, .{ .iterate = true });
                defer s.close(io);
                var d = try dst.createDirPathOpen(io, entry.name, .{ .open_options = .{ .iterate = true } });
                defer d.close(io);
                try copyTree(io, s, d);
            },
            .file => try src.copyFile(entry.name, dst, entry.name, io, .{}),
            else => {},
        }
    }
}

fn listFiles(arena: std.mem.Allocator, io: Io, dir: Io.Dir, prefix: []const u8, out: *std.ArrayList([]const u8)) !void {
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        const rel = if (prefix.len == 0) try arena.dupe(u8, entry.name) else try std.fmt.allocPrint(arena, "{s}/{s}", .{ prefix, entry.name });
        switch (entry.kind) {
            .directory => {
                var d = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer d.close(io);
                try listFiles(arena, io, d, rel, out);
            },
            .file => try out.append(arena, rel),
            else => {},
        }
    }
}

test "tamper fuzz: one flipped byte in the manifest, the signature file or any shard rejects the install before publish" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    const src_db = try openIter(&src_tmp, io);
    const key_pair = testKeyPair();
    try buildSourceDb(io, src_db, 1, 0);
    _ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    var mirror_root = try mirror_tmp.dir.openDir(io, ".", .{ .iterate = true });
    defer mirror_root.close(io);

    var targets: std.ArrayList([]const u8) = .empty;
    try listFiles(arena, io, mirror_root, "", &targets);
    var candidates: std.ArrayList([]const u8) = .empty;
    for (targets.items) |t| if (!std.mem.eql(u8, t, index_name)) try candidates.append(arena, t);
    try testing.expectEqual(@as(usize, 4), candidates.items.len); // manifest, sig, 2 shards

    var seed: u64 = 0;
    while (seed < 50) : (seed += 1) {
        var prng = std.Random.DefaultPrng.init(seed);
        const random = prng.random();

        var tampered_tmp = testing.tmpDir(.{});
        defer tampered_tmp.cleanup();
        var tampered_root = try tampered_tmp.dir.openDir(io, ".", .{ .iterate = true });
        defer tampered_root.close(io);
        try copyTree(io, mirror_root, tampered_root);

        const victim = candidates.items[random.uintLessThan(usize, candidates.items.len)];
        const bytes = try tampered_root.readFileAlloc(io, victim, gpa, .unlimited);
        defer gpa.free(bytes);
        const off = random.uintLessThan(usize, bytes.len);
        bytes[off] ^= random.intRangeAtMost(u8, 1, 255);
        try tampered_root.writeFile(io, .{ .sub_path = victim, .data = bytes });

        var dst_tmp = testing.tmpDir(.{});
        defer dst_tmp.cleanup();
        const dst_db = try openIter(&dst_tmp, io);
        var tampered_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const tampered_path = try tmpPath(&tampered_path_buf, &tampered_tmp);

        const result = install(gpa, io, tampered_path, dst_db, key_pair.public_key, .{});
        if (result) |_| {
            std.debug.print("seed {d}: flipping byte {d} of {s} was not rejected\n", .{ seed, off, victim });
            return error.TamperNotRejected;
        } else |err| switch (err) {
            error.ManifestMismatch, error.SignatureInvalid, error.ShardMismatch => {},
            else => {
                std.debug.print("seed {d}: {s} byte {d}: unexpected error {t}\n", .{ seed, victim, off, err });
                return err;
            },
        }
        try expectNothingPublished(io, dst_db);
    }
}

// --- format major, keys ---------------------------------------------------

fn rewriteIndex(arena: std.mem.Allocator, io: Io, mirror_dir: Io.Dir, extra: []const IndexGeneration, keep_existing: bool) !void {
    const bytes = try mirror_dir.readFileAlloc(io, index_name, arena, .unlimited);
    const old = try std.json.parseFromSliceLeaky(Index, arena, bytes, .{});
    var gens: std.ArrayList(IndexGeneration) = .empty;
    if (keep_existing) try gens.appendSlice(arena, old.generations);
    try gens.appendSlice(arena, extra);
    const json = try std.json.Stringify.valueAlloc(arena, Index{ .generations = gens.items, .key_id = old.key_id }, .{});
    try mirror_dir.writeFile(io, .{ .sub_path = index_name, .data = json });
}

test "install: a generation with a newer format major is skipped with a message; none compatible is an error" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();
    const src_db = try openIter(&src_tmp, io);
    const dst_db = try openIter(&dst_tmp, io);
    const key_pair = testKeyPair();
    try buildSourceDb(io, src_db, 1, 0);
    _ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    var mirror_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const mirror_path = try tmpPath(&mirror_path_buf, &mirror_tmp);

    const future: IndexGeneration = .{
        .seq = 99,
        .built_unix = 1_800_000_000,
        .format_major = format.format_major + 1,
        .format_minor = 0,
        .manifest_blake3 = "00" ** 32,
        .manifest_len = 0,
        .shard_count = 0,
        .total_bytes = 0,
    };
    try rewriteIndex(arena, io, mirror_tmp.dir, &.{future}, true);
    const installed = try install(gpa, io, mirror_path, dst_db, key_pair.public_key, .{});
    try testing.expectEqual(InstallStatus.installed, installed.status);
    try testing.expectEqual(@as(u64, 1), installed.mirror_generation);
    try testing.expectEqual(@as(?u64, 99), installed.skipped_newer_major);

    try rewriteIndex(arena, io, mirror_tmp.dir, &.{future}, false);
    var empty_tmp = testing.tmpDir(.{});
    defer empty_tmp.cleanup();
    const empty_db = try openIter(&empty_tmp, io);
    try testing.expectError(error.NoCompatibleGeneration, install(gpa, io, mirror_path, empty_db, key_pair.public_key, .{}));
    try expectNothingPublished(io, empty_db);
}

test "install: no key is refused unless insecure; a different key is rejected by id and by signature" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var src_tmp = testing.tmpDir(.{});
    defer src_tmp.cleanup();
    var mirror_tmp = testing.tmpDir(.{});
    defer mirror_tmp.cleanup();
    var dst_tmp = testing.tmpDir(.{});
    defer dst_tmp.cleanup();
    const src_db = try openIter(&src_tmp, io);
    const dst_db = try openIter(&dst_tmp, io);
    const key_pair = testKeyPair();
    try buildSourceDb(io, src_db, 1, 0);
    _ = try pack(gpa, io, src_db, mirror_tmp.dir, key_pair);
    var mirror_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const mirror_path = try tmpPath(&mirror_path_buf, &mirror_tmp);

    try testing.expectError(error.NoPublicKey, install(gpa, io, mirror_path, dst_db, null, .{}));
    try expectNothingPublished(io, dst_db);

    const other = try Ed25519.KeyPair.generateDeterministic([_]u8{0x07} ** seed_len);
    try testing.expectError(error.KeyIdMismatch, install(gpa, io, mirror_path, dst_db, other.public_key, .{}));
    try expectNothingPublished(io, dst_db);

    // Same key id claimed, wrong signature: strip the id so the check
    // reaches Ed25519 itself.
    {
        const bytes = try mirror_tmp.dir.readFileAlloc(io, index_name, arena, .unlimited);
        const old = try std.json.parseFromSliceLeaky(Index, arena, bytes, .{});
        const json = try std.json.Stringify.valueAlloc(arena, Index{ .generations = old.generations, .key_id = "" }, .{});
        try mirror_tmp.dir.writeFile(io, .{ .sub_path = index_name, .data = json });
    }
    try testing.expectError(error.SignatureInvalid, install(gpa, io, mirror_path, dst_db, other.public_key, .{}));
    try expectNothingPublished(io, dst_db);

    // `--insecure-mirror`: installs without a key.
    const insecure = try install(gpa, io, mirror_path, dst_db, null, .{ .insecure = true });
    try testing.expectEqual(InstallStatus.installed, insecure.status);

    // Key file round trip.
    const encoded = encodeSecretKeyFile(key_pair);
    const decoded = try decodeSecretKeyFile(&encoded);
    try testing.expectEqualSlices(u8, &key_pair.public_key.toBytes(), &decoded.public_key.toBytes());
    try testing.expectError(error.InvalidSecretKey, decodeSecretKeyFile("not a key file\n"));
    const pk = try parsePublicKeyHex(&publicKeyHex(key_pair.public_key));
    try testing.expectEqualSlices(u8, &key_pair.public_key.toBytes(), &pk.toBytes());
    try testing.expectError(error.InvalidPublicKey, parsePublicKeyHex("abc"));
}
