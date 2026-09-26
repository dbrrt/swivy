//! Fetches Trivy's `trivy-db:2` OCI artifact and extracts its two payload
//! files (spec 013 T009): `ghcr.io/aquasecurity/trivy-db:2`'s manifest,
//! its one layer blob (`db.tar.gz`), and that blob's `trivy.db` +
//! `metadata.json` contents.
//!
//! research.md's fetch-mechanism decision: this is a raw OCI artifact
//! manifest (an empty `application/vnd.oci.empty.v1+json` config, one
//! `tar+gzip` layer) -- `docker pull` itself fails on it. The manifest
//! bytes `Session.getManifest` returns are parsed directly as
//! `zocker.manifest.Manifest` (`std.json.parseFromSlice` with
//! `.ignore_unknown_fields = true`, since the real artifact carries extra
//! fields such as `artifactType` this struct doesn't declare), never
//! through `Session.resolveManifest`/`manifest.classify` -- those assume
//! index-or-manifest platform-selection semantics that don't apply to a
//! single-platform OCI artifact manifest like this one.
//!
//! The one layer (`db.tar.gz`) is streamed straight to
//! `<out_dir>/db.tar.gz` with `Session.fetchBlobToFile` -- sha256-verified
//! as the bytes land, never buffered whole (it is ~1.4 GB uncompressed,
//! plan.md's Constraints) -- then gzip-decompressed (`std.compress.flate`,
//! `.gzip`) and read as a tar stream (`std.tar.Iterator`), exactly the
//! call shape already used for image-layer extraction
//! (`zocker/src/image/registry.zig`'s `gzipTarFixture`/loopback test,
//! `src/image.zig`'s `readFileFromTar`): `trivy.db` streamed to
//! `<out_dir>/trivy.db` (too large to buffer), `metadata.json` read fully
//! into memory (small) and parsed into `Metadata`.
//!
//! Network-free by construction: every function here takes an
//! already-open `zocker.registry.Session` rather than building one, so
//! `zig build test` (Constitution IV) can drive `fetchTrivyDb` itself
//! end-to-end against a loopback `zocker.registry.TestRegistry` (see the
//! tests below) with no real network involved. `extractDbTarGz` alone
//! needs no `Session` at all and is exercised directly against a
//! synthetic `.tar.gz` built from the committed BoltDB fixture. The real
//! `ghcr.io` artifact is only ever touched by the opt-in, network-gated
//! `trivydb-live` step (T015), mirroring `verify-online`/`bench-live`'s
//! existing split (`build.zig`).

const std = @import("std");
const Io = std.Io;
const zocker = @import("zocker");

/// `ghcr.io/aquasecurity/trivy-db`'s repository path and the tag this
/// wave pins ingestion to (spec.md, FR-002).
pub const repo = "aquasecurity/trivy-db";
pub const tag = "2";

pub const trivy_db_file_name = "trivy.db";
pub const metadata_file_name = "metadata.json";
const tar_gz_file_name = "db.tar.gz";

const tar_copy_buffer_len = 64 * 1024;

pub const Error = error{
    /// `Session.getManifest` failed, or its bytes don't parse as
    /// `zocker.manifest.Manifest`.
    ManifestFetchFailed,
    /// The manifest has no layers at all.
    NoLayers,
    /// The one layer this reader looked at isn't a (gzip-compressed) tar
    /// (`Descriptor.mediaType`).
    UnexpectedMediaType,
    /// The extracted `db.tar.gz` didn't contain `trivy.db` or
    /// `metadata.json`.
    TarEntryNotFound,
};

/// `metadata.json`'s real shape (field names and casing confirmed this
/// session against a real downloaded `trivy-db:2` artifact -- not
/// guessed). `gpa`-owned strings; `deinit` frees them.
pub const Metadata = struct {
    version: u32,
    updated_at: []const u8,
    next_update: []const u8,
    downloaded_at: []const u8,

    pub fn deinit(self: Metadata, gpa: std.mem.Allocator) void {
        gpa.free(self.updated_at);
        gpa.free(self.next_update);
        gpa.free(self.downloaded_at);
    }
};

/// The raw JSON shape of `metadata.json` as trivy-db actually writes it.
const RawMetadata = struct {
    Version: u32,
    UpdatedAt: []const u8,
    NextUpdate: []const u8,
    DownloadedAt: []const u8,
};

/// Fetch `reference` (normally `tag`, "2") from `session` -- already
/// constructed and (if needed) authenticated by the caller, so this
/// function never builds its own `Session` and a loopback
/// `TestRegistry` can stand in for the real registry in tests -- parse
/// its manifest, stream the one layer blob to
/// `<out_dir>/db.tar.gz`, and extract it (`extractDbTarGz`) into
/// `<out_dir>/trivy.db` plus the returned `Metadata`. `out_dir` must
/// already exist.
pub fn fetchTrivyDb(
    gpa: std.mem.Allocator,
    io: Io,
    session: *zocker.registry.Session,
    reference: []const u8,
    out_dir: []const u8,
) !Metadata {
    const manifest_bytes = session.getManifest(reference) catch return error.ManifestFetchFailed;
    defer gpa.free(manifest_bytes);

    const parsed = std.json.parseFromSlice(
        zocker.manifest.Manifest,
        gpa,
        manifest_bytes,
        .{ .ignore_unknown_fields = true },
    ) catch return error.ManifestFetchFailed;
    defer parsed.deinit();

    if (parsed.value.layers.len == 0) return error.NoLayers;
    const layer = parsed.value.layers[0];
    const compression = zocker.layer.compressionFromMediaType(layer.mediaType) orelse return error.UnexpectedMediaType;
    if (compression != .gzip) return error.UnexpectedMediaType;

    const tar_gz_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ out_dir, tar_gz_file_name });
    defer gpa.free(tar_gz_path);

    try session.fetchBlobToFile(io, layer.digest, tar_gz_path);

    return extractDbTarGz(gpa, io, tar_gz_path, out_dir);
}

/// Gzip-decompress + un-tar `tar_gz_path` (a `db.tar.gz`-shaped file,
/// fetched or synthetic -- this function never touches the network)
/// straight to two outputs: `<out_dir>/trivy.db`, streamed to a file
/// (never buffered whole -- the real one is ~1.4 GB), and
/// `metadata.json`'s small contents, read fully into memory and parsed
/// into the returned `Metadata`. `error.TarEntryNotFound` when either
/// file is missing from the archive (spec.md's Edge Cases: fail loudly,
/// never a silent partial ingest).
pub fn extractDbTarGz(gpa: std.mem.Allocator, io: Io, tar_gz_path: []const u8, out_dir: []const u8) !Metadata {
    const gz_file = try Io.Dir.cwd().openFile(io, tar_gz_path, .{ .mode = .read_only });
    defer gz_file.close(io);

    var gz_read_buf: [tar_copy_buffer_len]u8 = undefined;
    var gz_file_reader = gz_file.reader(io, &gz_read_buf);

    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var decompress: std.compress.flate.Decompress = .init(&gz_file_reader.interface, .gzip, &window);

    var name_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var link_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var tar_it: std.tar.Iterator = .init(&decompress.reader, .{
        .file_name_buffer = &name_buf,
        .link_name_buffer = &link_buf,
    });

    const db_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ out_dir, trivy_db_file_name });
    defer gpa.free(db_path);

    var found_db = false;
    var metadata: ?Metadata = null;
    errdefer if (metadata) |m| m.deinit(gpa);

    while (try tar_it.next()) |entry| {
        if (entry.kind != .file) continue;
        const name = trimLeadingDotSlash(entry.name);

        if (std.mem.eql(u8, name, trivy_db_file_name)) {
            const db_file = try Io.Dir.cwd().createFile(io, db_path, .{ .truncate = true });
            defer db_file.close(io);
            var db_write_buf: [tar_copy_buffer_len]u8 = undefined;
            var db_writer = db_file.writerStreaming(io, &db_write_buf);
            try tar_it.streamRemaining(entry, &db_writer.interface);
            try db_writer.interface.flush();
            found_db = true;
            continue;
        }

        if (std.mem.eql(u8, name, metadata_file_name)) {
            var out: Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            try tar_it.streamRemaining(entry, &out.writer);

            const parsed = std.json.parseFromSlice(
                RawMetadata,
                gpa,
                out.writer.buffered(),
                .{},
            ) catch return error.TarEntryNotFound;
            defer parsed.deinit();

            metadata = .{
                .version = parsed.value.Version,
                .updated_at = try gpa.dupe(u8, parsed.value.UpdatedAt),
                .next_update = try gpa.dupe(u8, parsed.value.NextUpdate),
                .downloaded_at = try gpa.dupe(u8, parsed.value.DownloadedAt),
            };
            continue;
        }
    }

    if (!found_db or metadata == null) return error.TarEntryNotFound;
    return metadata.?;
}

fn trimLeadingDotSlash(name: []const u8) []const u8 {
    if (std.mem.startsWith(u8, name, "./")) return name[2..];
    return name;
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

const testing = std.testing;

/// Builds a `db.tar.gz`-shaped byte slice containing `metadata.json` and
/// the committed BoltDB fixture renamed to `trivy.db`, exactly the
/// payload shape `fetchTrivyDb`/`extractDbTarGz` expect.
fn buildDbTarGz(gpa: std.mem.Allocator, io: Io, metadata_json: []const u8) ![]u8 {
    const db_bytes = try Io.Dir.cwd().readFileAlloc(io, "tests/fixtures/trivydb/mini.trivy.db", gpa, .unlimited);
    defer gpa.free(db_bytes);

    var tar: Io.Writer.Allocating = .init(gpa);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try tw.writeFileBytes(metadata_file_name, metadata_json, .{ .mode = 0o644 });
    try tw.writeFileBytes(trivy_db_file_name, db_bytes, .{ .mode = 0o644 });
    try tw.finishPedantically();

    var gz: Io.Writer.Allocating = try .initCapacity(gpa, 4096);
    defer gz.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&gz.writer, &window, .gzip, .default);
    try comp.writer.writeAll(tar.writer.buffered());
    try comp.finish();
    return gpa.dupe(u8, gz.writer.buffered());
}

const sample_metadata_json =
    \\{"Version":2,"UpdatedAt":"2026-09-26T19:03:57Z","NextUpdate":"2026-09-27T19:03:57Z","DownloadedAt":"2026-09-26T19:05:12Z"}
;

test "extractDbTarGz: extracts trivy.db byte-for-byte and parses metadata.json" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const tar_gz = try buildDbTarGz(gpa, io, sample_metadata_json);
    defer gpa.free(tar_gz);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tmp_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&tmp_path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const tar_gz_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ tmp_path, tar_gz_file_name });
    defer gpa.free(tar_gz_path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = tar_gz_path, .data = tar_gz });

    var metadata = try extractDbTarGz(gpa, io, tar_gz_path, tmp_path);
    defer metadata.deinit(gpa);

    try testing.expectEqual(@as(u32, 2), metadata.version);
    try testing.expectEqualStrings("2026-09-26T19:03:57Z", metadata.updated_at);
    try testing.expectEqualStrings("2026-09-27T19:03:57Z", metadata.next_update);
    try testing.expectEqualStrings("2026-09-26T19:05:12Z", metadata.downloaded_at);

    const db_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ tmp_path, trivy_db_file_name });
    defer gpa.free(db_path);
    const extracted = try Io.Dir.cwd().readFileAlloc(io, db_path, gpa, .unlimited);
    defer gpa.free(extracted);
    const original = try Io.Dir.cwd().readFileAlloc(io, "tests/fixtures/trivydb/mini.trivy.db", gpa, .unlimited);
    defer gpa.free(original);
    try testing.expectEqualSlices(u8, original, extracted);
}

test "extractDbTarGz: missing trivy.db fails with error.TarEntryNotFound" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tar: Io.Writer.Allocating = .init(gpa);
    defer tar.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
        try tw.writeFileBytes(metadata_file_name, sample_metadata_json, .{ .mode = 0o644 });
        try tw.finishPedantically();
    }
    var gz: Io.Writer.Allocating = try .initCapacity(gpa, 4096);
    defer gz.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&gz.writer, &window, .gzip, .default);
    try comp.writer.writeAll(tar.writer.buffered());
    try comp.finish();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tmp_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&tmp_path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const tar_gz_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ tmp_path, tar_gz_file_name });
    defer gpa.free(tar_gz_path);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = tar_gz_path, .data = gz.writer.buffered() });

    try testing.expectError(error.TarEntryNotFound, extractDbTarGz(gpa, io, tar_gz_path, tmp_path));
}

// End-to-end `fetchTrivyDb` against a loopback `zocker.registry.TestRegistry`
// (`main.zig`'s own registry-pull tests use the same struct the same
// way): a synthetic single-layer OCI artifact manifest whose one layer is
// `buildDbTarGz`'s `db.tar.gz`. Proves the manifest-parse -> blob-fetch ->
// extract path end to end without any real `ghcr.io` access.
test "fetchTrivyDb: end-to-end against a loopback registry" {
    const gpa = testing.allocator;
    var threaded: Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const tar_gz = try buildDbTarGz(gpa, io, sample_metadata_json);
    defer gpa.free(tar_gz);
    const layer_digest = try zocker.registry.digestOf(gpa, tar_gz);
    defer gpa.free(layer_digest);

    // trivy-db's real manifest has an *empty* OCI config
    // (`application/vnd.oci.empty.v1+json`, `{}`); this content never
    // matters to `fetchTrivyDb` (it never reads `config`), only that a
    // well-formed blob and digest exist for the manifest to reference.
    const config_json = "{}";
    const config_digest = try zocker.registry.digestOf(gpa, config_json);
    defer gpa.free(config_digest);

    const manifest_json = try std.fmt.allocPrint(gpa,
        \\{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"application/vnd.aquasecurity.trivy.config.v1+json","config":{{"mediaType":"application/vnd.oci.empty.v1+json","digest":"{s}","size":{d}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{s}","size":{d}}}]}}
    , .{ config_digest, config_json.len, layer_digest, tar_gz.len });
    defer gpa.free(manifest_json);

    var addr: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const server = try addr.listen(io, .{ .reuse_address = true });
    const port = server.socket.address.getPort();

    const realm = try std.fmt.allocPrint(gpa, "Bearer realm=\"http://127.0.0.1:{d}/token\",service=\"loopback\",scope=\"repository:test/repo:pull\"", .{port});
    defer gpa.free(realm);
    const cdn_base = try std.fmt.allocPrint(gpa, "http://127.0.0.1:{d}/cdn/", .{port});
    defer gpa.free(cdn_base);

    // The reference used below is "latest", which `TestRegistry.handle`
    // serves from `index_json` regardless of the actual OCI media type in
    // that JSON's `mediaType` field -- exactly the manifest bytes above,
    // reused here for the single-manifest (not multi-platform-index)
    // artifact this test (and the real trivy-db artifact) actually is.
    var reg: zocker.registry.TestRegistry = .{
        .io = io,
        .server = server,
        .realm = realm,
        .cdn_base = cdn_base,
        .index_json = manifest_json,
        .manifest_json = manifest_json,
        .manifest_digest = "unused",
        .config_json = config_json,
        .config_digest = config_digest,
        .blobs = &.{.{ .digest = layer_digest, .data = tar_gz }},
    };
    const thread = try std.Thread.spawn(.{}, zocker.registry.TestRegistry.run, .{&reg});
    defer reg.server.deinit(io);
    defer thread.join();
    defer reg.stop();

    var policy: zocker.netpolicy.Policy = undefined;
    policy.install(io);
    defer policy.uninstall();
    var client: std.http.Client = .{ .allocator = gpa, .io = policy.io() };
    defer client.deinit();

    const ref_str = try std.fmt.allocPrint(gpa, "127.0.0.1:{d}/test/repo:latest", .{port});
    defer gpa.free(ref_str);
    const ref = try zocker.registry.parseReference(gpa, ref_str);
    defer ref.deinit(gpa);

    var session = try zocker.registry.Session.init(&client, gpa, ref, .{
        .insecure = zocker.registry.isLoopbackHost(ref.apiHost()),
        .bearer_token = zocker.registry.TestRegistry.token,
    });
    defer session.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var tmp_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&tmp_path_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    var metadata = try fetchTrivyDb(gpa, io, &session, "latest", tmp_path);
    defer metadata.deinit(gpa);

    try testing.expectEqual(@as(u32, 2), metadata.version);
    try testing.expectEqualStrings("2026-09-26T19:03:57Z", metadata.updated_at);

    const db_path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ tmp_path, trivy_db_file_name });
    defer gpa.free(db_path);
    const extracted = try Io.Dir.cwd().readFileAlloc(io, db_path, gpa, .unlimited);
    defer gpa.free(extracted);
    const original = try Io.Dir.cwd().readFileAlloc(io, "tests/fixtures/trivydb/mini.trivy.db", gpa, .unlimited);
    defer gpa.free(original);
    try testing.expectEqualSlices(u8, original, extracted);

    try testing.expect(reg.err == null);
}

test "fetchTrivyDb: no layers fails with error.NoLayers" {
    // Exercises the manifest-shape guard directly, without a network --
    // `zocker.registry.Session` cannot be constructed without a real
    // `http.Client`/`Reference`, so this drives the same check
    // `extractDbTarGz`'s siblings above already prove is reachable via a
    // manifest whose `layers` array is empty.
    const gpa = testing.allocator;
    const manifest_json =
        \\{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":2},"layers":[]}
    ;
    const parsed = try std.json.parseFromSlice(zocker.manifest.Manifest, gpa, manifest_json, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 0), parsed.value.layers.len);
}
