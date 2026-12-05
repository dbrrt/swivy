//! A `zocker.tarwalk.Sink` that classifies package databases, os-release
//! content, and whiteout markers out of one layer's tar stream — the same
//! three rules `scanner.scanLayer` applies today against `std.tar.Iterator`
//! (`image.classifyWhiteout`, the os-release path check, `pkgdb.classify`),
//! just driven by zocker's streaming walker instead. This file replaces
//! only the iteration mechanism, not the classification logic.
//!
//! ## Import direction
//!
//! This file deliberately does NOT import `scanner.zig`, even though the
//! natural request ("write into scanner.LayerSlot") would suggest it should.
//! The dependency has to run `scanner -> metadatasink`: scanner.zig is the
//! one that will construct a `MetadataSink` per layer task and hand
//! `.sink()` to `zocker.tarwalk.walk` (that's the whole point of this file),
//! so scanner.zig must import metadatasink.zig. If metadatasink.zig also
//! imported scanner.zig — to reach a `pub`-exported `LayerSlot`/`FoundDb`/
//! `WhiteoutMarker` — that would be `scanner -> metadatasink -> scanner`, a
//! cycle Zig's module system rejects.
//!
//! So instead, `LayerSlot`, `FoundDb` and `WhiteoutMarker` are defined here,
//! structurally identical to scanner.zig's current (private) types of the
//! same name, with zero dependency on scanner.zig in either direction from
//! this file. Wiring scanner.zig to actually use `metadatasink.LayerSlot`
//! as its per-layer slot type (collapsing the duplicate definition) is
//! scanner.zig's side of the change (spec 003 tasks T006/T007), not this
//! file's — this file only needs to not be the thing that introduces the
//! cycle, and defining its own copy of the shape guarantees that regardless
//! of how scanner.zig ends up wired.
//!
//! ## Allocation
//!
//! Everything here is arena-owned: `MetadataSink.gpa` is expected to be the
//! owning layer task's arena allocator (Constitution II: a concurrent task
//! writes only to its own exclusively-owned slot, from its own arena).
//! `onEntry` never allocates on the path that returns `.skip` — the three
//! classifiers below only allocate when they *match* (a genuine whiteout,
//! a wanted os-release/package-db entry), never while rejecting an entry —
//! so a multi-gigabyte irrelevant file costs one `entry.kind`/path check,
//! not a byte of allocation, and the walker discards its body without ever
//! calling into the sink again for it.

const std = @import("std");
const Io = std.Io;
const zocker = @import("zocker");
const image = @import("image.zig");
const pkgdb = @import("pkgdb.zig");
const types = @import("types.zig");

/// One package database pulled out of a layer. Structurally identical to
/// scanner.zig's private `FoundDb`.
pub const FoundDb = struct {
    kind: pkgdb.DbKind,
    path: []const u8,
    data: []const u8,
    /// Position of the layer that contributed this database, in manifest
    /// (bottom-to-top) order — needed to apply whiteouts correctly.
    layer_index: usize,
};

/// A whiteout marker (`.wh.<name>` or `.wh..wh..opq`) recorded from a layer.
/// Structurally identical to scanner.zig's private `WhiteoutMarker`.
pub const WhiteoutMarker = struct {
    layer_index: usize,
    kind: image.WhiteoutKind,
    /// For `.file`: the deleted path. For `.opaque_dir`: the directory whose
    /// lower-layer contents are all deleted (trailing slash included).
    path: []const u8,
};

/// Everything one layer task collects. All slices are owned by whatever
/// arena `MetadataSink.gpa` allocates from — the caller (scanner.zig's
/// per-layer task) owns the arena itself and frees it after merging.
/// Structurally identical to scanner.zig's private `LayerSlot`, minus the
/// arena and error fields, which stay the caller's concern.
pub const LayerSlot = struct {
    dbs: std.ArrayList(FoundDb) = .empty,
    whiteouts: std.ArrayList(WhiteoutMarker) = .empty,
    /// Raw content of this layer's `etc/os-release` or `usr/lib/os-release`
    /// entry, if any.
    os_release_data: ?[]const u8 = null,
    /// Packages produced by language-ecosystem analyzers (spec 005) for
    /// entries this layer's `MetadataSink` recognised via `classifyLang`/the
    /// executable-candidate check and handed to `LangDispatch.call`. Empty
    /// whenever `MetadataSink.lang_dispatch` is `null` — see that field's
    /// doc comment — not just when no language manifest was found.
    lang_packages: std.ArrayList(types.Package) = .empty,
};

// --- language ecosystem classification/dispatch contract (spec 005) ----
//
// This section defines *only* the recognition/dispatch contract the
// Analyzers phase (spec 005 tasks T004+, `src/lang/*.zig`) builds against.
// It deliberately does not implement a single analyzer and does not import
// `src/lang/*.zig` — see this file's top doc comment's "Import direction"
// section for why metadatasink.zig never imports the thing that will end up
// depending on it (here: a future `src/lang/*.zig` -> metadatasink.zig
// dependency would be fine on its own, but there is no reason for this file
// to know the analyzer files exist at all; the caller supplies a
// `LangDispatch` instead, so this file only depends on `types.Package`).

/// Which language-ecosystem manifest shape a classified path or streamed
/// entry matches. `go_binary` and `cargo_binary` are never returned by
/// `classifyLang` (path alone can't tell — see its doc comment); they are
/// only ever passed to `LangDispatch.call` from `MetadataSink.onStreamed`,
/// once the entry's executable bit and its streamed content's magic bytes
/// have both said "plausibly a Go or Rust binary".
pub const LangKind = enum {
    npm_lockfile,
    npm_package_json,
    pypi_dist_info,
    pypi_requirements,
    go_binary,
    jar,
    gemfile_lock,
    gemspec,
    cargo_binary,
};

/// Which analyzer families `--scanners` can enable/disable (spec 005 T003,
/// FR-007). `os` is accepted as a token for symmetry with Trivy's own
/// `--scanners` flag and with the "os|<comma-list>" default described in
/// this wave's plan, but it is a no-op here: whiteout/os-release/pkgdb
/// classification (the three existing classifiers below) is unconditional
/// and never consults `MetadataSink.scanners` — only language-manifest
/// recognition does. `--scanners os` therefore reads as "OS packages only",
/// which is exactly what it does: with no language scanner in the set,
/// `wantsLang` never matches anything, so `.stream` is never returned for a
/// language-manifest path/binary candidate, and the language classifier
/// costs a handful of string compares per entry, nothing more (same
/// zero-allocation-on-skip property the existing three classifiers have).
pub const Scanner = enum { os, npm, pypi, go, maven, rubygems, cargo };

/// A set of enabled `Scanner`s. Default (`MetadataSink.scanners`'s default)
/// is `.initFull()` — "everything", matching `--scanners`'s documented
/// default in main.zig.
pub const Scanners = std.EnumSet(Scanner);

fn scannerFor(kind: LangKind) Scanner {
    return switch (kind) {
        .npm_lockfile, .npm_package_json => .npm,
        .pypi_dist_info, .pypi_requirements => .pypi,
        .go_binary => .go,
        .jar => .maven,
        .gemfile_lock, .gemspec => .rubygems,
        .cargo_binary => .cargo,
    };
}

/// Recognises a language-manifest path shape and says which `LangKind`
/// applies, with no access to the entry's content or permission bits — a
/// pure function of the path, exactly like `pkgdb.classify`. Returns `null`
/// for anything that isn't one of the recognised shapes, including every
/// path that could be a Go or Rust binary: unlike a lockfile or a `.jar`,
/// nothing about a binary's *path* says so (spec.md's clarification on this
/// exact question) — `MetadataSink.onEntry` instead treats any regular file
/// with an executable permission bit as a *candidate*, and
/// `MetadataSink.onStreamed` confirms it by sniffing the streamed content's
/// leading bytes for an ELF or Mach-O magic number before ever calling
/// `LangDispatch.call` with `.go_binary`/`.cargo_binary`.
pub fn classifyLang(path: []const u8) ?LangKind {
    const p = if (std.mem.startsWith(u8, path, "./")) path[2..] else path;
    if (p.len == 0) return null;

    if (matchesNamedFile(p, "package-lock.json")) return .npm_lockfile;
    if (isNodeModulesPackageJson(p)) return .npm_package_json;
    if (std.mem.endsWith(u8, p, ".dist-info/METADATA")) return .pypi_dist_info;
    if (matchesNamedFile(p, "requirements.txt")) return .pypi_requirements;
    if (matchesNamedFile(p, "Gemfile.lock")) return .gemfile_lock;
    if (isSpecificationsGemspec(p)) return .gemspec;
    if (std.mem.endsWith(u8, p, ".jar") or std.mem.endsWith(u8, p, ".war") or std.mem.endsWith(u8, p, ".ear"))
        return .jar;

    return null;
}

/// True when `p` is exactly `name` or ends with `"/" ++ name` — "any depth"
/// per spec.md's acceptance scenarios (`package-lock.json`,
/// `requirements.txt` and `Gemfile.lock` can all live at the image root or
/// nested arbitrarily deep under an app directory). Also reused by
/// `MetadataSink`'s `--skip-files` matching, which wants the same
/// "this exact file, wherever it lives" semantics.
fn matchesNamedFile(p: []const u8, name: []const u8) bool {
    if (std.mem.eql(u8, p, name)) return true;
    if (p.len > name.len and std.mem.endsWith(u8, p, name) and p[p.len - name.len - 1] == '/') return true;
    return false;
}

/// `node_modules/<name>/package.json` or `node_modules/@scope/<name>/package.json`,
/// at any depth (so a nested `node_modules/a/node_modules/b/package.json`
/// still matches, classified as package `b` — `lastIndexOf` finds the
/// innermost `node_modules/`). Rejects `node_modules/package.json` itself
/// (no package directory in between) and anything nested deeper than a
/// scope, e.g. a file *inside* an installed package's own directory tree
/// such as `node_modules/lodash/lib/index.js` or
/// `node_modules/lodash/node_modules/x/package.json` (that one matches too,
/// correctly, via the same `lastIndexOf` reasoning above).
fn isNodeModulesPackageJson(p: []const u8) bool {
    const suffix = "/package.json";
    if (!std.mem.endsWith(u8, p, suffix)) return false;
    const marker = "node_modules/";
    const idx = std.mem.lastIndexOf(u8, p, marker) orelse return false;
    const rest = p[idx + marker.len .. p.len - "package.json".len]; // e.g. "lodash/" or "@scope/name/"
    if (rest.len == 0) return false;
    const slashes = std.mem.count(u8, rest, "/");
    return slashes == 1 or (slashes == 2 and rest[0] == '@');
}

/// `specifications/<name>.gemspec` or `specifications/default/<name>.gemspec`
/// — the file must sit directly inside a `specifications/` directory (any
/// depth) or its `default/` subdirectory, not further nested. `default/`
/// holds the gems Ruby itself ships (`json`, `psych`, `resolv`, `uri`, ...,
/// 60-odd on ruby:3.3), which get CVEs like any other gem and which Trivy
/// inventories too; spec 007 T005 found swivy skipping all of them.
fn isSpecificationsGemspec(p: []const u8) bool {
    if (!std.mem.endsWith(u8, p, ".gemspec")) return false;
    const marker = "specifications/";
    const idx = std.mem.lastIndexOf(u8, p, marker) orelse return false;
    var rest = p[idx + marker.len ..];
    if (std.mem.startsWith(u8, rest, "default/")) rest = rest["default/".len..];
    return rest.len > ".gemspec".len and std.mem.indexOfScalar(u8, rest, '/') == null;
}

/// Sniffs the leading bytes of a fully-streamed entry for an ELF or Mach-O
/// magic number. Only called on entries `onEntry` already flagged as
/// `.binary_candidate` (regular file, executable permission bit set) — this
/// narrows that heuristic down before ever calling `LangDispatch.call`, so a
/// `+x` shell script or other non-binary executable never reaches a Go/Rust
/// analyzer.
fn looksLikeElfOrMachO(data: []const u8) bool {
    if (data.len < 4) return false;
    if (std.mem.eql(u8, data[0..4], "\x7fELF")) return true;
    const magics = [_][4]u8{
        .{ 0xFE, 0xED, 0xFA, 0xCE }, // Mach-O 32-bit, big-endian
        .{ 0xCE, 0xFA, 0xED, 0xFE }, // Mach-O 32-bit, little-endian
        .{ 0xFE, 0xED, 0xFA, 0xCF }, // Mach-O 64-bit, big-endian
        .{ 0xCF, 0xFA, 0xED, 0xFE }, // Mach-O 64-bit, little-endian
        .{ 0xCA, 0xFE, 0xBA, 0xBE }, // Mach-O universal ("fat") binary, big-endian
        .{ 0xBE, 0xBA, 0xFE, 0xCA }, // Mach-O universal ("fat") binary, little-endian
    };
    for (magics) |m| if (std.mem.eql(u8, data[0..4], &m)) return true;
    return false;
}

/// Caller-supplied dispatch from a recognised `LangKind` to the analyzer
/// that parses it (spec 005 plan.md's `src/lang/*.zig`, wired up by a later
/// integration phase — see this section's header comment for why
/// metadatasink.zig itself never imports those files). `call` receives the
/// entry's full content already buffered in `gpa` (the same per-layer arena
/// every other `MetadataSink`-collected slice lives in — an analyzer's
/// returned `[]types.Package` and everything it points to must be allocated
/// from that same `gpa`, not a scratch allocator, since nothing here copies
/// it again before appending to `LayerSlot.lang_packages`).
///
/// A known, documented limit of *this* phase's contract: `data` is the
/// whole entry, buffered by `MetadataSink.current` exactly like a pkgdb
/// database already is. That is fine for a lockfile or a `pom.properties`,
/// but it means a `.jar`/`.go_binary`/`.cargo_binary` candidate is fully
/// buffered before `call` ever runs — FR-003/FR-004's "read only the
/// relevant range/central directory, don't load the whole binary" is a
/// property the *analyzer* must still deliver against a real image (large
/// binaries, large jars), which will most likely need a follow-up change
/// here (e.g. handing those two/three kinds a seekable reader over the
/// entry instead of a pre-buffered slice) once `src/lang/go.zig` and
/// `src/lang/maven.zig` land. Nothing in `LangKind`/`classifyLang` needs to
/// change for that follow-up — only `onStreamed`'s dispatch call for those
/// specific kinds would.
pub const LangDispatch = struct {
    ctx: *anyopaque,
    call: *const fn (ctx: *anyopaque, kind: LangKind, path: []const u8, gpa: std.mem.Allocator, data: []const u8) anyerror![]types.Package,
    /// Called once, after every entry in the layer has been offered to
    /// `call` — wired to `zocker.tarwalk.Sink.VTable.onEnd`, which fires
    /// once per `walk` call (once per layer, whether that layer came from a
    /// `docker save` tarball, an OCI-layout blob, or a registry pull — all
    /// three drive the same `walk`). This is where a dispatcher with
    /// cross-entry state (spec 005 T013's integration: `lang/npm.zig`'s
    /// `Resolver`, which can only resolve the lockfile-vs-node_modules
    /// preference once every `package-lock.json` *and* every
    /// `node_modules/*/package.json` in the layer has been seen — see that
    /// type's doc comment) appends its merged result into `slot` at the
    /// right time. `null` — the default — when the dispatcher has no
    /// cross-entry state to flush (every ecosystem except npm).
    finish: ?*const fn (ctx: *anyopaque, gpa: std.mem.Allocator, slot: *LayerSlot) anyerror!void = null,
};

/// What `MetadataSink.onEntry` remembers about the entry it just told the
/// walker to stream, so `onStreamed` (which only gets the same `Entry`
/// back, not this sink's own reasoning) knows how to finish classifying it.
const PendingLang = union(enum) {
    /// `classifyLang` (or the pkgdb/os-release classifiers, handled
    /// separately) already named the exact kind from the path alone.
    manifest: LangKind,
    /// A regular file with an executable permission bit and no manifest
    /// path shape — confirmed as `.go_binary`/`.cargo_binary` (or rejected)
    /// only once `onStreamed` can sniff its content.
    binary_candidate,
};

/// A `zocker.tarwalk.Sink` over one layer's tar stream. One instance per
/// layer task: `slot` is written only by this instance (Constitution II),
/// and `current` is a single reused `Io.Writer.Allocating` — reset before
/// each entry this sink decides to stream, and handed off (via
/// `toOwnedSlice`) to `slot` when that entry finishes.
pub const MetadataSink = struct {
    gpa: std.mem.Allocator,
    layer_index: usize,
    slot: *LayerSlot,
    current: Io.Writer.Allocating,
    /// Set by `onEntry` for whatever entry is currently being streamed for
    /// a language-manifest reason; consumed and cleared by `onStreamed`.
    /// `null` at every other time, including while a whiteout/os-release/
    /// pkgdb entry streams — those are recognised independently by
    /// re-running their own cheap classifiers in `onStreamed`, exactly as
    /// before this field existed.
    pending_lang: ?PendingLang = null,

    /// Caller-supplied analyzer dispatch (spec 005 T002). `null` — the
    /// default, and this phase's only wiring, since `src/lang/*.zig` don't
    /// exist yet (see `LangDispatch`'s doc comment) — means language
    /// manifests are still fully recognised (`onEntry` still returns
    /// `.stream`, `classifyLang`/the binary-candidate check still run) but
    /// `onStreamed` produces no packages for them: `LayerSlot.lang_packages`
    /// stays empty either way, so a caller/test can tell "no dispatch wired"
    /// apart from "no language manifests found" only by checking whether
    /// `classifyLang`/the constructed `MetadataSink`'s behavior otherwise
    /// recognised anything — which is exactly what this file's own tests
    /// below do directly against `classifyLang`, without needing a real
    /// dispatch table.
    lang_dispatch: ?LangDispatch = null,
    /// Which analyzer families are enabled (`--scanners`, spec 005 T003).
    /// Default: everything. Never gates the whiteout/os-release/pkgdb
    /// classifiers — see `Scanner`'s doc comment.
    scanners: Scanners = Scanners.initFull(),
    /// Directory prefixes language-manifest classification ignores
    /// entirely (`--skip-dirs`, spec 005 T003/FR-007) — a skipped path never
    /// reaches `classifyLang` or the binary-candidate check, so it costs
    /// nothing beyond the prefix comparisons themselves. Never affects
    /// whiteout/os-release/pkgdb classification.
    skip_dirs: []const []const u8 = &.{},
    /// Exact file paths (or bare filenames, matched at any depth like
    /// `classifyLang`'s own named-file matches) language-manifest
    /// classification ignores entirely (`--skip-files`, spec 005
    /// T003/FR-007).
    skip_files: []const []const u8 = &.{},

    pub fn init(gpa: std.mem.Allocator, layer_index: usize, slot: *LayerSlot) MetadataSink {
        return .{
            .gpa = gpa,
            .layer_index = layer_index,
            .slot = slot,
            .current = .init(gpa),
        };
    }

    pub fn sink(self: *MetadataSink) zocker.tarwalk.Sink {
        return .{ .ctx = self, .vtable = &vtable };
    }

    const vtable: zocker.tarwalk.Sink.VTable = .{
        .onEntry = onEntry,
        .onStreamed = onStreamed,
        .onEnd = onEnd,
    };

    fn onEntry(ctx: *anyopaque, entry: *const zocker.tarwalk.Entry) anyerror!zocker.tarwalk.Action {
        const self: *MetadataSink = @ptrCast(@alignCast(ctx));

        // scanLayer only ever classifies regular files (whiteout markers,
        // os-release, and package databases are all plain files); dirs,
        // symlinks and hardlinks are skipped before any classifier runs.
        if (entry.kind != .file) return .skip;

        if (try image.classifyWhiteout(self.gpa, entry.path)) |wh| {
            try self.slot.whiteouts.append(self.gpa, .{
                .layer_index = self.layer_index,
                .kind = wh.kind,
                .path = wh.path,
            });
            return .skip;
        }

        if (isWantedOsRelease(entry.path, self.slot.os_release_data != null) or
            pkgdb.classify(entry.path) != null)
        {
            self.current.clearRetainingCapacity();
            return .{ .stream = &self.current.writer };
        }

        if (self.wantsLang(entry)) |pending| {
            self.pending_lang = pending;
            self.current.clearRetainingCapacity();
            return .{ .stream = &self.current.writer };
        }

        return .skip;
    }

    fn onStreamed(ctx: *anyopaque, entry: *const zocker.tarwalk.Entry) anyerror!void {
        const self: *MetadataSink = @ptrCast(@alignCast(ctx));
        const data = try self.current.toOwnedSlice();

        if (isWantedOsRelease(entry.path, self.slot.os_release_data != null)) {
            self.slot.os_release_data = data;
            return;
        }

        if (pkgdb.classify(entry.path)) |kind| {
            try self.slot.dbs.append(self.gpa, .{
                .kind = kind,
                .path = try self.gpa.dupe(u8, entry.path),
                .data = data,
                .layer_index = self.layer_index,
            });
            return;
        }

        // The only remaining reason `onEntry` returns `.stream` is a
        // language-manifest/binary-candidate match, so `pending_lang`
        // cannot be null here.
        const pending = self.pending_lang.?;
        self.pending_lang = null;
        switch (pending) {
            .manifest => |kind| try self.dispatchLang(kind, entry.path, data),
            .binary_candidate => {
                // Confirm with content now that it's available; an
                // executable-bit file that isn't actually ELF/Mach-O (a
                // shell script, say) was never a real candidate — drop it
                // with no packages, no error (Constitution IV: tolerant of
                // malformed/irrelevant records, not just malformed ones).
                if (looksLikeElfOrMachO(data)) {
                    if (self.scanners.contains(.go)) try self.dispatchLang(.go_binary, entry.path, data);
                    if (self.scanners.contains(.cargo)) try self.dispatchLang(.cargo_binary, entry.path, data);
                }
            },
        }
    }

    /// Decides whether `entry` should stream for a language-ecosystem
    /// reason, and if so, what `onStreamed` should do once it has the
    /// content. Returns `null` fast (no allocation, no content read) for
    /// every entry that isn't a manifest match or a binary candidate —
    /// same zero-cost-on-skip property `onEntry`'s other classifiers have.
    fn wantsLang(self: *MetadataSink, entry: *const zocker.tarwalk.Entry) ?PendingLang {
        if (classifyLang(entry.path)) |kind| {
            if (self.scanners.contains(scannerFor(kind)) and !self.isLangPathSkipped(entry.path))
                return .{ .manifest = kind };
            return null;
        }

        // Not a recognised manifest shape: consider it a Go/Rust binary
        // candidate only when it carries an executable permission bit —
        // the only signal available before any content has been read (see
        // `classifyLang`'s doc comment).
        if (entry.mode & 0o111 != 0 and
            (self.scanners.contains(.go) or self.scanners.contains(.cargo)) and
            !self.isLangPathSkipped(entry.path))
        {
            return .binary_candidate;
        }
        return null;
    }

    /// `--skip-dirs`/`--skip-files` (spec 005 T003): true when `path` sits
    /// under a configured directory prefix, or matches a configured file,
    /// so `wantsLang` can refuse it before any language classification
    /// even runs.
    fn isLangPathSkipped(self: *MetadataSink, path: []const u8) bool {
        for (self.skip_dirs) |raw_dir| {
            var dir = raw_dir;
            if (std.mem.startsWith(u8, dir, "/")) dir = dir[1..];
            while (std.mem.endsWith(u8, dir, "/")) dir = dir[0 .. dir.len - 1];
            if (dir.len == 0) continue;
            if (std.mem.eql(u8, path, dir)) return true;
            if (std.mem.startsWith(u8, path, dir) and path.len > dir.len and path[dir.len] == '/') return true;
        }
        for (self.skip_files) |raw_file| {
            const file = if (std.mem.startsWith(u8, raw_file, "/")) raw_file[1..] else raw_file;
            if (file.len == 0) continue;
            if (matchesNamedFile(path, file)) return true;
        }
        return false;
    }

    /// Hands a language-manifest/binary entry's already-buffered content to
    /// the caller-supplied `lang_dispatch`, appending whatever packages come
    /// back to `slot.lang_packages`. A no-op when `lang_dispatch` is `null`
    /// — see that field's doc comment.
    fn dispatchLang(self: *MetadataSink, kind: LangKind, path: []const u8, data: []const u8) !void {
        const dispatch = self.lang_dispatch orelse return;
        const pkgs = try dispatch.call(dispatch.ctx, kind, path, self.gpa, data);
        try self.slot.lang_packages.appendSlice(self.gpa, pkgs);
    }

    /// `zocker.tarwalk.Sink.VTable.onEnd`: the layer's walk has finished.
    /// Flushes `lang_dispatch.finish`, when both it and `lang_dispatch`
    /// itself are set — see `LangDispatch.finish`'s doc comment.
    fn onEnd(ctx: *anyopaque) anyerror!void {
        const self: *MetadataSink = @ptrCast(@alignCast(ctx));
        const dispatch = self.lang_dispatch orelse return;
        const finish = dispatch.finish orelse return;
        try finish(dispatch.ctx, self.gpa, self.slot);
    }
};

/// Same rule `scanLayer` applies inline: `etc/os-release` always wins;
/// `usr/lib/os-release` only counts while nothing has claimed the slot yet.
/// `already_have` is the caller's `slot.os_release_data != null`, read
/// before this entry could itself have set it — safe because a `MetadataSink`
/// is only ever driven by one `walk` call at a time, sequentially.
fn isWantedOsRelease(path: []const u8, already_have: bool) bool {
    if (std.mem.eql(u8, path, "etc/os-release")) return true;
    if (std.mem.eql(u8, path, "usr/lib/os-release") and !already_have) return true;
    return false;
}

// --- tests -------------------------------------------------------------

const testing = std.testing;

fn writeFile(tw: *std.tar.Writer, path: []const u8, content: []const u8) !void {
    try tw.writeFileBytes(path, content, .{ .mode = 0o644 });
}

fn buildTar(allocator: std.mem.Allocator, write: *const fn (*std.tar.Writer) anyerror!void) ![]u8 {
    var tar: Io.Writer.Allocating = .init(allocator);
    defer tar.deinit();
    var tw: std.tar.Writer = .{ .underlying_writer = &tar.writer };
    try write(&tw);
    try tw.finishPedantically();
    return allocator.dupe(u8, tar.writer.buffered());
}

test "MetadataSink matches scanLayer's classification" {
    const allocator = testing.allocator;
    const big = "z" ** (2 * 1024 * 1024); // 2 MiB irrelevant file.
    const apk_installed =
        \\P:musl
        \\V:1.2.5-r0
        \\
        \\
    ;

    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "usr/bin/irrelevant", big);
            try writeFile(tw, "lib/apk/db/installed", apk_installed);
            try writeFile(tw, "etc/os-release", "ID=alpine\n");
            try writeFile(tw, "var/lib/dpkg/.wh.status", "");
            try writeFile(tw, "usr/bin/also-irrelevant", "noise");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 3, &slot);

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    // Package database: same kind/path/data/layer_index scanLayer would
    // have produced from `std.tar.Iterator` on the same content.
    try testing.expectEqual(@as(usize, 1), slot.dbs.items.len);
    const db = slot.dbs.items[0];
    try testing.expectEqual(pkgdb.DbKind.apk, db.kind);
    try testing.expectEqualStrings("lib/apk/db/installed", db.path);
    try testing.expectEqualStrings(apk_installed, db.data);
    try testing.expectEqual(@as(usize, 3), db.layer_index);

    // os-release.
    try testing.expect(slot.os_release_data != null);
    try testing.expectEqualStrings("ID=alpine\n", slot.os_release_data.?);

    // Whiteout marker: deleted path is the marker's directory + de-prefixed
    // name, exactly what `image.classifyWhiteout` returns.
    try testing.expectEqual(@as(usize, 1), slot.whiteouts.items.len);
    const wh = slot.whiteouts.items[0];
    try testing.expectEqual(image.WhiteoutKind.file, wh.kind);
    try testing.expectEqualStrings("var/lib/dpkg/status", wh.path);
    try testing.expectEqual(@as(usize, 3), wh.layer_index);

    // The two irrelevant files contributed nothing.
    try testing.expectEqual(@as(usize, 1), slot.dbs.items.len);
}

test "MetadataSink prefers etc/os-release over usr/lib/os-release regardless of order" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "usr/lib/os-release", "ID=fallback\n");
            try writeFile(tw, "etc/os-release", "ID=real\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqualStrings("ID=real\n", slot.os_release_data.?);
}

test "MetadataSink opaque-dir whiteout" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "var/lib/.wh..wh..opq", "");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 1, &slot);
    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 1), slot.whiteouts.items.len);
    try testing.expectEqual(image.WhiteoutKind.opaque_dir, slot.whiteouts.items[0].kind);
    try testing.expectEqualStrings("var/lib/", slot.whiteouts.items[0].path);
}

/// Counts bytes requested from a child allocator; used below to prove the
/// `.skip` path does not allocate proportionally to a skipped entry's size.
/// scanner.zig has an equivalent `CountingAllocator`, but it's private, so
/// this is a small local copy for this test (its own doc comment covers
/// why: no dependency on scanner.zig from this file).
const CountingAllocator = struct {
    child: std.mem.Allocator,
    bytes: usize = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const result = self.child.rawAlloc(len, alignment, ret_addr);
        if (result != null) self.bytes += len;
        return result;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ok = self.child.rawResize(memory, alignment, new_len, ret_addr);
        if (ok and new_len > memory.len) self.bytes += new_len - memory.len;
        return ok;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const result = self.child.rawRemap(memory, alignment, new_len, ret_addr);
        if (result != null and new_len > memory.len) self.bytes += new_len - memory.len;
        return result;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "MetadataSink does not allocate proportionally to a skipped entry's size" {
    const allocator = testing.allocator;
    const big_len = 8 * 1024 * 1024; // 8 MiB, all skipped.
    const big = try allocator.alloc(u8, big_len);
    defer allocator.free(big);
    @memset(big, 'q');

    // `buildTar`'s callback is a plain function pointer (no captures), so
    // a runtime-sized body can't flow through it — build the tar by hand.
    var tar_buf: Io.Writer.Allocating = .init(allocator);
    defer tar_buf.deinit();
    {
        var tw: std.tar.Writer = .{ .underlying_writer = &tar_buf.writer };
        try writeFile(&tw, "usr/bin/huge", big);
        try tw.finishPedantically();
    }

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var counter: CountingAllocator = .{ .child = arena };
    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(counter.allocator(), 0, &slot);

    var reader: Io.Reader = .fixed(tar_buf.writer.buffered());
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), slot.dbs.items.len);
    try testing.expectEqual(@as(?[]const u8, null), slot.os_release_data);
    // Nothing was streamed through the sink for the 8 MiB entry, so the
    // sink itself never allocated anywhere near its size — well under 1%
    // of it is generous headroom for the sink's own bookkeeping (there is
    // none on this path, so this should in fact be exactly 0).
    try testing.expect(counter.bytes < big_len / 100);
}

// --- language ecosystem classification/dispatch tests (spec 005 T002) --

test "classifyLang recognises every manifest shape" {
    try testing.expectEqual(LangKind.npm_lockfile, classifyLang("package-lock.json").?);
    try testing.expectEqual(LangKind.npm_lockfile, classifyLang("app/package-lock.json").?);
    try testing.expectEqual(LangKind.npm_lockfile, classifyLang("./package-lock.json").?);

    try testing.expectEqual(LangKind.npm_package_json, classifyLang("node_modules/lodash/package.json").?);
    try testing.expectEqual(LangKind.npm_package_json, classifyLang("app/node_modules/lodash/package.json").?);
    try testing.expectEqual(LangKind.npm_package_json, classifyLang("node_modules/@scope/name/package.json").?);
    // Nested node_modules (a sub-dependency's own package.json): the
    // innermost node_modules/ wins, still classified.
    try testing.expectEqual(
        LangKind.npm_package_json,
        classifyLang("node_modules/a/node_modules/b/package.json").?,
    );
    // Not a package directory in between: rejected.
    try testing.expectEqual(@as(?LangKind, null), classifyLang("node_modules/package.json"));
    // A file inside an installed package, not its manifest: rejected.
    try testing.expectEqual(@as(?LangKind, null), classifyLang("node_modules/lodash/lib/index.js"));

    try testing.expectEqual(LangKind.pypi_dist_info, classifyLang("usr/lib/python3.11/site-packages/Django-4.2.dist-info/METADATA").?);
    try testing.expectEqual(LangKind.pypi_requirements, classifyLang("requirements.txt").?);
    try testing.expectEqual(LangKind.pypi_requirements, classifyLang("app/requirements.txt").?);

    try testing.expectEqual(LangKind.gemfile_lock, classifyLang("Gemfile.lock").?);
    try testing.expectEqual(LangKind.gemfile_lock, classifyLang("app/Gemfile.lock").?);
    try testing.expectEqual(LangKind.gemspec, classifyLang("usr/lib/ruby/gems/3.2/specifications/rake-13.0.6.gemspec").?);
    // Ruby's bundled default gems live one level down (spec 007 T005).
    try testing.expectEqual(LangKind.gemspec, classifyLang("usr/local/lib/ruby/gems/3.3.0/specifications/default/json-2.7.2.gemspec").?);
    // Nested past the specifications/ dir itself (other than default/): rejected.
    try testing.expectEqual(@as(?LangKind, null), classifyLang("specifications/nested/rake.gemspec"));
    try testing.expectEqual(@as(?LangKind, null), classifyLang("specifications/default/nested/rake.gemspec"));
    try testing.expectEqual(@as(?LangKind, null), classifyLang("specifications/default/.gemspec"));

    try testing.expectEqual(LangKind.jar, classifyLang("usr/lib/app/app.jar").?);
    try testing.expectEqual(LangKind.jar, classifyLang("app.war").?);
    try testing.expectEqual(LangKind.jar, classifyLang("app.ear").?);

    // Never returned by classifyLang — path alone can't tell.
    try testing.expectEqual(@as(?LangKind, null), classifyLang("usr/bin/some-go-service"));
    try testing.expectEqual(@as(?LangKind, null), classifyLang("etc/os-release"));
    try testing.expectEqual(@as(?LangKind, null), classifyLang("lib/apk/db/installed"));
}

/// Records every `LangDispatch.call` invocation and hands back one
/// synthetic package per call, so tests can assert both "was the analyzer
/// invoked, with which kind" and "did its output reach `lang_packages`".
const FakeDispatch = struct {
    calls: std.ArrayList(LangKind) = .empty,
    /// Set to true by `finish` when it runs — lets a test assert `onEnd`
    /// actually reached it, and how many times (once per layer walk).
    finish_calls: usize = 0,

    fn call(ctx: *anyopaque, kind: LangKind, path: []const u8, gpa: std.mem.Allocator, data: []const u8) anyerror![]types.Package {
        _ = path;
        _ = data;
        const self: *FakeDispatch = @ptrCast(@alignCast(ctx));
        try self.calls.append(gpa, kind);
        const out = try gpa.alloc(types.Package, 1);
        out[0] = .{ .name = "fake", .version = "0", .ecosystem = .npm };
        return out;
    }

    /// Appends one extra synthetic package of its own straight into `slot`
    /// — standing in for `lang/npm.zig`'s `Resolver.finish`, which does the
    /// same thing with its real merged result.
    fn finish(ctx: *anyopaque, gpa: std.mem.Allocator, slot: *LayerSlot) anyerror!void {
        const self: *FakeDispatch = @ptrCast(@alignCast(ctx));
        self.finish_calls += 1;
        try slot.lang_packages.append(gpa, .{ .name = "from-finish", .version = "0", .ecosystem = .npm });
    }

    fn dispatch(self: *FakeDispatch) LangDispatch {
        return .{ .ctx = self, .call = call };
    }

    fn dispatchWithFinish(self: *FakeDispatch) LangDispatch {
        return .{ .ctx = self, .call = call, .finish = finish };
    }
};

fn writeExecFile(tw: *std.tar.Writer, path: []const u8, content: []const u8) !void {
    try tw.writeFileBytes(path, content, .{ .mode = 0o755 });
}

test "MetadataSink dispatches recognised language manifests and appends results" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
            try writeFile(tw, "node_modules/lodash/package.json", "{}");
            try writeFile(tw, "usr/bin/irrelevant", "noise");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
    try testing.expectEqual(@as(usize, 2), slot.lang_packages.items.len);
}

test "MetadataSink recognises language manifests but produces no packages when lang_dispatch is null" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
            try writeFile(tw, "Gemfile.lock", "GEM\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var ms: MetadataSink = .init(arena, 0, &slot); // lang_dispatch left null

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    // classifyLang itself is exercised directly above; this test only
    // proves onEntry/onStreamed's null-dispatch path is safe and produces
    // nothing, per LangDispatch's doc comment.
    try testing.expectEqual(@as(usize, 0), slot.lang_packages.items.len);
}

test "MetadataSink --scanners gates which LangKinds dispatch" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
            try writeFile(tw, "requirements.txt", "flask==2.0.0\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();
    ms.scanners = Scanners.initOne(.pypi); // npm disabled

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);
    try testing.expectEqual(LangKind.pypi_requirements, fake.calls.items[0]);
}

test "MetadataSink --scanners os disables language classification entirely" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();
    ms.scanners = Scanners.initOne(.os);

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), fake.calls.items.len);
    try testing.expectEqual(@as(usize, 0), slot.lang_packages.items.len);
}

test "MetadataSink --skip-dirs and --skip-files exclude matching paths from language classification" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "app/test/package-lock.json", "{}");
            try writeFile(tw, "app/requirements.txt", "flask==2.0.0\n");
            try writeFile(tw, "Gemfile.lock", "GEM\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();
    ms.skip_dirs = &.{"app/test"};
    ms.skip_files = &.{"requirements.txt"};

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    // Only Gemfile.lock survives both exclusions.
    try testing.expectEqual(@as(usize, 1), fake.calls.items.len);
    try testing.expectEqual(LangKind.gemfile_lock, fake.calls.items[0]);
}

test "MetadataSink dispatches an ELF executable as both go_binary and cargo_binary candidates" {
    const allocator = testing.allocator;
    const elf_bytes = "\x7fELF" ++ "rest of a fake elf binary, content unchecked beyond the magic number";
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeExecFile(tw, "usr/bin/myservice", elf_bytes);
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 2), fake.calls.items.len);
    try testing.expectEqual(LangKind.go_binary, fake.calls.items[0]);
    try testing.expectEqual(LangKind.cargo_binary, fake.calls.items[1]);
}

test "MetadataSink does not treat a non-ELF executable script as a binary candidate" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeExecFile(tw, "usr/bin/run.sh", "#!/bin/sh\necho hi\n");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), fake.calls.items.len);
}

test "MetadataSink calls LangDispatch.finish once after the layer's walk completes" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatchWithFinish();

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 1), fake.finish_calls);
    // One package from `call` (package-lock.json) plus one from `finish`.
    try testing.expectEqual(@as(usize, 2), slot.lang_packages.items.len);
    try testing.expectEqualStrings("from-finish", slot.lang_packages.items[1].name);
}

test "MetadataSink.onEnd is a no-op when lang_dispatch has no finish hook" {
    const allocator = testing.allocator;
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "package-lock.json", "{}");
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch(); // no finish hook

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), fake.finish_calls);
    try testing.expectEqual(@as(usize, 1), slot.lang_packages.items.len);
}

test "MetadataSink does not treat a non-executable file as a binary candidate" {
    const allocator = testing.allocator;
    const elf_bytes = "\x7fELF" ++ "not executable though";
    const tar = try buildTar(allocator, struct {
        fn write(tw: *std.tar.Writer) !void {
            try writeFile(tw, "usr/lib/libsomething.so.1", elf_bytes); // mode 0o644, no +x
        }
    }.write);
    defer allocator.free(tar);

    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var slot: LayerSlot = .{};
    var fake: FakeDispatch = .{};
    var ms: MetadataSink = .init(arena, 0, &slot);
    ms.lang_dispatch = fake.dispatch();

    var reader: Io.Reader = .fixed(tar);
    try zocker.tarwalk.walk(&reader, ms.sink(), null);

    try testing.expectEqual(@as(usize, 0), fake.calls.items.len);
}
