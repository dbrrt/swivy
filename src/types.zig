//! Core data types shared across the scanner.

const std = @import("std");

/// Package ecosystem, used to select the right OSV.dev ecosystem string.
///
/// spec 005 (language ecosystem analyzers) widens this enum in place with
/// the six language ecosystems (`npm`, `pypi`, `maven`, `rubygems`, `go`,
/// `crates_io`) rather than introducing a separate `LangEcosystem` enum
/// alongside it. Two enums would mean `Package` needs either a second
/// optional field (most of the time unset) or a tagged union in place of
/// today's plain `ecosystem: Ecosystem`, and every existing call site that
/// reads `pkg.ecosystem` — starting with `osv.zig`'s `pkg.ecosystem.osvName()`
/// at the one place OS packages currently reach OSV.dev — would need to
/// learn about the split. Widening keeps `Package.ecosystem` a single field
/// and every existing call site (osv.zig, pkgdb.zig, report.zig) unchanged;
/// the only cost is that `Ecosystem` now mixes OS families with language
/// ecosystems in one flat enum, which is fine at this size (9 variants) and
/// matches Constitution VI ("prefer a plain function/type over an
/// abstraction until a second caller exists" — there is no second caller
/// needing the two kept apart).
pub const Ecosystem = enum {
    alpine,
    debian,
    rpm,
    npm,
    pypi,
    maven,
    rubygems,
    go,
    crates_io,

    /// Ecosystem name as understood by the OSV.dev API.
    /// TODO: append the distro release (e.g. "Alpine:v3.20", "Debian:12"),
    /// detected from /etc/os-release in the image, for more precise matches,
    /// for the three OS families (unrelated to the language ecosystems below,
    /// which OSV.dev already names precisely with no release qualifier).
    pub fn osvName(self: Ecosystem) []const u8 {
        return switch (self) {
            .alpine => "Alpine",
            .debian => "Debian",
            .rpm => "Red Hat",
            .npm => "npm",
            .pypi => "PyPI",
            .maven => "Maven",
            .rubygems => "RubyGems",
            .go => "Go",
            .crates_io => "crates.io",
        };
    }

    /// True for the three OS package families (alpine/debian/rpm), whose
    /// OSV.dev ecosystem string should be release-qualified (e.g.
    /// `"Alpine:v3.20"`, from the image's detected `os-release`) rather than
    /// the generic family name `osvName` returns on its own. False for every
    /// language ecosystem (npm, pypi, maven, rubygems, go, crates_io), which
    /// OSV.dev already names precisely with no release qualifier — spec 005
    /// T014: `osv.zig`'s `queryBatch` uses this, per package, to decide
    /// whether an image's detected OS release should override that
    /// package's ecosystem string. Before this, `queryBatch` applied the
    /// release-qualified OS ecosystem to *every* package in the batch
    /// whenever any OS release was detected — silently sending npm/PyPI/Go/
    /// Maven/RubyGems/crates.io packages to OSV.dev under a nonsensical
    /// ecosystem string (e.g. `"Alpine:v3.20"`) on any image that also has
    /// an OS layer, which is the common case (spec.md's node/python/go/java
    /// reference images all layer a language runtime on top of a real OS).
    pub fn isOsFamily(self: Ecosystem) bool {
        return switch (self) {
            .alpine, .debian, .rpm => true,
            .npm, .pypi, .maven, .rubygems, .go, .crates_io => false,
        };
    }
};

/// An installed package discovered in the image.
pub const Package = struct {
    name: []const u8,
    version: []const u8,
    ecosystem: Ecosystem,
    /// rpm epoch, when present. Folded into `version` as `epoch:version-release`
    /// for OSV queries; kept separately so callers can inspect it directly.
    epoch: ?u32 = null,
    /// rpm architecture (e.g. "x86_64"). Empty when not applicable/unknown.
    arch: []const u8 = "",
    /// Source location within the layer that contributed this package (spec
    /// 005 FR-006), e.g. "node_modules/lodash/package.json" or
    /// "usr/lib/app.jar!META-INF/maven/.../pom.properties" for a nested
    /// entry. Empty for OS packages (apk/dpkg/rpm), which don't record a
    /// per-package path today — wave 1-3 callers are not retrofitted beyond
    /// this field gaining a default, so every existing `Package` literal
    /// keeps compiling unchanged and simply reads `path == ""`.
    path: []const u8 = "",
    /// The OSV *source* package name (spec 004 FR-012), when it differs
    /// from `name` and the installed package database recorded one:
    /// dpkg's `Source:` field (Debian/Ubuntu binary packages are often
    /// built from a differently-named source package OSV.dev indexes
    /// advisories under) and apk's `o:` origin field. `null` when the
    /// database has no such field (rpm today; a dpkg/apk record whose
    /// source name equals its binary name) — every OSV.dev/db/match.zig
    /// query then falls back to `name` itself, so this field's absence
    /// never changes query behaviour, only widens it when present.
    source_name: ?[]const u8 = null,
    /// The source package's own version, when dpkg's `Source:` line
    /// carried one in parentheses (`Source: name (version)`) — otherwise
    /// `null`, meaning "use `version`" (apk's origin field never carries a
    /// separate version; the origin and the binary package share one).
    source_version: ?[]const u8 = null,
};

/// A vulnerability reference returned by OSV.dev.
pub const Vulnerability = struct {
    id: []const u8,
    modified: []const u8 = "",
};

/// A vulnerable package together with its known vulnerabilities.
pub const Finding = struct {
    package: Package,
    vulns: []const Vulnerability,
};
