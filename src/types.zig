//! Core data types shared across the scanner.

const std = @import("std");

/// Package ecosystem, used to select the right OSV.dev ecosystem string.
pub const Ecosystem = enum {
    alpine,
    debian,
    rpm,

    /// Ecosystem name as understood by the OSV.dev API.
    /// TODO: append the distro release (e.g. "Alpine:v3.20", "Debian:12"),
    /// detected from /etc/os-release in the image, for more precise matches.
    pub fn osvName(self: Ecosystem) []const u8 {
        return switch (self) {
            .alpine => "Alpine",
            .debian => "Debian",
            .rpm => "Red Hat",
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
