//! z2 — Docker image vulnerability scanner library.
//!
//! Pipeline: export image (`docker save`) → scan layers in parallel for OS
//! package databases → parse installed packages → query OSV.dev in parallel
//! → report findings.

const std = @import("std");

pub const types = @import("types.zig");
pub const osrelease = @import("osrelease.zig");
pub const image = @import("image.zig");
pub const pkgdb = @import("pkgdb.zig");
pub const osv = @import("osv.zig");
pub const scanner = @import("scanner.zig");
pub const metadatasink = @import("metadatasink.zig");
pub const layercache = @import("layercache.zig");
pub const report = @import("report.zig");

test {
    std.testing.refAllDecls(@This());
}
