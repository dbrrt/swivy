//! swivy — Docker image vulnerability scanner library.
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
pub const fswalk = @import("fswalk.zig");
pub const sbom = @import("sbom.zig");
pub const layercache = @import("layercache.zig");
pub const report = @import("report.zig");
pub const policy = @import("policy.zig");
pub const report_cyclonedx = @import("report/cyclonedx.zig");
// SARIF output (spec 006 T009): not yet re-exported from `report.zig`
// itself (that wiring is T011, out of this task's file scope) so this
// flat top-level import is what makes `std.testing.refAllDecls` below
// reach `report/sarif.zig`'s tests -- same reason as the db_*/lang_*
// blocks further down.
pub const report_sarif = @import("report/sarif.zig");

// Local vulnerability database (spec 004). Flat top-level imports, one per
// file, so `std.testing.refAllDecls` below reaches each file's tests --
// mirroring osrelease/metadatasink/layercache above, since Zig 0.16 only
// discovers tests reachable from the test root.
pub const db_format = @import("db/format.zig");
pub const db_current = @import("db/current.zig");
pub const db_manifest = @import("db/manifest.zig");
pub const db_reader = @import("db/reader.zig");
pub const db_match = @import("db/match.zig");
pub const db_names = @import("db/names.zig");
pub const db_cvss = @import("db/cvss.zig");
pub const db_version_scheme = @import("db/version/scheme.zig");
pub const db_version_dpkg = @import("db/version/dpkg.zig");
pub const db_version_rpm = @import("db/version/rpm.zig");
pub const db_version_apk = @import("db/version/apk.zig");
pub const db_version_semver = @import("db/version/semver.zig");
pub const db_version_pep440 = @import("db/version/pep440.zig");
pub const db_version_maven = @import("db/version/maven.zig");
pub const db_version_gem = @import("db/version/gem.zig");
pub const db_version_gomod = @import("db/version/gomod.zig");
pub const db_fetch = @import("db/fetch.zig");
pub const db_zipcd = @import("db/zipcd.zig");
pub const db_partition = @import("db/partition.zig");
pub const db_shard_writer = @import("db/shard_writer.zig");
pub const db_publish = @import("db/publish.zig");
pub const db_update = @import("db/update.zig");
pub const db_cli = @import("db/cli.zig");
pub const db_mirror = @import("db/mirror.zig");
// trivy-db ingestion (spec 013): a new build-time data source, isolated
// under its own directory (plan.md's Structure Decision) since its only
// shared surface with the OSV.dev path is the small set of helpers
// `partition.zig` exports for reuse (`pickCvssCore`, `CvssInfo`,
// `severityClassFromString`, `nativeSchemeForBase`). Flat top-level
// import for the same reason as db_* above: `std.testing.refAllDecls`
// only reaches tests transitively imported from this file.
pub const db_trivydb_bolt = @import("db/trivydb/bolt.zig");
pub const db_trivydb_bolt_fixture_test = @import("db/trivydb/bolt_fixture_test.zig");
pub const db_trivydb_fetch = @import("db/trivydb/fetch.zig");
pub const db_trivydb_ingest = @import("db/trivydb/ingest.zig");
pub const db_trivydb_ingest_test = @import("db/trivydb/ingest_test.zig");
pub const db_trivydb_drive = @import("db/trivydb/drive.zig");
pub const db_trivydb_sidecar = @import("db/trivydb/sidecar.zig");
// Test-only fixture builder (spec 004, `db/testutil.zig`'s own doc
// comment: "the small Zig helper" that writes a whole valid on-disk
// generation straight from `format.zig`'s structs). Re-exported (not just
// imported by `src/db/*.zig`'s own tests) so `tools/db_mp_stress.zig`
// (spec 004 T031, outside this module's own test tree) can reuse it to
// publish a real chain of fixture generations instead of hand-rolling a
// second byte-format encoder.
pub const db_testutil = @import("db/testutil.zig");

// Language ecosystem analyzers (spec 005). Flat top-level imports for the
// same reason as db_* above: `std.testing.refAllDecls` below only reaches
// tests in files transitively imported from this one, and metadatasink.zig
// deliberately does not import src/lang/*.zig itself (see its "Import
// direction" doc comment) — no other file pulls these in yet, since the
// dispatch wiring (constructing a `metadatasink.LangDispatch` from these
// analyzers) is a later integration task, not part of T004-T006.
pub const lang_npm = @import("lang/npm.zig");
pub const lang_pypi = @import("lang/pypi.zig");
pub const lang_go = @import("lang/go.zig");
pub const lang_maven = @import("lang/maven.zig");
pub const lang_gem = @import("lang/gem.zig");
pub const lang_cargo = @import("lang/cargo.zig");

// Wires classifyLang's LangKind to the six analyzers above (spec 005 T013).
// `scanner.zig`/`main.zig` import this directly (not just via this flat
// re-export) to construct a `lang.dispatch.Ctx` per layer task.
pub const lang_dispatch = @import("lang/dispatch.zig");

test {
    std.testing.refAllDecls(@This());
}
