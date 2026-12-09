const std = @import("std");
// Zig 0.16 lets build.zig `@import` its own manifest, so `build.zig.zon`'s
// `.version` is the single source of truth for `swivy --version` (spec 007
// T008, FR-005) — no second copy of the version string anywhere.
const manifest = @import("build.zig.zon");

// Although this function looks imperative, it does not perform the build
// directly and instead it mutates the build graph (`b`) that will be then
// executed by an external runner. The functions in `std.Build` implement a DSL
// for defining build steps and express dependencies between them, allowing the
// build runner to parallelize the build automatically (and the cache system to
// know when a step doesn't need to be re-run).
pub fn build(b: *std.Build) void {
    // Standard target options allow the person running `zig build` to choose
    // what target to build for. Here we do not override the defaults, which
    // means any target is allowed, and the default is native. Other options
    // for restricting supported target set are available.
    const target = b.standardTargetOptions(.{});
    // Standard optimization options allow the person running `zig build` to select
    // between Debug, ReleaseSafe, ReleaseFast, and ReleaseSmall. Here we do not
    // set a preferred release mode, allowing the user to decide how to optimize.
    const optimize = b.standardOptimizeOption(.{});
    // `-Dprofile` builds swivy in ReleaseFast but keeps symbols and frame
    // pointers so `perf record` resolves swivy frames (spec 002, US4).
    const profile = b.option(bool, "profile", "ReleaseFast swivy with symbols and frame pointers kept for perf") orelse false;
    const exe_optimize: std.builtin.OptimizeMode = if (profile) .ReleaseFast else optimize;

    // Version metadata (spec 007 T008, FR-005): `swivy --version` prints
    // `swivy <version> (<sha>)`. The version is `build.zig.zon`'s `.version`
    // (see `manifest` above); the SHA is `-Dgit_sha=<sha>` or, by default,
    // `git rev-parse --short HEAD` run once at configure time, falling back
    // to "unknown" when git or the repository is unavailable (a source
    // tarball, a CI checkout without `.git`). Both reach `src/main.zig` as
    // `@import("build_options")`, and the same generated module is shared
    // by the `release` cross-builds below so every shipped binary reports
    // the same version/SHA pair.
    const git_sha = b.option(
        []const u8,
        "git_sha",
        "Git short SHA embedded in `swivy --version` (default: `git rev-parse --short HEAD` at configure time, else \"unknown\")",
    ) orelse gitShortSha(b);
    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", manifest.version);
    build_options.addOption([]const u8, "git_sha", git_sha);
    const build_options_mod = build_options.createModule();
    // It's also possible to define more custom flags to toggle optional features
    // of this build script using `b.option()`. All defined flags (including
    // target and optimize options) will be listed when running `zig build --help`
    // in this directory.

    // This creates a module, which represents a collection of source files alongside
    // some compilation options, such as optimization mode and linked system libraries.
    // Zig modules are the preferred way of making Zig code available to consumers.
    // addModule defines a module that we intend to make available for importing
    // to our consumers. We must give it a name because a Zig package can expose
    // multiple modules and consumers will need to be able to specify which
    // module they want to access.
    const mod = b.addModule("swivy", .{
        // The root source file is the "entry point" of this module. Users of
        // this module will only be able to access public declarations contained
        // in this file, which means that if you have declarations that you
        // intend to expose to consumers that were defined in other files part
        // of this module, you will have to make sure to re-export them from
        // the root file.
        .root_source_file = b.path("src/root.zig"),
        // Later on we'll use this module as the root module of a test executable
        // which requires us to specify a target.
        .target = target,
    });

    // Streaming registry acquisition (spec 003): corail (`.path = "../corail"`
    // in build.zig.zon) supplies registry pulls and tar streaming. Its
    // build.zig exposes its library surface as a module named "corail" via
    // `b.addModule("corail", ...)` (packages/core/src/lib.zig re-exports the pieces swivy
    // uses: `registry`, `tarwalk`, `layer`, `pull_stream`).
    const corail_dep = b.dependency("corail", .{ .target = target, .optimize = optimize });
    mod.addImport("corail", corail_dep.module("corail"));

    // Here we define an executable. An executable needs to have a root module
    // which needs to expose a `main` function. While we could add a main function
    // to the module defined above, it's sometimes preferable to split business
    // logic and the CLI into two separate modules.
    //
    // If your goal is to create a Zig library for others to use, consider if
    // it might benefit from also exposing a CLI tool. A parser library for a
    // data serialization format could also bundle a CLI syntax checker, for example.
    //
    // If instead your goal is to create an executable, consider if users might
    // be interested in also being able to embed the core functionality of your
    // program in their own executable in order to avoid the overhead involved in
    // subprocessing your CLI tool.
    //
    // If neither case applies to you, feel free to delete the declaration you
    // don't need and to put everything under a single module.
    const exe = b.addExecutable(.{
        .name = "swivy",
        .root_module = b.createModule(.{
            // b.createModule defines a new module just like b.addModule but,
            // unlike b.addModule, it does not expose the module to consumers of
            // this package, which is why in this case we don't have to give it a name.
            .root_source_file = b.path("src/main.zig"),
            // Target and optimization levels must be explicitly wired in when
            // defining an executable or library (in the root module), and you
            // can also hardcode a specific target for an executable or library
            // definition if desireable (e.g. firmware for embedded devices).
            .target = target,
            .optimize = exe_optimize,
            .strip = if (profile) false else null,
            .omit_frame_pointer = if (profile) false else null,
            // List of modules available for import in source files part of the
            // root module.
            .imports = &.{
                // Here "swivy" is the name you will use in your source code to
                // import this module (e.g. `@import("swivy")`). The name is
                // repeated because you are allowed to rename your imports, which
                // can be extremely useful in case of collisions (which can happen
                // importing modules from different packages).
                .{ .name = "swivy", .module = mod },
                // main.zig drives `corail.registry`/`corail.pull_stream`
                // directly (parsing `--platform`, building the sink_factory
                // over the scan's LayerSlot array, calling `pullStream`), so
                // the executable's root module needs its own import too —
                // not just the `swivy` library module's transitive one.
                .{ .name = "corail", .module = corail_dep.module("corail") },
                // Generated at configure time (see `build_options` above):
                // `version` and `git_sha` for `swivy --version`.
                .{ .name = "build_options", .module = build_options_mod },
            },
        }),
    });

    // This declares intent for the executable to be installed into the
    // install prefix when running `zig build` (i.e. when executing the default
    // step). By default the install prefix is `zig-out/` but can be overridden
    // by passing `--prefix` or `-p`.
    b.installArtifact(exe);

    // This creates a top level step. Top level steps have a name and can be
    // invoked by name when running `zig build` (e.g. `zig build run`).
    // This will evaluate the `run` step rather than the default step.
    // For a top level step to actually do something, it must depend on other
    // steps (e.g. a Run step, as we will see in a moment).
    const run_step = b.step("run", "Run the app");

    // This creates a RunArtifact step in the build graph. A RunArtifact step
    // invokes an executable compiled by Zig. Steps will only be executed by the
    // runner if invoked directly by the user (in the case of top level steps)
    // or if another step depends on it, so it's up to you to define when and
    // how this Run step will be executed. In our case we want to run it when
    // the user runs `zig build run`, so we create a dependency link.
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    // By making the run step depend on the default step, it will be run from the
    // installation directory rather than directly from within the cache directory.
    run_cmd.step.dependOn(b.getInstallStep());

    // This allows the user to pass arguments to the application in the build
    // command itself, like this: `zig build run -- arg1 arg2 etc`
    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    // Creates an executable that will run `test` blocks from the provided module.
    // Here `mod` needs to define a target, which is why earlier we made sure to
    // set the releative field.
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });

    // A run step that will run the test executable.
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Creates an executable that will run `test` blocks from the executable's
    // root module. Note that test executables only test one module at a time,
    // hence why we have to create two separate ones.
    const exe_tests = b.addTest(.{
        .root_module = exe.root_module,
    });

    // A run step that will run the second test executable.
    const run_exe_tests = b.addRunArtifact(exe_tests);

    // A top level step for running all tests. dependOn can be called multiple
    // times and since the two run steps do not depend on one another, this will
    // make the two of them run in parallel.
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_exe_tests.step);

    // Benchmark harness (spec 002): a separate executable that drives the swivy
    // binary through its CLI and JSON output. It deliberately does not import
    // the `swivy` module so measurements never depend on swivy internals.
    const bench_exe = b.addExecutable(.{
        .name = "bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(bench_exe);

    // `zig build bench -- <args>` runs the harness from the install prefix so
    // the default `--swivy zig-out/bin/swivy` points at the freshly built binary.
    const bench_step = b.step("bench", "Run the benchmark harness (args after --)");
    const bench_cmd = b.addRunArtifact(bench_exe);
    bench_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        bench_cmd.addArgs(args);
    }
    bench_step.dependOn(&bench_cmd.step);

    // The harness' own unit tests (statistics, budget evaluation, JSON
    // parsing) run offline as part of `zig build test`.
    const bench_tests = b.addTest(.{
        .root_module = bench_exe.root_module,
    });
    const run_bench_tests = b.addRunArtifact(bench_tests);
    test_step.dependOn(&run_bench_tests.step);

    // Opt-in online verification (spec 004 T030, design.md §11 item 10,
    // SC-004): a real `swivy db update` against live OSV.dev, `swivy db
    // verify`, and a local-vs-online findings parity check on the wave-1
    // reference images. Deliberately its own top-level step, never added
    // to `test_step`/`bench_step`: Constitution IV requires `zig build
    // test` to stay offline, and this tool needs real network access to
    // `https://api.osv.dev`. See `tools/verify_online.zig`'s doc comment
    // for the full protocol. Like `bench_exe` above, it only drives the
    // installed `swivy` binary through its CLI and JSON output, never the
    // `swivy` module, so it does not import `mod`.
    const verify_online_exe = b.addExecutable(.{
        .name = "verify-online",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/verify_online.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(verify_online_exe);
    const verify_online_step = b.step(
        "verify-online",
        "Opt-in: real OSV.dev `db update`/`db verify` + local-vs-online parity check on the reference images (spec 004 T030, needs network, NOT part of test/ci)",
    );
    const verify_online_cmd = b.addRunArtifact(verify_online_exe);
    verify_online_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        verify_online_cmd.addArgs(args);
    }
    verify_online_step.dependOn(&verify_online_cmd.step);

    // Opt-in real-artifact check for trivy-db ingestion (spec 013 T015,
    // quickstart.md's "Real-artifact check"): a real fetch + full ingest
    // of `ghcr.io/aquasecurity/trivy-db:2`, `swivy db verify`, and an
    // assertion that `swivy db status --ecosystems` reports a nonzero
    // advisory count for at least one of the real distro bucket names
    // OSV.dev has no equivalent for (`"Red Hat"`/`"wolfi"`). Mirrors
    // `verify-online`'s split exactly: its own top-level step, never
    // added to `test_step`/`bench_step` (Constitution IV — this needs
    // real network access to `ghcr.io`, ~1.4 GB uncompressed, plan.md's
    // Constraints), and drives the installed `swivy` binary through its CLI
    // only, never the `swivy` module, so it does not import `mod` either.
    const trivydb_live_exe = b.addExecutable(.{
        .name = "trivydb-live",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/trivydb_live.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(trivydb_live_exe);
    const trivydb_live_step = b.step(
        "trivydb-live",
        "Opt-in: real trivy-db artifact `db update --source trivy-db`/`db verify`/ecosystem-count check (spec 013 T015, needs network, NOT part of test/ci)",
    );
    const trivydb_live_cmd = b.addRunArtifact(trivydb_live_exe);
    trivydb_live_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        trivydb_live_cmd.addArgs(args);
    }
    trivydb_live_step.dependOn(&trivydb_live_cmd.step);

    // Opt-in multi-process concurrency stress test (spec 004 T031,
    // design.md §11 item 8): re-execs itself as several reader child
    // processes looping open->match->close while the parent publishes
    // ~20 fixture generations with GC grace effectively 0 after each,
    // asserting no reader ever observes a checksum failure, a generation
    // mismatch, or crashes. Deliberately its own top-level step, never
    // added to `test_step`: it exercises `db/reader.zig`/`db/match.zig`/
    // `db/publish.zig` directly (imports `mod`, unlike `bench_exe`/
    // `verify_online_exe` above), and re-execing the actual `zig build
    // test` binary as the reader children would multiply that binary's
    // whole ~330-test run per reader instead of costing only the ~1-2s
    // the stress work itself takes — see `tools/db_mp_stress.zig`'s doc
    // comment for the full rationale. Offline and fast; still opt-in
    // because Constitution IV's "well under a minute" budget for `zig
    // build test` shouldn't have to absorb a test that spawns several OS
    // processes and deliberately GCs in a tight loop.
    const db_mp_stress_exe = b.addExecutable(.{
        .name = "db-mp-stress",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/db_mp_stress.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "swivy", .module = mod },
            },
        }),
    });
    b.installArtifact(db_mp_stress_exe);
    const db_mp_stress_step = b.step(
        "db-mp-stress",
        "Opt-in: multi-process concurrency stress test for Strata's publish/GC/reader path (spec 004 T031, offline, NOT part of test/ci)",
    );
    const db_mp_stress_cmd = b.addRunArtifact(db_mp_stress_exe);
    db_mp_stress_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        db_mp_stress_cmd.addArgs(args);
    }
    db_mp_stress_step.dependOn(&db_mp_stress_cmd.step);

    // Opt-in synthetic 100k-advisory corpus generator + SC-001/002/003/005
    // validation harness (spec 004 T032, design.md §11 item 9): generates a
    // large synthetic OSV-shaped corpus, serves it from a loopback HTTP
    // server (no live network), drives real `swivy db update` child processes
    // at 1 core and N cores via `taskset`, and validates a real `db/match.zig`
    // in-process against the resulting database. Deliberately its own
    // top-level step, never added to `test_step`: it is slow by design (a
    // real end-to-end pipeline run over ~100k advisories) and spawns
    // `taskset`, both squarely outside Constitution IV's "well under a
    // minute, fully offline" budget for `zig build test`/`moon run ci` — see
    // `tools/synth_corpus_bench.zig`'s doc comment for the full protocol.
    // Imports `mod` (unlike `bench_exe`/`verify_online_exe`) because its
    // SC-003 match benchmark links `db/reader.zig`/`db/match.zig` directly,
    // matching design.md §10.4's own "bench gains a match mode that links
    // the library directly".
    const synth_corpus_bench_exe = b.addExecutable(.{
        .name = "synth-corpus-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/synth_corpus_bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "swivy", .module = mod },
            },
        }),
    });
    b.installArtifact(synth_corpus_bench_exe);
    const synth_corpus_bench_step = b.step(
        "synth-corpus-bench",
        "Opt-in: synthetic 100k-advisory corpus + SC-001/002/003/005 validation (spec 004 T032, offline loopback only, NOT part of test/ci)",
    );
    const synth_corpus_bench_cmd = b.addRunArtifact(synth_corpus_bench_exe);
    synth_corpus_bench_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        synth_corpus_bench_cmd.addArgs(args);
    }
    synth_corpus_bench_step.dependOn(&synth_corpus_bench_cmd.step);

    // Opt-in synthetic-tree walk benchmark (spec 009 T011, SC-002):
    // generates a ~500k-file synthetic directory tree and walks it with
    // `src/fswalk.zig`'s real `walkTree` in a fresh child process, reporting
    // wall time and peak RSS against SC-002 (<2s, <200MB on 8 cores).
    // Deliberately its own top-level step, never added to `test_step`, for
    // the same reason as `db_mp_stress_step`/`synth_corpus_bench_step`
    // above: a 500k-file tree generation and walk is squarely outside
    // Constitution IV's "well under a minute" budget for `zig build test`.
    // Imports `mod` because it calls `fswalk.walkTree` directly (in its
    // measured child-process role) rather than driving the `swivy` CLI binary
    // — see `tools/fs_bench.zig`'s own doc comment for the full protocol.
    const fs_bench_exe = b.addExecutable(.{
        .name = "fs-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/fs_bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "swivy", .module = mod },
            },
        }),
    });
    b.installArtifact(fs_bench_exe);
    const fs_bench_step = b.step(
        "fs-bench",
        "Opt-in: synthetic ~500k-file directory walk benchmark against SC-002 (spec 009 T011, offline, NOT part of test/ci)",
    );
    const fs_bench_cmd = b.addRunArtifact(fs_bench_exe);
    fs_bench_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        fs_bench_cmd.addArgs(args);
    }
    fs_bench_step.dependOn(&fs_bench_cmd.step);

    // Trivy parity harness (spec 007 US1, T002-T005): `zig build parity --
    // <args>` pulls the pinned reference images (`bench/parity/images.json`)
    // with Docker, scans each with Trivy and swivy, and diffs inventories and
    // finding ids against `bench/parity/explained.json`. Like `bench_exe`
    // it drives the installed `swivy` binary through its CLI and JSON output;
    // the `swivy` module import is offered (not required) so the diff logic
    // may reuse the library's own JSON/version helpers. Needs Docker,
    // Trivy and network, so the run step is opt-in and NOT part of
    // `test`/`ci` — only its offline unit tests on the recorded fixtures
    // under `bench/parity/testdata/` (T004) join `zig build test`.
    const parity_exe = b.addExecutable(.{
        .name = "parity",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/parity/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "swivy", .module = mod },
            },
        }),
    });
    b.installArtifact(parity_exe);
    const parity_step = b.step(
        "parity",
        "Opt-in: Trivy parity report on the pinned real-world reference images (spec 007 US1, needs Docker + Trivy + network, NOT part of test/ci; args after --)",
    );
    const parity_cmd = b.addRunArtifact(parity_exe);
    parity_cmd.step.dependOn(b.getInstallStep());
    if (b.args) |args| {
        parity_cmd.addArgs(args);
    }
    parity_step.dependOn(&parity_cmd.step);
    const parity_tests = b.addTest(.{
        .root_module = parity_exe.root_module,
    });
    const run_parity_tests = b.addRunArtifact(parity_tests);
    test_step.dependOn(&run_parity_tests.step);

    // Release binaries (spec 007 T009, FR-006, SC-005): `zig build release`
    // cross-compiles swivy in ReleaseFast, stripped, for each shipping target
    // into `dist/<target>/swivy` (git-ignored, written straight into the source
    // tree via `addUpdateSourceFiles` so the layout does not depend on
    // `--prefix`) and then writes `dist/SHA256SUMS` in `sha256sum -c`
    // format (`<hex>  <target>/swivy`, one line per binary, paths relative to
    // `dist/`). The optimize mode is fixed here on purpose: `-Doptimize`
    // must never be able to ship a Debug binary. The linux-musl targets link
    // no libc and are fully static ELF executables; aarch64-macos gets
    // Zig's bundled libSystem stubs and is "static" in the macOS sense
    // (no dylibs beyond the system one). Each target needs its own
    // `corail` dependency instance and `swivy` library module because a
    // module's target is fixed at creation.
    const release_step = b.step(
        "release",
        "Cross-compile stripped ReleaseFast swivy for x86_64-linux-musl, aarch64-linux-musl and aarch64-macos into dist/<target>/swivy and write dist/SHA256SUMS (spec 007 T009)",
    );
    const release_sums = ReleaseSums.create(b);
    for (release_targets) |spec| {
        const rt = b.resolveTargetQuery(spec.query);
        const rel_corail = b.dependency("corail", .{ .target = rt, .optimize = .ReleaseFast });
        const rel_lib = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = rt,
            .optimize = .ReleaseFast,
            .imports = &.{
                .{ .name = "corail", .module = rel_corail.module("corail") },
            },
        });
        const rel_exe = b.addExecutable(.{
            .name = "swivy",
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/main.zig"),
                .target = rt,
                .optimize = .ReleaseFast,
                // Zig's Mach-O `--strip` emits a binary macOS 26 kills with
                // SIGSYS. Linux gets stripped here; the macOS archive is
                // stripped with the system `strip` after the link.
                .strip = spec.query.os_tag != .macos,
                .imports = &.{
                    .{ .name = "swivy", .module = rel_lib },
                    .{ .name = "corail", .module = rel_corail.module("corail") },
                    .{ .name = "build_options", .module = build_options_mod },
                },
            }),
        });
        const rel_path = b.fmt("{s}/swivy", .{spec.dir});
        const copy = b.addUpdateSourceFiles();
        copy.addCopyFileToSource(rel_exe.getEmittedBin(), b.fmt("dist/{s}", .{rel_path}));
        release_sums.add(rel_path, &copy.step);
    }
    release_step.dependOn(&release_sums.step);

    // Just like flags, top level steps are also listed in the `--help` menu.
    //
    // The Zig build system is entirely implemented in userland, which means
    // that it cannot hook into private compiler APIs. All compilation work
    // orchestrated by the build system will result in other Zig compiler
    // subcommands being invoked with the right flags defined. You can observe
    // these invocations when one fails (or you pass a flag to increase
    // verbosity) to validate assumptions and diagnose problems.
    //
    // Lastly, the Zig build system is relatively simple and self-contained,
    // and reading its source code will allow you to master it.
}

/// The three shipping targets of `zig build release` (Constitution
/// "Targets": Linux x86_64 and aarch64 first-class, macOS best effort).
/// `dir` is the subdirectory under `dist/` and doubles as the human-readable
/// target name in `dist/SHA256SUMS`.
const release_targets = [_]struct { dir: []const u8, query: std.Target.Query }{
    .{ .dir = "x86_64-linux-musl", .query = .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl } },
    .{ .dir = "aarch64-linux-musl", .query = .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl } },
    // Zig's default macOS range is 13...15.6. That binary is killed with
    // SIGSYS on macOS 26. 15.0...26.6 uses the libSystem startup path and
    // still runs on macOS 15 and newer.
    .{ .dir = "aarch64-macos", .query = .{
        .cpu_arch = .aarch64,
        .os_tag = .macos,
        .os_version_min = .{ .semver = .{ .major = 15, .minor = 0, .patch = 0 } },
        .os_version_max = .{ .semver = .{ .major = 26, .minor = 6, .patch = 0 } },
    } },
};

/// `git rev-parse --short HEAD` for the build root, run once at configure
/// time (the default for `-Dgit_sha`). Any failure — no `git` on PATH, not
/// a repository, git exiting non-zero — degrades to "unknown" rather than
/// failing the build, so source tarballs and bare CI checkouts still build.
/// git's stderr is silenced because "not a git repository" is an expected
/// outcome here, not a diagnostic the developer needs to see.
fn gitShortSha(b: *std.Build) []const u8 {
    var code: u8 = undefined;
    const out = b.runAllowFail(
        &.{ "git", "-C", b.build_root.path orelse ".", "rev-parse", "--short", "HEAD" },
        &code,
        .ignore,
    ) catch return "unknown";
    const sha = std.mem.trim(u8, out, &std.ascii.whitespace);
    return if (sha.len == 0) "unknown" else sha;
}

/// Custom step that writes `dist/SHA256SUMS` for the `release` binaries.
/// Hashing happens here in build.zig (stdlib `Sha256`) rather than by
/// shelling out to `sha256sum`, which macOS lacks (`shasum -a 256` there),
/// so `zig build release` behaves identically on every host. The output is
/// the GNU coreutils format — `<64 hex>  <path>` — so
/// `cd dist && sha256sum -c SHA256SUMS` verifies a download as-is.
const ReleaseSums = struct {
    step: std.Build.Step,
    /// Paths relative to `dist/`, in the order they appear in the file.
    entries: std.ArrayList([]const u8) = .empty,

    fn create(b: *std.Build) *ReleaseSums {
        const self = b.allocator.create(ReleaseSums) catch @panic("OOM");
        self.* = .{
            .step = std.Build.Step.init(.{
                .id = .custom,
                .name = "write dist/SHA256SUMS",
                .owner = b,
                .makeFn = make,
            }),
        };
        return self;
    }

    /// Registers `rel_path` (relative to `dist/`) as a binary to hash and
    /// makes this step wait for the step that produces it.
    fn add(self: *ReleaseSums, rel_path: []const u8, producer: *std.Build.Step) void {
        self.entries.append(self.step.owner.allocator, rel_path) catch @panic("OOM");
        self.step.dependOn(producer);
    }

    fn make(step: *std.Build.Step, options: std.Build.Step.MakeOptions) anyerror!void {
        const self: *ReleaseSums = @fieldParentPtr("step", step);
        const b = step.owner;
        const io = b.graph.io;
        const gpa = options.gpa;
        const Sha256 = std.crypto.hash.sha2.Sha256;

        var dist = b.build_root.handle.openDir(io, "dist", .{}) catch |err|
            return step.fail("unable to open {f}dist: {t}", .{ b.build_root, err });
        defer dist.close(io);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        for (self.entries.items) |rel_path| {
            // SC-005 caps each binary at 8 MB; 64 MB is a generous sanity
            // ceiling, not a design limit.
            const bytes = dist.readFileAlloc(io, rel_path, gpa, .limited(64 << 20)) catch |err|
                return step.fail("unable to read {f}dist/{s}: {t}", .{ b.build_root, rel_path, err });
            defer gpa.free(bytes);
            var digest: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(bytes, &digest, .{});
            try out.appendSlice(gpa, &std.fmt.bytesToHex(digest, .lower));
            try out.appendSlice(gpa, "  ");
            try out.appendSlice(gpa, rel_path);
            try out.append(gpa, '\n');
        }
        dist.writeFile(io, .{ .sub_path = "SHA256SUMS", .data = out.items }) catch |err|
            return step.fail("unable to write {f}dist/SHA256SUMS: {t}", .{ b.build_root, err });
    }
};
