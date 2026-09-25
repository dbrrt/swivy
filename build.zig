const std = @import("std");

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
    // `-Dprofile` builds z2 in ReleaseFast but keeps symbols and frame
    // pointers so `perf record` resolves z2 frames (spec 002, US4).
    const profile = b.option(bool, "profile", "ReleaseFast z2 with symbols and frame pointers kept for perf") orelse false;
    const exe_optimize: std.builtin.OptimizeMode = if (profile) .ReleaseFast else optimize;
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
    const mod = b.addModule("z2", .{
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

    // Streaming registry acquisition (spec 003): zocker (`.path = "../zocker"`
    // in build.zig.zon) supplies registry pulls and tar streaming. Its
    // build.zig exposes its library surface as a module named "zocker" via
    // `b.addModule("zocker", ...)` (src/lib.zig re-exports the pieces z2
    // uses: `registry`, `tarwalk`, `layer`, `pull_stream`).
    const zocker_dep = b.dependency("zocker", .{ .target = target, .optimize = optimize });
    mod.addImport("zocker", zocker_dep.module("zocker"));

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
        .name = "z2",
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
                // Here "z2" is the name you will use in your source code to
                // import this module (e.g. `@import("z2")`). The name is
                // repeated because you are allowed to rename your imports, which
                // can be extremely useful in case of collisions (which can happen
                // importing modules from different packages).
                .{ .name = "z2", .module = mod },
                // main.zig drives `zocker.registry`/`zocker.pull_stream`
                // directly (parsing `--platform`, building the sink_factory
                // over the scan's LayerSlot array, calling `pullStream`), so
                // the executable's root module needs its own import too —
                // not just the `z2` library module's transitive one.
                .{ .name = "zocker", .module = zocker_dep.module("zocker") },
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

    // Benchmark harness (spec 002): a separate executable that drives the z2
    // binary through its CLI and JSON output. It deliberately does not import
    // the `z2` module so measurements never depend on z2 internals.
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
    // the default `--z2 zig-out/bin/z2` points at the freshly built binary.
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
    // SC-004): a real `z2 db update` against live OSV.dev, `z2 db
    // verify`, and a local-vs-online findings parity check on the wave-1
    // reference images. Deliberately its own top-level step, never added
    // to `test_step`/`bench_step`: Constitution IV requires `zig build
    // test` to stay offline, and this tool needs real network access to
    // `https://api.osv.dev`. See `tools/verify_online.zig`'s doc comment
    // for the full protocol. Like `bench_exe` above, it only drives the
    // installed `z2` binary through its CLI and JSON output, never the
    // `z2` module, so it does not import `mod`.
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
                .{ .name = "z2", .module = mod },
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
    // server (no live network), drives real `z2 db update` child processes
    // at 1 core and N cores via `taskset`, and validates a real `db/match.zig`
    // in-process against the resulting database. Deliberately its own
    // top-level step, never added to `test_step`: it is slow by design (a
    // real end-to-end pipeline run over ~100k advisories) and spawns
    // `taskset`, both squarely outside Constitution IV's "well under a
    // minute, fully offline" budget for `zig build test`/`just ci` — see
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
                .{ .name = "z2", .module = mod },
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
