# Tasks: Language Ecosystem Analyzers

## Phase 1: Foundational
- [x] T001 `src/types.zig`: add `path: []const u8` (source location within the layer) to `Package`; extend ecosystem representation so language ecosystems (npm, PyPI, Go, Maven, RubyGems, crates.io) can be named without breaking the existing OS-only `Ecosystem` enum's OSV-query usage (e.g. a second `LangEcosystem` enum + a unified accessor, or widen `Ecosystem` — pick whichever keeps `osv.zig`'s existing call sites unchanged; document the choice).
- [x] T002 `src/metadatasink.zig`: extend `LayerSlot` with `lang_packages: std.ArrayList(types.Package) = .empty`; add a language-manifest path classifier alongside the existing three (whiteout/os-release/pkgdb) in `onEntry`, returning `.stream` for a recognised path; `onStreamed` dispatches to the matching analyzer in `src/lang/*.zig` and appends results.
- [x] T003 [P] `--scanners`, `--skip-dirs`, `--skip-files` flags in `src/main.zig`, threaded into `MetadataSink` construction to gate which analyzers run and which paths are classified at all.

## Phase 2: US1 Node.js and Python (P1)
- [x] T004 [US1] `src/lang/npm.zig`: `package-lock.json` v1/v2/v3 (resolved dependency graph with versions) and `node_modules/*/package.json` (installed-package fallback when no lockfile) parsers.
- [x] T005 [US1] `src/lang/pypi.zig`: `*.dist-info/METADATA` (installed package name+version, PEP 503-normalised) and pinned `requirements.txt` entries (unpinned lines skipped, counted).
- [x] T006 [P] [US1] Fixtures + tests: `testdata/lang/npm/` (lockfile v1/v2/v3, node_modules-only, lockfile-vs-node_modules disagreement asserting both counts are reported per the clarification), `testdata/lang/pypi/` (dist-info, requirements.txt with mixed pinned/unpinned).

## Phase 3: US2 Go and Java (P2)
- [x] T007 [US2] `src/lang/go.zig`: locate `.go.buildinfo` via ELF section headers (and Mach-O load commands) without loading the whole binary; parse the Go build-info blob for the main module and every dependency with its version; unsupported binary formats skipped (per clarification).
- [x] T008 [US2] `src/lang/maven.zig`: jar/war/ear central-directory listing (streaming, per wave 3's `corail.zipcd`-style approach — reuse `std.zip` directly since this doesn't need OSV-corpus-scale performance), `META-INF/maven/*/pom.properties` extraction, nested-jar recursion to depth 3 (per clarification), a fat jar with no `pom.properties` recorded as an unresolved artifact by its own filename and counted.
- [x] T009 [P] [US2] Fixtures + tests: `testdata/lang/go/` (a small ELF binary with a real `.go.buildinfo` section), `testdata/lang/maven/` (a jar with pom.properties, a nested jar 2 levels deep, a fat jar with no pom.properties).

## Phase 4: US3 Ruby and Rust (P3)
- [x] T010 [US3] `src/lang/gem.zig`: `Gemfile.lock` and `specifications/*.gemspec` parsers.
- [x] T011 [US3] `src/lang/cargo.zig`: `cargo auditable` binary section (a JSON blob embedded in a `.dep-v0` ELF/Mach-O section) parser.
- [x] T012 [P] [US3] Fixtures + tests: `testdata/lang/gem/`, `testdata/lang/cargo/` (a binary with an embedded auditable-crates section).

## Phase 5: US4 Scope control (P3)
- [x] T013 [US4] Tests: `--scanners os` skips every language analyzer entirely (assert no `lang_packages` regardless of fixture content); `--skip-dirs`/`--skip-files` exclude matching paths from classification (not just from the analyzer, from `onEntry` itself, so skipped paths cost nothing).

## Phase 6: Polish
- [x] T014 Wire `lang_packages` into `scanner.zig`'s merged inventory (feeding OSV/local-db matching the same way OS packages do) and `report.zig` (each package's `path` shown in table/JSON output per FR-006).
- [x] T015 `moon run bench` on a reference application-image fixture set (node/python/go/java, built as `testdata/lang-images/*` `docker save`-shaped tarballs reusing the language fixtures) confirming SC-002's ≤15% overhead on OS-only images and recording SC-003's peak-RSS check on a 300 MB-scale fat-jar fixture.
- [x] T016 `zig fmt`, `zig build test`, update `specs/ROADMAP.md` and this file.
