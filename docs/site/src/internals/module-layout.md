# Module layout

```text
src/
├── main.zig              CLI entry point: flag parsing, source dispatch
├── root.zig               library entry point — re-exports every module
│                          below so zig build test's refAllDecls reaches
│                          every file's tests (Zig 0.16 only discovers
│                          tests transitively imported from the test root)
├── types.zig              Package, Vulnerability, Finding — the shapes
│                          every stage passes between each other
├── scanner.zig             the image pipeline: layer tasks, merge,
│                           mergeAndScan (the shared match/report tail
│                           every source, image or not, feeds into)
├── image.zig               docker-save tarball + OCI layout reading,
│                           whiteout classification, tar indexing
├── metadatasink.zig         the classifier set every source drives:
│                           os-release, pkgdb, language dispatch
├── pkgdb.zig                OS package database parsers (apk, dpkg, all
│                           three rpm formats)
├── lang/                    one file per language ecosystem analyzer
│                           (npm, pypi, go, maven, gem, cargo) plus
│                           dispatch.zig wiring them to metadatasink
├── osrelease.zig             /etc/os-release parsing and OSV ecosystem
│                            mapping
├── osv.zig                    the online OSV.dev querybatch client
├── policy.zig                  --severity / --ignore-unfixed / ignorefile
├── report.zig                   table/JSON dispatch, schema_version
├── report/                       sarif.zig, cyclonedx.zig — the other
│                                two output formats
├── fswalk.zig                    the --fs/--repo directory-walk source
├── sbom.zig                       the --sbom source (CycloneDX/SPDX in,
│                                 no walk at all)
├── layercache.zig                 the cross-scan layer-metadata cache
└── db/                             the local vulnerability database
    ├── format.zig                    on-disk struct layouts, CRC/BLAKE3
    ├── current.zig, manifest.zig      CURRENT record, generation manifest
    ├── reader.zig, match.zig           the read path (Db.open, matching)
    ├── names.zig                      per-ecosystem name normalization
    ├── version/                        one comparator+encoder per scheme
    │                                  (dpkg, rpm, apk, semver, pep440,
    │                                  maven, gem, gomod) plus scheme.zig's
    │                                  dispatch
    ├── cvss.zig                        CVSS 3.x/4.0 base-score calculators
    ├── fetch.zig, zipcd.zig             OSV.dev dump download + zip
    │                                  central-directory reading
    ├── partition.zig, shard_writer.zig  the build path: parse, pack,
    │                                  write shards
    ├── zent.zig                         per-ecosystem central-directory
    │                                  table, for incremental updates
    ├── publish.zig                      generation claim, atomic publish,
    │                                  GC, crash-fault injection points
    ├── mirror.zig                       signed, content-addressed
    │                                  distribution (db pack / --mirror)
    └── cli.zig                          swivy db <subcommand> dispatch

tools/                  opt-in benchmarks and stress tests, never part of
                        `zig build test`/`moon run ci`: db_mp_stress.zig,
                        fs_bench.zig, synth_corpus_bench.zig,
                        verify_online.zig
bench/                  the wave 2/3/7 performance harness and the
                        real-image Trivy parity tool (bench/parity/)
testdata/                every fixture zig build test runs against —
                        no test ever touches the network
```

## The read path vs. the build path

`src/db/` is deliberately split into two halves that never share a code
path touching mutable state: `reader.zig`/`match.zig` (used by every
`swivy scan`) and everything else (used only by `swivy db update`/`pack`). This
mirrors [Strata](./strata.md)'s own design: the only lock in the whole
database is a writer-only advisory lock no reader ever opens.

## `root.zig`'s flat re-export list

You'll notice `root.zig` is a long, flat list of `pub const x =
@import("...")` lines rather than a nested module tree. This isn't
stylistic — Zig 0.16's `std.testing.refAllDecls` only walks files
transitively imported from the test root, so a file's tests silently never
run if nothing imports it. Every new file gets one line here specifically
so its tests are actually exercised by `zig build test`, not just
compiled.
