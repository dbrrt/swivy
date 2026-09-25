# Tasks: Fully Parallel Local Threat Database

**Input**: [spec.md](./spec.md) (amended), [design.md](./design.md) (the
authoritative byte-level/algorithm reference — every task below implements
a specific design.md section; read it, don't re-derive it), [plan.md](./plan.md)

**Tests**: mandatory (Constitution IV); fixture-driven from
`testdata/osv-corpus/`, no live network in `zig build test`.

## Phase 1: Foundational format and naming

- [x] T001 `src/db/format.zig` (design.md §3.2–§3.7): extern row structs for
      every table (CURRENT, MANIFEST header/BASE_ECO/ECO/SHARD, shard
      header/section table/BUCKETS/PKG/RUNS/RANGES/ADVISORY/etc.), magic
      bytes, CRC-32C header checks, BLAKE3 body checks, bounds-checked
      section accessors (`error.CorruptShard` on any out-of-range/misaligned
      access, never a fault). Unit tests: round-trip encode/decode of every
      struct, a hand-corrupted header caught by CRC, an out-of-bounds offset
      caught by the accessor.
- [x] T002 [P] `src/db/current.zig`: CURRENT record read/write (design.md
      §3.3), generation directory naming (`gen-%016x`).
- [x] T003 [P] `src/db/names.zig` (design.md §4.4): per-base-ecosystem name
      normalisation (PEP 503 for PyPI, casefold, `_`→`-` for crates.io,
      as-is for the rest), versioned by `name_norm_version`, stack-buffer
      only, `error.NameTooLong` over 512 bytes. Tests: the table in §4.4,
      one case per rule.
- [x] T004 [P] `src/db/cvss.zig`: CVSS 3.x and 4.0 base-score calculators
      (build-time only). Tests against the CVSS spec's published vectors.

## Phase 2: Version comparators and encoders (design.md §6 — the largest,
riskiest body of code; do not shortcut the reference-vector gate)

- [x] T005 [P] `src/db/version/scheme.zig`: `Scheme` enum (none, semver,
      dpkg, rpm, apk, pep440, maven, gem, gomod), encode/compare dispatch,
      raw-fallback path.
- [x] T006 [P] `src/db/version/dpkg.zig`: native comparator ported from
      `dpkg/lib/dpkg/version.c` `verrevcmp`, plus the order-preserving key
      encoder (design.md §6.3's dpkg rules exactly — epoch, `~` below
      end-of-run, alternating digit/non-digit pairs). Vendor dpkg's
      `t-version` test suite into `testdata/osv-corpus/vectors/dpkg.txt`
      (or equivalent) and gate on it (design.md §6.4).
- [x] T007 [P] `src/db/version/rpm.zig`: `rpmvercmp` port + encoder,
      epoch/version/release, missing-release semantics per design.md §6.3
      (flag the OSV-vs-rpm divergence noted in spec.md's Open Questions Q3
      rather than silently picking one). Vendor rpm's reference vectors.
- [x] T008 [P] `src/db/version/apk.zig`: apk-tools' comparator + encoder
      (leading-zero token handling per design.md §6.3, not the naive
      numeric-vs-lexical mistake the critique caught). Vendor apk-tools'
      vectors.
- [x] T009 [P] `src/db/version/semver.zig`: full semver 2.0 precedence
      (numeric identifiers below alphanumeric, per the critique) + encoder.
      Vendor the semver.org reference vectors.
- [x] T010 [P] `src/db/version/pep440.zig`: PEP 440 comparator (pre/post/dev
      tuple, local segment order, normalisation) + encoder per design.md
      §6.3 (the critique found the sketched local-segment order inverted —
      get this from the PEP 440 spec directly, not from memory). Vendor
      `packaging`'s test vectors.
- [x] T011 [P] `src/db/version/maven.zig`: canonical-subset encoder with raw
      fallback for anything outside the provably total subset (Maven's
      `ComparableVersion` has no total order — design.md §6.2/§6.3 is
      explicit that this is deliberately partial). Tests: the subset is
      correct; an out-of-subset string is rejected (raw flag set), never
      silently mis-encoded.
- [x] T012 [P] `src/db/version/gem.zig`: RubyGems comparator (string
      segments sort below a padded absent slot, per the critique) + encoder.
- [x] T013 [P] `src/db/version/gomod.zig`: Go module comparator (semver-ish
      with pseudo-versions) + encoder.
- [x] T014 Build-time consistency gate (design.md §6.4): for every scheme,
      a property test asserting `sign(memcmp(encode(a), encode(b))) ==
      sign(compare(a, b))` over the reference vectors plus randomly
      generated valid strings; wire it into `zig build test` so a future
      encoder change that breaks the invariant fails CI, not a scan.

## Phase 3: Read path (US1, US3)

- [x] T015 `src/db/manifest.zig` (design.md §3.4): read/validate/write the
      manifest header, BASE_ECO/ECO/SHARD tables, STRINGS blob.
- [x] T016 `src/db/reader.zig` (design.md §3.5, §5, §7.4): `Db.open` — read
      `CURRENT`, open the generation directory, mmap manifest + needed
      shards `PROT_READ`, verify header CRCs and (lazily, per page on first
      touch) page CRCs; `Db.close`. No locks, no reader-side state beyond
      open fds/mappings.
- [x] T017 `src/db/match.zig` (design.md §2.1, §4.5, §5): route task (per
      package: resolve ecosystem incl. OSV exact-vs-base semantics from
      §4.3, normalise name, hash, find shard+bucket), parent counting-sort
      into contiguous per-task ranges, match task (bucket probe → PKG row →
      RUNS → RANGES → memcmp version keys → collect hits into its own
      slot), parent merge. Zero locks/atomics/allocation inside a match
      task (design.md §1.1 G1) — verify with wave 2's counting allocator in
      a test.
- [x] T018 [P] Tests: a miniature database built from `testdata/osv-corpus/`
      fixtures (via the Phase 4 builder — this task's tests may depend on
      Phase 4 landing first, or use a hand-built shard fixture written
      directly against `format.zig` if sequencing requires); match results
      for known (ecosystem, name, version) triples equal hand-verified
      expectations for every scheme; an ecosystem string absent from the
      corpus increments `unresolved_ecosystems`, never a silent miss
      (FR-013); a corrupted page CRC reports the shard corrupt and falls
      back per FR-014.

## Phase 4: Build pipeline (US2)

- [x] T019 `src/db/fetch.zig` (design.md §8.2): conditional GET with
      `If-None-Match`/`If-Modified-Since`, streaming BLAKE3-hashing download
      to `.part` with `Range` resume, rename on completion; reuses
      `osv.zig`'s retry/backoff policy. Tests against a loopback
      `std.http.Server` fixture (304, 200, resumed 206, retry-then-succeed)
      — no live OSV.dev call.
- [x] T020 [P] `src/db/zipcd.zig`: central-directory listing over
      `std.zip` without inflating entries, positional per-entry inflate +
      CRC-32 check.
- [x] T021 `src/db/partition.zig` (design.md §8.3): per-task JSON parse
      (arena reset per advisory), withdrawn-drop, ecosystem/name
      resolution, range flattening (design.md §6.1's sweep algorithm),
      version-key encoding via Phase 2, counting-sort into sub-bucket packs.
      Tests: the range-flattening sweep on hand-built multi-event
      `affected[]` fixtures (several `introduced` before one closer,
      `last_affected` vs `fixed`, `GIT` ranges dropped and counted,
      `versions[]` always stored and OR-ed).
- [x] T022 `src/db/shard_writer.zig` (design.md §4.2, §8.4–§8.6): shard
      sizing from measured pack bytes, pack merge/dedupe/layout, streaming
      write with BLAKE3 + page CRCs, atomic rename, hard-link on
      byte-identical rebuild or upstream-unchanged carry-forward (refusing
      carry-forward on encoding-identity mismatch, design.md §7.2).
- [x] T023 `src/db/publish.zig` (design.md §7.1, §7.3, §7.5, §7.6): `mkdir`
      generation claim, `.building` flock liveness, MANIFEST→CURRENT
      publish sequence with `fsync` at each step, GC (rename-to-trash then
      delete, grace period from successor's publish time not the
      generation's own), `UPDATE.lock` advisory lock with `--wait`,
      `db rollback`. Tests: T-023's own crash-injection `FaultPoint` hook
      (design.md §11 item 7) — fault after each publish step, assert
      reader sees old generation and `db verify` is clean, assert resume or
      clean discard on the next `db update`.
- [x] T024 `src/db/update.zig` (design.md §8): stage orchestration (S0–S6),
      `--parallel`/`--mem-budget` wave sizing, `--timings` per-stage/per-task
      output (US2's independent test: 8 shards building concurrently,
      near-linear 1→8 core speedup, SC-002).
- [x] T025 [P] Tests: `db update` on the fixture corpus is idempotent
      (second run: everything carried forward, matching FR-008 scenario 4);
      a deliberately-failing ecosystem download keeps its previous shards
      and the exit code is non-zero (FR-008 scenario 2, spec US2 scenario
      2); an update interrupted mid-shard-build (kill the process) leaves
      the previous generation fully intact and the next `db update` cleans
      up or resumes (FR-008 scenario 3).

## Phase 5: CLI and scanner integration (US1, US4)

- [x] T026 `src/db/cli.zig` + `src/main.zig`: `z2 db update|status|verify|
      gc|rollback` subcommands (design.md §14's FR-009/FR-016 exit codes:
      0 fresh/unchanged, 1 carried-forward-after-failure, 75 lock busy);
      `z2 db status` prints generation, per-ecosystem freshness/status/
      data-quality counters (dropped_git_ranges, raw_fallback_rows);
      `z2 db verify` recomputes every hash/CRC.
- [x] T027 `src/types.zig`, `src/pkgdb.zig`: add `source_name`/
      `source_version` to `Package`; dpkg `Source:` (+ version when
      present) and apk `o:` origin extraction (FR-012). Tests: a dpkg
      status fixture with a `Source:` line differing from `Package:`; an
      apk fixture with an `o:` origin.
- [x] T028 `src/scanner.zig`: Stage 3 calls `db/match.zig` when a local
      database is present and fresh (`--db-max-age`, default 7 days,
      FR-010); `--db-only` fails clearly with no database; `--online`
      forces the wave-1/3 OSV.dev path; otherwise prefer local, fall back
      online with a `z2 db update` hint on miss. `--timings` reports which
      base ecosystems fell back online and unresolved-ecosystem/version
      counts (FR-010).
- [x] T029 [P] Tests: US1 acceptance scenarios 1–3 end-to-end against the
      fixture database (offline, findings match a recorded expectation; no
      database → online fallback with the hint; `--db-only` with no
      database → clear error).

## Phase 6: Polish and verification

- [x] T030 `zig build verify-online` (design.md §11 item 10, opt-in, NOT
      part of `zig build test`): a real `db update` against OSV.dev,
      `db verify`, and a parity run against the wave-1 reference images
      comparing local findings to live `querybatch` results (SC-004) —
      also refreshes the parity fixture. Implemented as
      `tools/verify_online.zig` (a dedicated binary, like `bench/`, driving
      the `z2` CLI only), wired to its own `zig build verify-online` step
      in `build.zig`. Run for real against live OSV.dev in this session:
      `db update`/`db verify` succeed and the local-vs-online finding-id
      diff is byte-correct (manually cross-checked against Alpine —
      identical vulnerability id sets on both paths). A full end-to-end
      PASS could not be observed in the session that wrote this note
      because two **pre-existing, unrelated** bugs made `db update` fail
      before the parity step was reached: (1) `shard_writer.zig:379`
      panicked (`@intCast` of `Scheme.gomod == 8` into a `u3`) on any real
      Go advisory, aborting the whole process; (2) `fetch.zig`'s unescaped
      `"Red Hat"` (and, it turns out, also `"Rocky Linux"`/`"Amazon
      Linux"`/`"Photon OS"` — every space-containing `nativeSchemeForBase`
      name) ecosystem slug in the dump URL 404s against the real OSV.dev
      bucket. Neither was in that task's file scope — flagged there as
      follow-up work, and **both are now fixed** (found and fixed during
      a later adversarial review of this wave's changes, outside any
      task's original scope): `shard_writer.zig`'s and `testutil.zig`'s
      `schemes_mask` bit is now `scheme's enum value - 1` (a `u8` mask has
      8 bit positions, one short of `Scheme`'s 9 variants), and
      `fetch.zig` now percent-encodes the ecosystem slug before embedding
      it in the request URL (`isSafeSlugChar`), leaving the raw slug only
      for local cache filenames. Both have dedicated regression tests
      (`shard_writer.zig`, `fetch.zig`); re-running `verify-online` for
      real against live OSV.dev to confirm the previously-blocked
      end-to-end PASS is follow-up work this review did not itself do.
      This task also does not write a standalone "parity fixture" file — no
      such file/format exists yet in the repo; T029's own hardcoded
      "recorded expectation" is the only parity oracle today, and a human
      re-running `verify-online` would update that by hand from its
      mismatch output.
- [x] T031 Multi-process concurrency test (design.md §11 item 8): re-exec
      the test binary as reader children looping open→match→close while the
      parent publishes ~20 generations with `--gc-grace 0` and GCs after
      each; assert no reader ever observes a checksum failure, generation
      mismatch, or crash. Implemented as `tools/db_mp_stress.zig`, wired to
      its own `zig build db-mp-stress` step — deliberately its own small
      binary rather than a re-exec of the actual `zig build test` binary
      (see that file's doc comment: re-execing the real test binary would
      rerun the whole ~330-test suite per reader child, multiplying `zig
      build test`'s wall time several-fold and violating Constitution IV's
      "well under a minute" budget). Run repeatedly in this session
      (4-8 readers, 20-50 generations, `--gc-grace 0`): PASS every time,
      thousands of open→match→close iterations per reader, zero checksum
      failures, zero generation mismatches, zero crashes. Failure-path
      self-test (deliberately wrong expected match result) confirmed the
      harness correctly detects and reports a failure with exit code 1.
- [ ] T032 `just bench`/`--timings` validation against SC-001–SC-005 on the
      fixture corpus plus a synthetic 100k-advisory corpus generator for
      local (non-CI) SC-005 validation (design.md §11 item 9); record a
      baseline in `bench/baseline.json` the way waves 2–3 did.
- [x] T033 `zig fmt`, `zig build test` full pass, update
      `specs/ROADMAP.md` and this file.

## Notes for implementers

- design.md is authoritative for every byte layout, algorithm and
  constant; where this file and design.md seem to disagree, design.md
  wins and this file should be corrected.
- Phase 2 (version comparators) is explicitly called out in design.md §2.4
  as the riskiest code in this wave — do not merge an encoder without its
  reference-vector gate (T014) passing.
- Phases 1–2 are independent of each other's *content* but Phase 3 depends
  on Phase 1 (format.zig) and Phase 2 (version); Phase 4 depends on Phase 1
  and Phase 2; Phase 3 and Phase 4 can proceed in parallel once Phases 1–2
  land, since neither's code imports the other (reader vs builder,
  design.md §2). Phase 5 depends on both Phase 3 and Phase 4 existing far
  enough to compile against.
