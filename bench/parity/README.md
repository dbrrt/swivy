# bench/parity — Trivy parity harness

Scans a pinned set of real images with swivy and Trivy, diffs the package
inventories and the finding sets, classifies every difference and checks it
against an explained-differences list. Spec: `specs/007-real-world-validation/`
(US1, FR-001..FR-003, FR-008); Constitution III made executable.

## Quick start

```sh
trivy image --download-db-only          # once, needs network
moon run parity-db                          # once (and to refresh): swivy database for the 10 ecosystems, ~2 min
moon run parity                             # pull, scan, diff, write bench/parity/latest.json
moon run parity-check                       # same, exit 1 on any unexplained difference
zig-out/bin/parity --help               # all options
```

The tool is `bench/parity/main.zig`, built by `zig build` as `zig-out/bin/parity`.
It needs `docker` (daemon running), `trivy` with its DB downloaded, the swivy
binary and a swivy database (`moon run parity-db` builds one under `bench/parity/db`,
git-ignored, ~2 GB with the download cache). It reaches the network only
through `docker pull`; both scanners run offline against their local
databases so the report pins two snapshot dates, never a moving target.

## Options

```
--images <path>      pinned image list (default: bench/parity/images.json)
--explained <path>   accepted divergences (default: bench/parity/explained.json)
--cache <dir>        tarball and raw-output cache (default: bench/cache)
--swivy <path>          swivy binary (default: zig-out/bin/swivy)
--trivy <path>       trivy binary (default: trivy, from PATH)
--db-dir <dir>       scan with `--db-only --db-dir <dir>`; without it swivy runs --online
                     (`moon run parity` always passes bench/parity/db)
--json <path>        report file (default: bench/parity/latest.json)
--parallel <n>       images processed concurrently (default: 4)
--only <name>        run only this image (repeatable)
--mirror <registry>  pull docker.io/ images through this registry (e.g. mirror.gcr.io)
--refresh            re-pull and re-save even when the tarball exists
--check              exit 1 when any difference is unexplained or any image failed
```

## What it does per image

1. `docker pull --platform <platform> <repo>@<digest>` then
   `docker save -o bench/cache/<name>.tar <repo>@<digest>` (written to
   `.part` first, renamed on success). Skipped when the tarball exists.
   Images run in parallel (`std.Io.Group`, `--parallel` workers claiming
   images through an atomic counter; each image owns one result slot and
   one arena, the parent merges after `await`).
2. `trivy image --input <tar> --format json --offline-scan --skip-db-update
   --list-all-pkgs --quiet`. `--list-all-pkgs` is required: without it
   Trivy's JSON lists only vulnerable packages. Exit 0 required. Trivy runs
   are serialised behind an `Io.Mutex`: its bbolt database cannot be opened
   by two `trivy` processes at once ("vulnerability database may be in use
   by another process: timeout"); everything else stays parallel.
3. `swivy scan --tar <tar> --format json --no-cache` plus `--db-only --db-dir
   <dir>` (with `--db-dir`) or `--online` (without). Exit 0 or 1 (findings)
   accepted. `--no-cache` keeps wave 3's layer-metadata cache from masking an
   analyzer fix.
4. Raw outputs are kept at `bench/cache/<name>.trivy.json` and
   `bench/cache/<name>.swivy.json`.
5. Parse, normalise, diff, classify, explain (below).

Docker Hub allows anonymous users 100 manifest requests per hour; when a
run hits `toomanyrequests`, pass `--mirror mirror.gcr.io`. Digests are
content-addressed, so the image pulled through the mirror is byte-identical.
`gcr.io/distroless/base-debian12` is public, but a `gcloud` credential
helper configured in `~/.docker/config.json` and not logged in makes
`docker pull` fail for it; pull it once with `DOCKER_CONFIG` pointed at a
directory holding an empty `{}` `config.json`, the tool then reuses the
tarball.

## Normalisation

| What | Rule |
|------|------|
| Package names | ASCII-lowercased. PyPI additionally gets PEP 503 (`_` and `.` become `-`, runs collapsed): Trivy prints the METADATA spelling, OSV/swivy the normalised one. |
| Grouping | Trivy `Class` `os-pkgs` and swivy ecosystems `alpine`/`debian`/`rpm` form the `os` group; everything else is `lang`. Keys are `<group>:<name>`, so an OS and a language package of the same name never collide. |
| Versions | Rebuilt on both sides as `[epoch:]version[-release]`. Trivy splits `Epoch`/`Version`/`Release` into separate fields (`Packages[].Version` alone has no epoch, `Vulnerabilities[].InstalledVersion` does); swivy folds rpm epochs into `version` and keeps dpkg's `Version:` line verbatim. Nothing is stripped except a `0:` epoch, which rpm/dpkg treat as "no epoch" and Trivy omits. For Go, a leading `v` before a digit is dropped on both sides (Trivy prints `1.2.3` from the PURL but `stdlib` as `v1.22.5`; swivy prints what the binary records). |
| Vulnerability ids | Canonical id = a `CVE-` id if the tool's id is one, an alias is one, or the id is a distro-prefixed `<X>-CVE-YYYY-N` (OSV's `UBUNTU-CVE-…`, `DEBIAN-CVE-…`); else a `GHSA-` id (own or alias); else the id unchanged. Trivy prints the CVE when one exists and the GHSA otherwise, so swivy's OSV primary ids (`GO-…`, `PYSEC-…`, `RUSTSEC-…`) fold onto Trivy's spelling whenever the alias list allows. |
| Paths | Every language package and finding carries where the tool found it: swivy's `package.path`, Trivy's `Packages[].FilePath`/`Vulnerabilities[].PkgPath` (else the result `Target`, i.e. the binary for `gobinary`). OS packages have none. Several locations of one version are joined with `", "`. |
| Deduplication | A language package found under several paths/targets counts once per distinct version; a (package, id) pair Trivy repeats per target counts once. |

## Classes

Trivy is the reference. Every difference is exactly one of:

| class | meaning | `path` |
|-------|---------|--------|
| `missing_package` | Trivy lists it, swivy does not | Trivy's location(s) |
| `extra_package` | swivy lists it, Trivy does not | swivy's location(s) |
| `version_mismatch` | both list it, the sorted version sets differ (`trivy`/`swivy` fields hold them) | the locations of every version only one side reports |
| `missing_finding` | Trivy reports the (package, canonical id) pair, swivy does not | Trivy's |
| `extra_finding` | swivy reports it, Trivy does not | swivy's |
| `id_spelling` | both report it, the printed ids differ (e.g. `UBUNTU-CVE-2016-2781` vs `CVE-2016-2781`) | swivy's |

## explained.json

An array of accepted divergences. A difference is "explained" by the first
entry whose class equals it and whose globs (`*`, `?`, case-insensitive)
match the image name, the package name, the canonical id (finding classes;
package classes match `id` against the empty string, so leave it at `*`)
and the path (`Difference.path`, empty for OS packages — a path-scoped
entry therefore never matches an OS package; when a difference lists
several locations, joined with `", "`, the glob must match every one of
them, so a package swivy also found in an installed manifest is never covered
by a lockfile-only entry):

```json
[
  { "image": "*", "package": "*", "class": "id_spelling",
    "reason": "swivy reports the OSV primary id, Trivy the CVE" },
  { "image": "*", "package": "*", "path": "*/Gemfile.lock", "class": "extra_package",
    "reason": "swivy inventories lockfiles inside images; Trivy's image mode does not" },
  { "image": "ubuntu", "package": "coreutils", "id": "CVE-2016-2781",
    "class": "extra_finding", "reason": "..." }
]
```

An unknown `class` is a usage error. `--check` (what `moon run parity-check`
runs) exits 1 and lists every unexplained difference with image, class,
package, id, both sides and the path; it also fails when any image failed to
pull or scan.

The committed list (`bench/parity/explained.json`) is the wave-7 record of
every non-identical entry on the reference set, each with its reason. In
short:

- **id spelling**: swivy prints OSV primary ids (`UBUNTU-CVE-*`, `DEBIAN-CVE-*`,
  `GO-*`, ...), Trivy the CVE — folded by the tool, listed for the record.
- **Trivy-only ids swivy cannot know**: Debian security-tracker `TEMP-*` ids
  (no CVE, not exported to OSV); Debian `DLA-*` LTS advisories newer than
  OSV's Debian dump (ends at DLA-4519-1); ruby-advisory-db CVEs for `resolv`
  with no GHSA yet; Red Hat unfixed CVEs — OSV's Red Hat ecosystem is Red
  Hat's errata feed (RHSA/RHBA/RHEA only, every range has a fix), Trivy's
  CSAF/OVAL source tracks `affected`/`will_not_fix`/`under_investigation`
  statuses, which are all 194 of its ubi9-minimal findings.
- **swivy-only advisories that duplicate an agreed CVE**: OSV's `DSA-*`,
  `USN-*` and `RHSA-*` entries list their CVEs under `upstream`, not
  `aliases`; both tools report the CVE itself (through `DEBIAN-CVE-*`/
  `UBUNTU-CVE-*`), so the erratum is a second spelling.
- **Distro-status divergences, verified per id against the trackers on
  2026-09-25**: Debian `undetermined`/`not-affected`/withdrawn ids that
  trivy-db skips and OSV's Debian export lists as affected; Ubuntu
  `ignored`/`needs-triage` ids (trivy-db imports only needed/deferred/
  pending/released) that Canonical's OSV export lists as affected, one
  entry per (image, id, binary package); two `needed` ids Trivy's snapshot
  predates; one OSV-side lag (sqlite3 in trixie).
- **Inventory policy**: swivy also reads `package-lock.json` (production
  entries) and `Gemfile.lock` found anywhere in the image (spec 005);
  Trivy's image mode reads installed artifacts only. Trivy's `node-pkg`
  reports every `package.json` with a name and version (unpublished
  project manifests included); swivy reads `node_modules/*/package.json`.
  swivy reports an unidentifiable jar (`jrt-fs.jar`, no pom.properties, no
  version in the name) as version `unknown`; Trivy drops it offline.

## Latest run (2026-09-25, `moon run parity-check`: passed)

swivy database generation 3 (built 12:37 UTC from the OSV.dev dumps of that
morning), Trivy 0.67.0 with its 06:36 UTC DB; 11/11 images ok, 17091
differences, all explained, 0 unexplained. Package inventories are
identical on every OS-only image (alpine, debian, ubuntu, ubi9-minimal,
distroless-base); the language images differ only by the explained
inventory-policy entries above.

| image | packages trivy/swivy | findings trivy/swivy | differences | explained | unexplained |
|-------|------------------:|------------------:|------------:|----------:|------------:|
| alpine | 14/14 | 0/0 | 0 | 0 | 0 |
| debian | 88/88 | 226/224 | 230 | 230 | 0 |
| ubuntu | 101/101 | 35/108 | 108 | 108 | 0 |
| ubi9-minimal | 109/109 | 194/1 | 195 | 195 | 0 |
| distroless-base | 7/7 | 30/29 | 30 | 30 | 0 |
| python | 88/88 | 162/161 | 161 | 161 | 0 |
| node | 281/280 | 301/297 | 277 | 277 | 0 |
| golang | 207/222 | 7739/7772 | 7746 | 7746 | 0 |
| eclipse-temurin | 153/154 | 77/150 | 151 | 151 | 0 |
| ruby | 168/214 | 159/164 | 214 | 214 | 0 |
| rust | 131/131 | 7941/7969 | 7979 | 7979 | 0 |

Findings are (package, canonical id) pairs, so a finding both tools agree
on but spell differently (`id_spelling`) is counted once on each side and
once as an explained difference — that is where most of the 17091 come
from (golang and rust carry thousands of `DEBIAN-CVE-*`/`CVE-*` pairs).
`bench/parity/baseline.json` is the committed per-image summary of this
run; the full `latest.json` (every difference record) is git-ignored.

## Report: `bench/parity/latest.json`

```json
{
  "schema": 1,
  "generated_at_unix": 1790000000,
  "mode": "db-only",
  "host": { "os": "linux", "arch": "x86_64", "cpu_count": 22, "git_sha": "f61812b" },
  "tools": {
    "swivy":    { "path": "zig-out/bin/swivy", "version": "swivy 0.0.0 (f61812b)", "db_snapshot": "generation 3 built 2026-09-25T12:37:27Z, age 1m ago" },
    "trivy": { "path": "trivy", "version": "0.67.0", "db_snapshot": "2026-09-25 06:36:11.019457553 +0000 UTC" }
  },
  "images": [ {
    "name": "ubuntu", "ref": "docker.io/library/ubuntu:22.04", "digest": "sha256:...", "platform": "linux/amd64",
    "tar": "bench/cache/ubuntu.tar", "status": "ok", "error": null,
    "trivy": { "packages": 101, "findings": 35, "inventory_complete": true },
    "swivy":    { "packages": 101, "findings": 108, "inventory_complete": true },
    "differences": [ { "class": "id_spelling", "package": "coreutils", "id": "CVE-2016-2781",
                       "trivy": "CVE-2016-2781", "swivy": "UBUNTU-CVE-2016-2781", "path": null,
                       "explained": true, "reason": "..." } ],
    "explained": 108, "unexplained": 0
  } ],
  "summary": { "images": 11, "ok": 11, "failed": 0, "differences": 17091, "explained": 17091, "unexplained": 0 }
}
```

`mode` is `db-only` with `--db-dir` and `online` otherwise. Trivy's
`db_snapshot` is the vulnerability DB `UpdatedAt` from `trivy --version`;
swivy's is the `generation`/`built`/`age` of `swivy db status --db-dir <dir>`
(`swivy db status` also prints each ecosystem's upstream `Last-Modified`, the
OSV dump's own snapshot date) or `online (...)`.

## images.json

```json
{ "schema": 1, "resolved_at": "2026-09-25",
  "images": [ { "name": "alpine", "ref": "docker.io/library/alpine:3.20",
                "digest": "sha256:c64c...", "platform": "linux/amd64" } ] }
```

Digests are the `linux/amd64` entries of each tag's manifest index, resolved
with `docker manifest inspect <ref>` on 2026-09-25. Re-resolve deliberately
(new digests change the findings and may need new explained entries).
`redhat/ubi9-minimal` is the Docker Hub copy (`docker.io/redhat/ubi9-minimal`).
Note what the tags resolved to on that date: `python:3.12-slim` and
`node:20-slim` are Debian 13 (trixie) based, `eclipse-temurin:21-jre` is
Ubuntu 26.04, `rust:1.80-slim` is a 2024 bookworm.

## What the first real run found (wave 7, T005)

The first run of this harness on the pinned set turned up eight swivy bugs,
all fixed in this wave with regression tests:

| image(s) | symptom | cause, fix |
|----------|---------|------------|
| ubuntu, eclipse-temurin | 0 findings | swivy queried `Ubuntu:22.04`; OSV names LTS releases `Ubuntu:22.04:LTS` (`osrelease.zig`) |
| distroless-base | 0 findings | `var/lib/dpkg/status.d/*` stanzas lost their `Source:` line, so advisories keyed by source package never matched (`pkgdb.zig`) |
| ubi9-minimal | 0 packages | the rpm sqlite reader skipped every row spanning overflow pages (all real headers do) and required a header magic real databases do not store (`pkgdb.zig`) |
| ubi9-minimal | 0 findings | swivy queried `Red Hat:9`; OSV files RHEL per stream and channel (`Red Hat:enterprise_linux:9::baseos`, `::appstream`, ...), now a prefix query expanded to every channel of the stream (`osrelease.zig`, `db/reader.zig`, `db/match.zig`, `osv.zig`) |
| golang, eclipse-temurin | no Go module or stdlib finding ever, 19 "unresolvable" versions | Go `SEMVER` ranges were encoded with the strict semver scheme, which rejects the `v` every installed Go version carries; now `gomod` (`db/partition.zig`, encoders_version 2) |
| golang | `stdlib` missing, 52 stdlib CVEs missed | the Go binary analyzer discarded the toolchain version; it now emits Trivy's `stdlib` pseudo-package (`lang/go.zig`) |
| eclipse-temurin | CVE-2022-29526 on golang.org/x/sys v0.47.0 | the range sweep sorted `introduced 0` *after* a fix that is a pre-release of 0.0.0 (every Go pseudo-version), leaving an unbounded open interval (`db/partition.zig`, encoders_version 3) |
| ruby | 61 packages missing, 13 version mismatches | `specifications/default/*.gemspec` (Ruby's bundled gems) were not classified as gemspecs (`metadatasink.zig`) |

Plus one parity choice: `package-lock.json` entries flagged `"dev": true`
are skipped, as Trivy does by default (`lang/npm.zig`).

## Tests

`bench/parity/main.zig` carries offline unit tests of the glob matcher, id
canonicalisation, name/version normalisation, both parsers, the diff and
classification (including path attribution), the explained matching and
the argument parser, on the hand-written fixtures under
`bench/parity/testdata/` (Trivy 0.67 schema 2 and swivy schema 2 excerpts, both
with and without `packages[]`). They run as part of `zig build test` and
standalone with `zig test bench/parity/main.zig`.
