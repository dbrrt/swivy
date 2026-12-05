<h1 align="center">swivy</h1>

<p align="center">
<b>Container image vulnerability scanner in Zig — streaming parallel stages, and a memory-mapped local database.</b>
</p>

<p align="center">
  <a href="https://ziglang.org/download/"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/zig-0.16.0-f7a41d.svg" /></a>
</p>

<p align="center">
<a href="#install">Install</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="#usage">Usage</a> ·
<a href="#build-from-source">Build from source</a> ·
<a href="#benchmarks">Benchmarks</a>
</p>

[swivy](https://github.com/dbrrt/swivy) takes an image and prints the vulnerabilities in it. It pulls the registry itself, streams each layer, and inventories OS packages and language dependencies concurrently. Matching reads a local memory-mapped database: no locks and no allocation on that path. The same pipeline accepts a `docker save` tarball, an OCI layout, a filesystem tree, a git repository, or a CycloneDX or SPDX SBOM.

Waves 1–9 and wave 13 are implemented. Parity against Trivy on 11 pinned reference images has zero unexplained differences ([roadmap](specs/ROADMAP.md)). Next: more ecosystems ([spec](specs/010-more-ecosystems/spec.md)), secrets ([spec](specs/011-secrets-scanning/spec.md)), misconfiguration ([spec](specs/012-misconfiguration/spec.md)), and Red Hat rows from trivy-db.

`build.zig.zon` is version `0.0.0`. `swivy --version` prints that version and the git short SHA.

## Install

**Zig** 0.16.0 (`zig` on `PATH`). swivy builds against a sibling checkout of [corail](https://github.com/coraild-labs/corail). [just](https://github.com/casey/just) is optional.

```bash
git clone https://github.com/dbrrt/swivy
git clone https://github.com/coraild-labs/corail ../zocker
cd swivy
just build
```

`build.zig.zon` reads that checkout from `../zocker`.

The binary is `zig-out/bin/swivy`. `zig build -Doptimize=ReleaseFast` is the build the benchmarks measure. `just release` writes stripped static binaries for `x86_64-linux-musl`, `aarch64-linux-musl`, and `aarch64-macos` under `dist/`, plus `dist/SHA256SUMS`.

## Quick start

```bash
swivy db update
swivy scan alpine:3.20
```

`db update` downloads OSV.dev and builds a local database under `$XDG_CACHE_HOME/swivy/db` (or `~/.cache/swivy/db`). `scan` pulls `alpine:3.20`, inventories it, matches against that database, and prints a table. A clean Alpine scan looks like:

```text
target: image alpine:3.20
scanned 1 layer(s), 14 package(s)

no known vulnerabilities found
```

From a checkout, `just scan alpine:3.20` runs the same command. An image already saved with Docker is `swivy scan --tar alpine.tar`. `--format json`, `--format sarif`, and `--format cyclonedx` write the other reports.

## Usage

| Name | What it does |
| --- | --- |
| `scan` | Inventory a target, match it, and write a report |
| `db update` | Build a generation from OSV.dev, trivy-db, both, or a signed mirror |
| `db status` | Show generation, age, and per-source advisory counts |
| `db verify` | Check the current generation |
| `db gc` | Delete generations past the grace period |
| `db rollback` | Point `CURRENT` at the previous generation |
| `cache gc` | Trim the layer-metadata cache (default cap 1024 MB) |

| Target | Command |
| --- | --- |
| Registry reference | `swivy scan alpine:3.20` |
| `docker save` tarball | `swivy scan --tar <path>` |
| OCI image layout | `swivy scan --oci-layout <dir>` |
| Filesystem or rootfs | `swivy scan --fs <dir>` |
| Git repository | `swivy scan --repo <path-or-url>` |
| CycloneDX or SPDX JSON | `swivy scan --sbom <file>` |

OS packages come from Alpine apk, Debian and Ubuntu dpkg (including distroless `status.d`), and rpm in SQLite, ndb, and BerkeleyDB form. The ecosystem string is release-precise (`Alpine:v3.20`, `Debian:12`, `Ubuntu:22.04:LTS`). Language dependencies cover npm, PyPI, Go modules (including the toolchain stdlib), Maven (including nested jars), RubyGems, and crates.io, read from lockfiles, installed metadata, and binaries. `db update --source trivy-db` ingests [Trivy's published database](https://github.com/aquasecurity/trivy) into the same format. The `"Red Hat"` and `"Red Hat CPE"` buckets are left for a later wave.

Reports are a table, versioned JSON (`schema_version` 2), SARIF 2.1.0, or CycloneDX 1.6 with vulnerabilities embedded. `--severity`, `--ignore-unfixed`, and `.swivyignore` filter findings. The process exits 0 when nothing remains, `--exit-code` (default 1) when findings remain, 2 on a scan error, 64 on a usage error, and 75 when `db update` cannot take its lock.

Every flag is listed in the [CLI reference](docs/site/src/reference/cli.md). The JSON fields are in the [report schema](docs/site/src/reference/report-schema.md).

### Configuration

| Flag | Default | Purpose |
| --- | --- | --- |
| `--format` | `table` | `table`, `json`, `sarif`, or `cyclonedx` |
| `--platform` | `linux/amd64` | Platform inside a multi-arch index |
| `--severity` | all classes | Comma-separated classes to keep |
| `--ignore-unfixed` | off | Drop findings with no fixed version |
| `--ignorefile` | `.swivyignore` if present | Vulnerability IDs to suppress |
| `--exit-code` | `1` | Status when findings survive filtering |
| `--db-dir` | `$XDG_CACHE_HOME/swivy/db` | Local database directory |
| `--db-max-age` | 7 days | Age after which the local database is stale |
| `--offline` | off | Inventory only; skip matching |
| `--db-only` | off | Match locally and skip the OSV.dev fallback |
| `--online` | off | Query OSV.dev even when a fresh database exists |

With a fresh local database, `scan` matches locally. With none, it queries the OSV.dev API. `SWIVY_REGISTRY_TOKEN` supplies a bearer token for registry pulls. `SWIVY_MIRROR_KEY` is the fallback for `db update --mirror --mirror-key`.

## Build from source

**Zig** 0.16.0, the `minimum_zig_version` in `build.zig.zon`. [just](https://github.com/casey/just) is optional. [corail](https://github.com/coraild-labs/corail) must sit at `../zocker`. `zocker.lock` pins the commit `just zocker-check` verifies.

```bash
zig build
zig build -Doptimize=ReleaseFast
zig build test
```

| Recipe | Description |
| --- | --- |
| `just build` | Debug build |
| `just test` | Offline fixture tests |
| `just ci` | Format check and `just test` |
| `just release` | Static binaries and `SHA256SUMS` under `dist/` |
| `just bench` | Median wall time of swivy and Trivy on the fixture set |
| `just bench-check` | Fail when a swivy median exceeds `bench/budget.json` |
| `just parity` | Diff inventory and findings against Trivy on 11 pinned images |
| `just docs-serve` | Serve the book in [`docs/site/`](docs/site/) at http://localhost:3000 |

## Benchmarks

`just bench` is the offline comparison: `docker save` tarballs in the `ci` set, ReleaseFast, median of 5 iterations. This table is the run recorded in [`bench/baseline.json`](bench/baseline.json) on Linux x86_64 (22 cores, git `442df1f`) against Trivy 0.67.0. swivy's median peak RSS on these images is about 2 MB.

| Image | swivy | Trivy 0.67.0 |
| --- | ---: | ---: |
| alpine | **1.32 ms** | 51.26 ms |
| debian | **1.25 ms** | 52.91 ms |
| ubuntu | **1.32 ms** | 54.74 ms |
| ubi9 | **1.36 ms** | 46.77 ms |
| distroless | **1.33 ms** | 49.11 ms |
| whiteout | **1.81 ms** | 45.87 ms |

`just parity` compares inventory and findings on 11 real images (Alpine, Debian, Ubuntu, UBI9, distroless, Python, Node, Go, a JRE image, Ruby, Rust). Every difference is checked against [`bench/parity/explained.json`](bench/parity/explained.json). The documented result is zero unexplained differences.

`just bench-live` times a registry pull, cold and warm, beside `docker pull` plus a scan. On a cold cache the wall time tracks the bytes transferred. The table above is the scanner comparison.

## License

TBD.
