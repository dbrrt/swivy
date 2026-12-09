<h1 align="center">swivy</h1>

<p align="center">
<b>Container image vulnerability scanner in Zig.</b>
</p>

<p align="center">
  <a href="https://ziglang.org/download/"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/zig-0.16.0-f7a41d.svg" /></a>
</p>

Pulls an image, streams each layer, and matches OS packages and language dependencies against a local memory-mapped database. Also accepts a `docker save` tarball, an OCI layout, a directory, a git repo, or a CycloneDX or SPDX SBOM.

Status and the next waves are in the [roadmap](specs/ROADMAP.md). Flags are in the [CLI reference](docs/site/src/reference/cli.md). JSON fields are in the [report schema](docs/site/src/reference/report-schema.md).

## Install

Zig 0.16.0 on `PATH`, a sibling checkout of [corail](https://github.com/coraild-labs/corail), and [moon](https://moonrepo.dev) 2.6.9 (pinned in `.prototools`). `corail.lock` is the commit `moon run corail-check` verifies.

```bash
git clone https://github.com/dbrrt/swivy
git clone https://github.com/coraild-labs/corail ../corail
cd swivy
moon run build
```

Binary: `zig-out/bin/swivy`. `moon run release` writes stripped static binaries for `x86_64-linux-musl`, `aarch64-linux-musl`, and `aarch64-macos` under `dist/`, plus `dist/SHA256SUMS`.

## Scan

```bash
swivy db update
swivy scan alpine:3.20
```

`db update` builds a database under `$XDG_CACHE_HOME/swivy/db` (or `~/.cache/swivy/db`). From a checkout, `moon run scan -- alpine:3.20` is the same scan.

| Target | Command |
| --- | --- |
| Registry reference | `swivy scan alpine:3.20` |
| `docker save` tarball | `swivy scan --tar <path>` |
| OCI layout | `swivy scan --oci-layout <dir>` |
| Directory or rootfs | `swivy scan --fs <dir>` |
| Git repository | `swivy scan --repo <path-or-url>` |
| CycloneDX or SPDX JSON | `swivy scan --sbom <file>` |

`db update`, `db status`, `db verify`, `db gc`, `db rollback`, and `cache gc` manage the database and the layer cache. Reports: table, JSON, SARIF, or CycloneDX (`--format`).

## Tasks

| Task | Description |
| --- | --- |
| `moon run build` | Debug build |
| `moon run test` | Offline fixture tests |
| `moon run ci` | Format check and tests |
| `moon run release` | Static binaries under `dist/` |
| `moon run bench` | swivy vs Trivy on the fixture set |
| `moon run bench-check` | Fail when a median exceeds `bench/budget.json` |
| `moon run parity` | Diff findings against Trivy on 11 pinned images |
| `moon run docs-serve` | Docs at http://localhost:3000 |

`zig build`, `zig build -Doptimize=ReleaseFast`, and `zig build test` are the same steps without moon.

## Benchmarks

Offline ReleaseFast medians from [`bench/baseline.json`](bench/baseline.json), Linux x86_64, Trivy 0.67.0. Peak RSS on these images is about 2 MB.

| Image | swivy | Trivy 0.67.0 |
| --- | ---: | ---: |
| alpine | **1.32 ms** | 51.26 ms |
| debian | **1.25 ms** | 52.91 ms |
| ubuntu | **1.32 ms** | 54.74 ms |
| ubi9 | **1.36 ms** | 46.77 ms |
| distroless | **1.33 ms** | 49.11 ms |
| whiteout | **1.81 ms** | 45.87 ms |

`moon run parity` on 11 real images has zero unexplained differences ([`bench/parity/explained.json`](bench/parity/explained.json)).

## License

TBD.
