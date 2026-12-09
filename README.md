<h1 align="center">swivy</h1>

<p align="center">
<b>Container image vulnerability scanner in Zig.</b>
</p>

<p align="center">
  <a href="https://ziglang.org/download/"><img alt="Zig 0.16.0" src="https://img.shields.io/badge/zig-0.16.0-f7a41d.svg" /></a>
  <a href="https://github.com/dbrrt/swivy/actions/workflows/ci.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/dbrrt/swivy/ci.yml?branch=main&label=tests" /></a>
</p>

<p align="center">
<a href="https://dbrrt.github.io/swivy/">Docs</a> ·
<a href="#install">Install</a> ·
<a href="#features">Features</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="#build-from-source">Build from source</a> ·
<a href="#benchmarks">Benchmarks</a> ·
<a href="#security">Security</a>
</p>

```bash
swivy scan alpine:3.20
```

## Install

[GitHub releases](https://github.com/dbrrt/swivy/releases) attach a static binary for Linux x86_64, Linux aarch64, and macOS Apple Silicon (15 or newer). The [install guide](https://dbrrt.github.io/swivy/guide/#download) checks the download.

Linux x86_64:

```bash
curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-x86_64-linux-musl.tar.gz
curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/SHA256SUMS
grep swivy-x86_64-linux-musl.tar.gz SHA256SUMS | sha256sum -c
tar -xzf swivy-x86_64-linux-musl.tar.gz
```

Linux aarch64:

```bash
curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-aarch64-linux-musl.tar.gz
grep swivy-aarch64-linux-musl.tar.gz SHA256SUMS | sha256sum -c
tar -xzf swivy-aarch64-linux-musl.tar.gz
```

macOS Apple Silicon:

```bash
curl -fsSL -O https://github.com/dbrrt/swivy/releases/latest/download/swivy-aarch64-macos.tar.gz
grep swivy-aarch64-macos.tar.gz SHA256SUMS | shasum -a 256 -c
tar -xzf swivy-aarch64-macos.tar.gz
```

Clear the quarantine flag when Gatekeeper blocks the unsigned binary.

```bash
xattr -d com.apple.quarantine swivy
```

Zig 0.16.0. The [library install](https://dbrrt.github.io/swivy/guide/#fetch) uses this fetch.

```bash
zig fetch --save git+https://github.com/dbrrt/swivy.git
```

```zig
const swivy_dep = b.dependency("swivy", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("swivy", swivy_dep.module("swivy"));
```

A checkout can use a path instead of a fetch.

```zig
.swivy = .{ .path = "../swivy" },
```

## Features

- Pulls a registry image and streams each layer. No Docker daemon.
- Also scans a tarball, an OCI layout, a directory, a git repo, or a CycloneDX or SPDX SBOM.
- Matches OS packages and language dependencies against a local database, and falls back to OSV.dev.
- Writes a table, JSON, SARIF, or CycloneDX.
- Findings on the 11 pinned images match Trivy, with no unexplained differences.

## Docs

[https://dbrrt.github.io/swivy/](https://dbrrt.github.io/swivy/)

## Quick start

A scan matches against the local database after one update.

```bash
swivy db update
```

## Build from source

Clone both repositories. Tasks use Zig 0.16.0 and moon 2.6.8.

```bash
git clone https://github.com/dbrrt/swivy
git clone https://github.com/coraild-labs/corail ../corail
```

| Task | Description |
| --- | --- |
| `moon run swivy:build` | Debug build |
| `moon run swivy:test` | Offline fixture tests |
| `moon run swivy:ci` | Format check and tests |
| `moon run swivy:release` | Static binaries under `dist/` |
| `moon run swivy:bench` | Time the fixture set |
| `moon run swivy:bench-check` | Fail when a median exceeds `bench/budget.json` |
| `moon run swivy:parity` | Diff findings against Trivy on 11 pinned images |
| `moon run site:build` | Build the documentation site |
| `moon run site:dev` | Start the documentation site |

## Benchmarks

Offline ReleaseFast scans of the fixture tarballs: each cell is the median wall time, and this run is not a ranking ([method](bench/README.md)).

| Library | alpine | debian | ubuntu | ubi9 | distroless | whiteout |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **swivy** | **1.32 ms** | **1.25 ms** | **1.32 ms** | **1.36 ms** | **1.33 ms** | **1.81 ms** |
| Trivy 0.67.0 | 51.26 ms | 52.91 ms | 54.74 ms | 46.77 ms | 49.11 ms | 45.87 ms |

## Security

This accepts an unsigned database.

```bash
swivy db update --mirror --insecure-mirror
```

Pass the key instead.

```bash
swivy db update --mirror --mirror-key "$SWIVY_MIRROR_KEY"
```
