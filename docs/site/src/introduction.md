# Introduction

swivy is a container image vulnerability scanner, built in Zig, with one
overriding design goal: be dramatically faster than [Trivy][trivy] at equal
or better accuracy, by streaming and parallelizing every stage of a scan
instead of buffering and matching serially.

On the fixture set this project measures itself against, swivy comes in at
roughly **1.2–2.5 ms** median wall time per image, against Trivy's
**50–70 ms** — about 30–45x, offline, on the same hardware, same images. Real
image parity against Trivy is tracked continuously (see
[Benchmarking and parity](./functionality/benchmarking.md)): as of the last
run, 11 real reference images (Alpine, Debian, Ubuntu, UBI9, distroless,
Python, Node, Go, a JRE image, Ruby, Rust) produce **zero unexplained
differences** in package inventory or vulnerability findings against Trivy.

[trivy]: https://github.com/aquasecurity/trivy

## What swivy scans

A single `swivy scan` command accepts six different kinds of target:

- a **registry reference** (`swivy scan alpine:3.20`), pulled directly — no
  Docker daemon required;
- a **`docker save` tarball** (`--tar`), for the daemon-based workflow;
- an **OCI image layout directory** (`--oci-layout`);
- a **filesystem tree or extracted rootfs** (`--fs`);
- a **git repository**, local or a shallow-cloned URL (`--repo`);
- an **existing SBOM** in CycloneDX or SPDX JSON (`--sbom`), matched without
  re-inventorying anything.

Every one of these funnels into the same inventory → match → report
pipeline, so a scan means the same thing regardless of where the bytes
came from.

## What swivy finds

- **OS packages**: Alpine (apk), Debian/Ubuntu (dpkg, including the
  distroless `status.d` layout), and rpm-family distros (SQLite, ndb, and
  legacy BerkeleyDB-backed `rpmdb`), with release-precise vulnerability
  matching (`Alpine:v3.20`, `Debian:12`, `Red Hat:enterprise_linux:9::...`,
  not just the generic distro name).
- **Language dependencies**: npm, PyPI, Go modules (including the Go
  toolchain's own stdlib), Maven (including nested jars), RubyGems, and
  crates.io, read straight out of lockfiles, installed package metadata, and
  binaries — no separate SBOM step required.
- **Matches**, either against a local, fully offline vulnerability database
  built from OSV.dev's own data, or live against the OSV.dev API when no
  local database is present.

## What swivy reports

Findings come with severity (CVSS score and class, distro-specific severity
preferred when it disagrees with a generic CVSS class), a fixed version
when one exists, and aliases. Output is a human table, a versioned JSON
document, SARIF 2.1.0 (for GitHub code scanning), or a CycloneDX 1.6 SBOM
with embedded vulnerabilities — and `--severity`, `--ignore-unfixed`, and an
ignore-file give you a real pass/fail contract for CI.

## Where to go next

- New to swivy? Start with [Building swivy](./getting-started/building.md) and
  [Your first scan](./getting-started/first-scan.md).
- Want to know what it can find? See [Functionality](./functionality/os-packages.md).
- Curious how it's built, or contributing code? See
  [Zig Internals](./internals/why-zig.md).
