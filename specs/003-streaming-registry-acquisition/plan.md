# Implementation Plan: Streaming Registry Acquisition

**Branch**: `main` | **Date**: 2026-09-24 | **Spec**: [spec.md](./spec.md)

## Decision (2026-09-24): reuse corail as the acquisition engine

`/home/david/dev/corail` (github.com/coraild-labs/corail, private) already implements
the hard parts of this wave in stdlib-only Zig 0.16: Docker Hub token auth,
a warmed keep-alive connection pool with a DNS/connect policy shim, manifest
and token caches, one-pass `HTTP → sha256 → inflate → tar` streaming with
digest-verified rollback, and a parallel per-layer worker model. It is being
generalized (pluggable tar `Sink`, any registry via `WWW-Authenticate`
discovery, zstd, platform selection, a `persist_blobs=false` mode that never
touches disk, and `pull_stream.pullStream` as a library entry point) so swivy can
import it as the `corail` module. swivy then contributes only its
`MetadataSink` (package databases, os-release, whiteouts) and the tarball /
OCI-layout sources. Dependency form: `.path = "../corail"` in
`build.zig.zon` (approved by the owner 2026-09-24). The GitHub CI workflow is
disabled on GitHub (`gh workflow disable CI`) until corail checkout in CI is
sorted; `moon run ci` remains the local gate. Constitution V justification: the
dependency is the same author's stdlib-only Zig code, already benchmarked and
guarded by its own `bench-check`, and replaces ~1.5k lines swivy would otherwise
duplicate.

## Summary

Introduce an `ImageSource` abstraction with three implementations (registry,
`docker save` tarball, OCI layout directory) that all yield an ordered list of
layer descriptors and, per layer, a streaming `Io.Reader` for the blob. Replace
`scanLayer`'s buffer-whole-layer path with a streaming pipeline:
reader → (gzip | zstd | identity) decompressor → `std.tar.Iterator` →
classifier, buffering only relevant entries. Add a content-addressed layer
metadata cache keyed by digest, a registry client (OCI Distribution API,
token auth, digest verification, Range resume, bounded retries), Docker
credential resolution, and `--platform`, `--parallel`, `--no-cache`,
`--from docker` flags. `docker save` via the daemon becomes a fallback.

## Technical Context

Zig 0.16 stdlib only: `std.http.Client` (`Response.reader` for streaming
bodies), `std.compress.flate`/`zstd`, `std.tar`, `std.crypto.hash.sha2` for
digest verification, `std.json`, `Io.File.readPositional`. Storage: layer
cache files under `$XDG_CACHE_HOME/swivy/layers`. Tests: offline, using a
loopback `std.http.Server` that serves a fixture registry (index → manifest →
blobs from `testdata/`), the existing tarball fixtures, and a new OCI layout
fixture directory. Target Linux x86_64/aarch64. Performance goal: ≥3x median
wall improvement over `bench/baseline.json` on the ci set and peak RSS bounded
by the largest single relevant entry (spec SC-001/SC-002), measured with wave
2's harness.

## Constitution Check

- I Performance: PASS — this wave removes whole-layer buffering and the
  `docker save` round-trip; bench gate from wave 2 enforces no regression.
- II Concurrency: PASS — one task per layer as today, each with its own
  stream, arena and slot; download concurrency limited by a semaphore-free
  approach: spawn at most `--parallel` tasks per round from the parent.
- III Parity: PASS — registry and tarball paths must produce byte-identical
  JSON (SC-004).
- IV Tests: PASS — fixture registry served on loopback; no live network.
- V Stdlib: PASS — zstd is in stdlib, no new dependency.
- VI Simplicity: `ImageSource` is a tagged union with three variants, not a
  vtable hierarchy; the streaming reader chain is composed from stdlib
  readers.

## Project Structure

```text
src/
├── source.zig        # ImageSource (registry | tarball | oci_layout), LayerDescriptor
├── registry.zig      # OCI Distribution client: auth, manifests, blobs, resume
├── credentials.zig   # ~/.docker/config.json auths + credential helpers
├── layercache.zig    # digest-keyed metadata cache, versioned format
├── stream.zig        # decompressor selection (gzip/zstd/identity) + digest verifier
├── image.zig         # tarball offset index, OCI layout reader (extend)
├── scanner.zig       # scanLayer streams from ImageSource; parallel cap; cache
└── main.zig          # new flags; --from docker fallback
testdata/registry/    # fixture registry served by tests (manifests, blobs)
testdata/oci-layout/  # OCI layout fixture
```
