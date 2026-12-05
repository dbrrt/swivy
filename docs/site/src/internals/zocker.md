# The zocker dependency

swivy doesn't implement its own registry client, tar walker, or layer
decompressor. It imports [zocker](https://github.com/dbrrt/zocker) — a
separate, sibling Zig project (a container runtime, of all things) — as a
source module, and builds its image-acquisition path on top of zocker's
`pull_stream` API.

## Why a sibling project instead of code in this repo

zocker already solved the same problem swivy needs solved: pulling a
container image and streaming its layers as fast as possible, in Zig,
against the same `std.Io` structured-concurrency style this project uses
everywhere else. It has its own benchmark suite, its own measured cold-pull
numbers, and its own test coverage — reusing it means swivy doesn't duplicate
roughly 1,500 lines of already-tested registry-protocol and streaming-tar
code, and any future zocker-side improvement (connection handling, retry
policy, decompression) benefits swivy automatically.

## What swivy actually uses

- **`zocker.registry`** — `Reference` parsing, `WWW-Authenticate`-driven
  auth (Bearer/Basic, any registry, with a Docker Hub fast path), manifest
  and index resolution, platform selection.
- **`zocker.pull_stream`** — the actual pull: given a reference, streams
  every layer concurrently (one task per layer, the same slot-per-task
  pattern swivy uses internally) straight into a caller-supplied sink, with
  `persist_blobs = false` — nothing ever touches disk, and every layer's
  digest is verified inline as it streams.
- **`zocker.tarwalk`** — a pluggable tar-entry sink: one callback per
  entry, decide `.skip` or `.stream` before any body bytes are touched. swivy
  supplies `MetadataSink` (see [Module layout](./module-layout.md)) as that
  sink, so a multi-gigabyte irrelevant file in a layer costs one path
  check, never a byte of allocation.
- **`zocker.layer`** — gzip/zstd/identity decompression, detected from
  media type or magic bytes.

## The contract that matters

zocker's `SinkFactory` can return `.skip` for a layer entirely — no blob
request is made at all — which is exactly what swivy's own
[layer-metadata cache](./module-layout.md) needs: a cache hit means zero
network bytes, not just "walk faster". This contract was added to zocker
specifically to support swivy's use case, and is covered by zocker's own test
suite (a factory that skips one layer issues no blob GET for it, asserted
against a real request count).

## Keeping the two in sync

`zocker.lock`, committed in this repository, pins the exact zocker commit
swivy was last built and verified against. `just zocker-check` fails loudly
when `../zocker`'s checkout drifts from that pin — this is what CI checks
before building anything.
