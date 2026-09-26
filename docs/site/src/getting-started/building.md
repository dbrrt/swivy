# Building z2

## Prerequisites

- **Zig 0.16** (the exact toolchain z2 targets; check with `zig version`).
- A sibling checkout of [zocker](https://github.com/dbrrt/zocker) at
  `../zocker` relative to this repository. z2 imports it as a Zig module
  for registry pulls and layer streaming (`build.zig.zon`'s
  `.zocker = .{ .path = "../zocker" }`); it isn't vendored. `zocker.lock`
  pins the exact commit z2 was last built and verified against.
- [`just`](https://github.com/casey/just) (optional, but every command in
  this book assumes it — it's a thin wrapper over the same `zig build`
  invocations).

## Build

```sh
git clone <this-repo>
git clone https://github.com/dbrrt/zocker ../zocker   # sibling checkout
cd z2
just build          # zig build
just test           # zig build test — offline, no network needed
```

`just test` should finish in a few seconds and print nothing but a summary
line on success — the project's fixture-driven test suite never touches
the network (see [Testing philosophy](../internals/testing.md)).

For a release-quality binary:

```sh
zig build -Doptimize=ReleaseFast
./zig-out/bin/z2 --version
```

`z2 --version` prints the version from `build.zig.zon` and the git short
SHA it was built from — useful for confirming exactly what you're running.

## Cross-compiled release binaries

```sh
just release
```

produces stripped, statically-linked binaries under `dist/` for
`x86_64-linux-musl`, `aarch64-linux-musl`, and `aarch64-macos`, plus a
`SHA256SUMS` file, and smoke-tests the host-architecture one.

## Verifying everything works

```sh
just ci             # fmt-check + test
just bench-check    # builds ReleaseFast, times z2 against Trivy on the
                     # committed fixture set, fails on a budget regression
```

`bench-check` needs [Trivy](https://github.com/aquasecurity/trivy) on your
`PATH` for the comparison columns; it still runs (with Trivy's columns
reading "n/a") if Trivy isn't installed, since the budget it enforces is
about z2's own numbers.
