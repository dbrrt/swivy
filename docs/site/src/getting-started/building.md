# Building swivy

## Prerequisites

- **Zig 0.16** (the exact toolchain swivy targets; check with `zig version`).
- A sibling checkout of [corail](https://github.com/coraild-labs/corail) at
  `../corail` relative to this repository. swivy imports it as a Zig module
  for registry pulls and layer streaming (`build.zig.zon`'s
  `.corail = .{ .path = "../corail" }`); it isn't vendored. `corail.lock`
  pins the exact commit swivy was last built and verified against.
- [moon](https://moonrepo.dev) 2.6 or newer (pinned in `.prototools`). Every
  command in this book is a moon task in `moon.yml`, a thin wrapper over
  the same `zig build` invocations. Extra arguments go after `--`.

## Build

```sh
git clone <this-repo>
git clone https://github.com/coraild-labs/corail ../corail   # sibling checkout
cd swivy
moon run build     # zig build
moon run test      # zig build test — offline, no network needed
```

`moon run test` should finish in a few seconds and print nothing but a summary
line on success — the project's fixture-driven test suite never touches
the network (see [Testing philosophy](../internals/testing.md)).

For a release-quality binary:

```sh
zig build -Doptimize=ReleaseFast
./zig-out/bin/swivy --version
```

`swivy --version` prints the version from `build.zig.zon` and the git short
SHA it was built from — useful for confirming exactly what you're running.

## Cross-compiled release binaries

```sh
moon run release
```

produces stripped, statically-linked binaries under `dist/` for
`x86_64-linux-musl`, `aarch64-linux-musl`, and `aarch64-macos`, plus a
`SHA256SUMS` file, and smoke-tests the host-architecture one.

The Tag release action tags the chosen commit `v<version>`, where
`<version>` is `.version` in `build.zig.zon`, and starts
`.github/workflows/release.yml` on that tag. Pushing a `v<version>` tag
yourself (optional `-prerelease` suffix) runs the same workflow. It opens
the GitHub release. It attaches `swivy_amd64.deb`, `swivy_arm64.deb`,
and `swivy.pkg`, plus `SHA256SUMS`, after a macOS runner executes the
Apple Silicon binary.

## Verifying everything works

```sh
moon run ci            # fmt-check + test
moon run bench-check   # builds ReleaseFast, times swivy against Trivy on the
                        # committed fixture set, fails on a budget regression
```

`bench-check` needs [Trivy](https://github.com/aquasecurity/trivy) on your
`PATH` for the comparison columns; it still runs (with Trivy's columns
reading "n/a") if Trivy isn't installed, since the budget it enforces is
about swivy's own numbers.
