# Benchmarking and parity

swivy's core claim — dramatically faster than Trivy at equal or better
accuracy — is measured continuously, not asserted once and forgotten.

## Speed: `moon run bench` / `moon run bench-check`

```sh
moon run bench            # times swivy and Trivy on the committed fixture set
moon run bench-check      # same, but fails the build on a regression
```

Every scan stage can be broken down with `--timings`:

```sh
swivy scan alpine:3.20 --offline --timings
```

```text
timings:
  stage              ms  tasks        bytes
  manifest          0.1      -            -
  layers            0.3      1          151
  inventory         0.0      -            -
  match             0.0      0            -
  report            0.0      -            -
  total             0.3      -            -
```

`bench-check` runs against a small, offline fixture set as part of the
project's own test gate — this is the number that has to stay green for
any change to land.

## Accuracy: real-image parity against Trivy

```sh
moon run parity-db       # build a local database for the reference ecosystems
moon run parity          # scan 11 real, pinned reference images with both tools
moon run parity-check    # same, but fails on any *unexplained* difference
```

This pulls real images (Alpine, Debian, Ubuntu, UBI9, distroless, Python,
Node, Go, a JRE image, Ruby, Rust) from a real registry, scans each with
Trivy and swivy, and diffs both the package inventory and the vulnerability
finding set. Every difference is classified — missing/extra package,
version mismatch, missing/extra finding, ID spelling — and checked against
`bench/parity/explained.json`, a list of specifically-reasoned, accepted
divergences (different OSV/Trivy data snapshot dates, Trivy tracking
unfixed Red Hat CVEs from a feed OSV.dev doesn't carry, and similar). An
unexplained difference fails the check.

As of the last run: **11/11 images, 17,091 total differences, 0
unexplained.**

This isn't a one-time claim — running real images through this harness is
how several real bugs were actually found, including OS-release ecosystem
strings that silently produced zero findings, an rpm reader that skipped
every package on real (not synthetic) rpm databases, and version-ordering
edge cases that only appear in real advisory data. See
[Testing philosophy](../internals/testing.md) for how this fits alongside
the fixture-driven test suite.

## Live registry speed

```sh
moon run bench-live      # needs docker, trivy, network, and a parity db
```

Times the registry-pull path itself, cold and warm cache, against pulling
via Docker and against Trivy — a like-for-like comparison that charges
`docker pull`'s own time to the Docker/Trivy side, since swivy's registry path
does that work itself. This is diagnostic, not a pass/fail gate: it's
measured the registry path is fundamentally bound by real network transfer
speed on a cold cache, cross-checked against a raw download of the same
layer bytes.
