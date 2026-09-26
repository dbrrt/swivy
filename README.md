# z2

A container image vulnerability scanner in Zig, built to be dramatically
faster than [Trivy](https://github.com/aquasecurity/trivy) at equal or
better accuracy — every stage streams and runs in parallel, matched with a
local, memory-mapped vulnerability database that reads with zero locks and
zero allocation.

```sh
z2 db update           # build a local database once (or z2 db update --mirror <url>)
z2 scan alpine:3.20    # pull, inventory, match, report — no daemon required
```

## Documentation

The full documentation site (getting started, functionality, the Zig
internals, CLI reference) lives under [`docs/site/`](docs/site/) and is
built with [mdBook](https://rust-lang.github.io/mdBook/):

```sh
just docs-serve   # build and serve the book locally at http://localhost:3000
just docs-build   # build to docs/site/book/
```

## Building

```sh
git clone https://github.com/authdog-labs/z2
git clone https://github.com/dbrrt/zocker ../zocker   # sibling dependency
cd z2
just build
just test
```

See [Building z2](docs/site/src/getting-started/building.md) for
prerequisites and release builds.

## Status

All of waves 1 through 9 are implemented and independently verified,
including continuous real-image parity against Trivy (currently 0
unexplained differences across 11 pinned reference images) — see
[`specs/ROADMAP.md`](specs/ROADMAP.md) for the full wave-by-wave status,
including the handful of performance targets a wave's own review found
honestly unmet rather than silently dropped.

## License

TBD.
