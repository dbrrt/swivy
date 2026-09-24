# Test fixtures

All fixtures here are small, synthetic, and committed so `zig build test`
runs fully offline (Constitution Principle IV). None are extracted from a
real container registry or a real `docker save`; they're built to match the
on-disk formats z2 parses.

## Image tarballs (`docker save`-shaped)

`alpine/image.tar`, `debian/image.tar`, `ubuntu/image.tar`,
`distroless/image.tar`, `ubi9/image.tar`, `whiteout/image.tar`: each is an
outer tar containing a `manifest.json` (one entry, `Layers` pointing at
`layer<N>/layer.tar`) and one uncompressed tar per layer, holding only the
files z2's classifiers look for (`etc/os-release`, the relevant package
database). Built with a small Python `tarfile`-based helper (see git history
of this directory / the wave 1 implementation notes) — not compressed, since
`image.maybeGunzip` only kicks in for gzip-magic layers and either path is
exercised elsewhere.

- `alpine/image.tar` — Alpine 3.20.3 `os-release` + a 2-package
  `lib/apk/db/installed`.
- `debian/image.tar` — Debian 12 `os-release` + a 2-package
  `var/lib/dpkg/status`.
- `ubuntu/image.tar` — Ubuntu 22.04 `os-release` (with `ID_LIKE=debian`) + a
  1-package `var/lib/dpkg/status`.
- `distroless/image.tar` — no `os-release`; a single
  `var/lib/dpkg/status.d/libc6` distroless-style per-package file.
- `ubi9/image.tar` — RHEL 9.4 `os-release` + `var/lib/rpm/rpmdb.sqlite`
  (reuses `rpm/sqlite.db`, see below).
- `whiteout/image.tar` — 3 layers: layer 0 installs a 2-package
  `var/lib/dpkg/status`; layer 1 contains `var/lib/dpkg/.wh.status`; layer 2
  installs a fresh 1-package `var/lib/dpkg/status`. Exercises whiteout-aware
  merge (`scanner.zig`'s merge step) — the expected inventory is exactly
  layer 2's single package.

## rpm database fixtures (`rpm/`)

- `rpm/sqlite.db` — a **real** SQLite 3 file, written by Python's stdlib
  `sqlite3` module, with a `Packages(hnum INTEGER PRIMARY KEY, blob BLOB)`
  table matching rpm's schema, each row's `blob` a hand-built rpm header
  blob (see `src/pkgdb.zig`'s `parseHeaderBlob` doc comment for the format).
  z2's SQLite b-tree reader (`parseRpmSqlite`) is validated against this
  genuine SQLite file, not just a self-consistent one.
- `rpm/bdb.db` — a **self-consistent, hand-built** fixture matching the
  BerkeleyDB hash-format layout documented in
  `specs/001-os-detection-layer-semantics/research.md` §5: a generic
  metadata page (magic `0x00061561`, little-endian) followed by one hash
  page holding key/data item pairs. **This is not extracted from a real
  Berkeley DB / rpm installation** — no such tool was available when this
  fixture was built. It proves `parseRpmBdb` is internally consistent with
  the documented format; it does not by itself prove compatibility with a
  real RHEL/CentOS 7-era image's `var/lib/rpm/Packages`. Recommended
  follow-up: replace with (or add) a real fixture extracted via
  `docker save centos:7` once registry/Docker access is available, and
  re-run `parseRpmBdb` against it.
- `rpm/ndb.db` — likewise a self-consistent fixture matching the ndb layout
  in research.md §6 (`RpmP` magic, a fixed slot table, blob storage). Same
  caveat as `bdb.db`: not cross-checked against a real rpm-written ndb file.

## OSV fixtures (`osv/`)

Recorded-shape `querybatch` response JSON used to test pagination and retry
in `src/osv.zig`, without any live network call. See `src/osv.zig`'s test
block for how they're used.
