# Quickstart: Validating OS Detection and Layer Semantics

## Prerequisites

- Zig 0.16 toolchain (`zig version` → `0.16.0`), already required by the
  scaffold.
- moon 2.6 or newer (tasks in `moon.yml`), or run `zig build` / `zig build test` directly.
- No network required — every scenario below runs offline against committed
  fixtures.

## Setup

```sh
cd /home/david/dev/swivy
zig build test   # baseline: should already pass before this feature's changes
```

## Scenario 1 — Release-precise OS matching (User Story 1)

```sh
zig build run -- scan --tar testdata/alpine/image.tar --format json --offline
```

**Expected**: JSON output's `os` object shows `{"family":"alpine","version":"3.20.3"}`
and every Alpine package would be queried (in online mode) under ecosystem
`Alpine:v3.20`. Covered by a unit test in `osrelease.zig` asserting
`osvEcosystem()` on parsed fixture content, so no live OSV call is needed to
validate this scenario.

## Scenario 2 — Whiteouts (User Story 2)

```sh
zig build run -- scan --tar testdata/whiteout/image.tar --format json --offline
```

**Expected**: `testdata/whiteout/image.tar` has 3 layers — install a dpkg
status db, whiteout it, reinstall a smaller one. Output package list matches
only the final layer's packages; `zig build test` includes an integration
test asserting the exact package count and names.

## Scenario 3 — rpm databases (User Story 3)

```sh
zig build run -- scan --tar testdata/ubi9/image.tar --format table --offline
```

**Expected**: table output lists packages parsed from whichever rpm backend
the fixture uses (sqlite for UBI9). Per-format unit tests in `pkgdb.zig`
additionally exercise the BDB and ndb readers directly against
`testdata/rpm/{sqlite,bdb,ndb}.db` fixtures, asserting the same known
name/version set regardless of container format.

## Scenario 4 — OSV pagination and retry (User Story 4)

Exercised entirely by `zig build test` — no manual run needed:

- `osv.zig`'s test block serves a fake initial response carrying
  `next_page_token` and a fake follow-up response, asserting the merged
  finding list contains vulnerabilities from both pages.
- A second test simulates two `429` responses followed by a success,
  asserting the request eventually succeeds and that a third consecutive
  failure surfaces `error.OsvRequestFailed`.

## Full validation

```sh
moon run fmt-check
moon run test
```

Both must pass offline. `zig build test` should complete in well under 30s
per spec SC-004, including all new fixtures.

Observed 2026-09-24 on the implementation machine: 22 tests, 1.2s wall
(cached compile), all fixtures included.

## Parity check (manual, needs Trivy + Docker/registry access — not part of
`zig build test`)

```sh
trivy image --format json alpine:3.20 > /tmp/trivy.json
zig build run -- scan alpine:3.20 --format json > /tmp/swivy.json
# compare package name/version sets and finding ID sets per spec SC-001/SC-002
```

This manual check validates SC-001/SC-002 against live data; it is not
required to pass CI (wave 002 formalizes this as an automated benchmark/parity
check) but is the way to confirm real-world parity before merging this wave.
