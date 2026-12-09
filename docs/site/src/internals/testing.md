# Testing philosophy

`zig build test` (and therefore `moon run ci`) is fully offline, always — no
test in the default suite is allowed to reach the network. Anything that
genuinely needs the network or Docker (a real registry pull, a live
OSV.dev round trip, a real image parity comparison) is a separate,
explicitly opt-in `zig build <step>` that's never part of `test` or `ci`:

| Opt-in step | What it does |
|---|---|
| `verify-online` | A real `db update` against live OSV.dev, then a parity check against the reference images. |
| `db-mp-stress` | Multi-process concurrency stress test for the database's publish/GC/reader path — offline, but heavier than a unit test. |
| `synth-corpus-bench` | Generates a synthetic ~100k-advisory corpus to validate build-time performance targets at scale. |
| `fs-bench` | Generates a synthetic ~500k-file tree to validate the filesystem-walk source's performance targets. |
| `parity` / `parity-check` | Real-image Trivy comparison — see [Benchmarking and parity](../functionality/benchmarking.md). |

## Fixtures over mocks

Every parser has unit tests against real-world data excerpts, not
hand-invented shapes — package database excerpts, OSV.dev advisory JSON,
CycloneDX/SPDX documents, even a real SQLite file written by Python's own
`sqlite3` module for the rpm SQLite reader's tests, since a hand-built
fixture risks testing your own misunderstanding of a format rather than
the format itself. Where a real reference tool wasn't available in the
environment a format was implemented in (legacy rpm BerkeleyDB and ndb
formats, at the time), that's stated explicitly in the test's own comments
— a documented risk, not a silent one.

## Real images are load-bearing, not just documentation

The fixture-driven test suite catches regressions; it can't catch a gap in
what the fixtures cover in the first place. Real images have found real
bugs no fixture would have: an OS-release ecosystem string that silently
produced zero findings on every LTS-tagged Ubuntu image, an rpm SQLite
reader that skipped every row once a real database's blobs exceeded one
page, a version-comparison edge case that only appears in one real Go
module's pseudo-version. Every wave that changes correctness-sensitive
code runs the real-image parity check before being considered done — see
[The wave workflow](../contributing/waves.md).

## Adversarial review, not just "tests pass"

Every substantial piece of work in this project's history goes through a
second, adversarial pass that re-runs claims independently rather than
trusting a "tests pass" report — and it's found real problems that unit
tests, scoped to small fixtures, could not: a 40x memory regression that
only appeared on the real multi-hundred-thousand-advisory corpus, a
signature-verification ordering bug, and (twice) a component's own claim
that its tests were green when three of them were actually broken. If a
change is correctness- or security-sensitive, assume the first pass isn't
the last word on it.
