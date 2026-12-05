# Why Zig, why fast

swivy's constitution states its goal plainly: *be dramatically faster than
Trivy at equal or better accuracy by parallelizing every stage of the scan
and never doing work twice.* Zig was chosen for reasons that map directly
onto that goal, not incidentally:

- **A single static binary, no runtime.** No garbage collector to pause a
  hot path, no dynamic linker resolution at startup, no VM to warm up. `swivy
  scan`'s own process floor is sub-millisecond.
- **`std.Io` gives structured concurrency as a first-class primitive**, not
  a library bolted on top — see
  [The structured-concurrency pattern](./concurrency.md). Every stage of
  the pipeline (acquire, extract, inventory, match, report) is a
  parallel fan-out by construction, not an afterthought.
- **No hidden allocation.** Every allocator is explicit and every
  concurrent task owns its own arena; nothing allocates from a shared heap
  under a lock. This is what makes the local database's match path (see
  [Strata](./strata.md)) genuinely lock-free and allocation-free, not just
  "usually fast".
- **Manual memory layout control** is what makes Strata's on-disk format
  possible at all: every table is a `mmap`-able array of fixed-size
  `extern struct`s, read with zero parsing and zero copying at scan time.

## The stdlib-first rule

swivy's constitution requires every new dependency to be justified in a
design document, and the bar is high: as of this writing, the *only*
non-stdlib dependency is [zocker](./zocker.md), imported as a source
module (not a linked library) for the same reason swivy exists — it's
already a fast, parallel, Zig-native implementation of the same class of
problem (container image handling), and re-implementing it would mean
duplicating roughly 1,500 lines of already-tested, already-benchmarked
code for no benefit.

Where a real dependency would normally be reached for, swivy implements the
on-disk format directly against the standard library instead:

- rpm's **SQLite**-format package database is read with a from-scratch
  b-tree walker, not `libsqlite3`.
- The local vulnerability database's Ed25519 signing and BLAKE3/CRC-32C
  checksums come straight from `std.crypto`.
- SARIF and CycloneDX documents are written with `std.json`, against the
  public schemas, by hand — there's no schema-validation library in the
  Zig standard library, so conformance is proven by structural tests plus
  a manual cross-check against a real validator, documented where it
  applies.

None of this is dogma for its own sake — every one of these choices is
argued explicitly in a plan document's "Constitution Check" and
"Complexity Tracking" sections before it's implemented (see
[The wave workflow](../contributing/waves.md)).
