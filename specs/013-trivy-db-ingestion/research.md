# Phase 0 Research: trivy-db Ingestion

## Decision: fetch mechanism
**Decision**: Fetch `ghcr.io/aquasecurity/trivy-db:2` with the same raw
OCI registry API calls swivy already uses for image layers (anonymous bearer
token from `/token?scope=repository:aquasecurity/trivy-db:pull`, then
`GET /v2/aquasecurity/trivy-db/manifests/2` and `.../blobs/sha256:...`),
not `docker pull`.

**Rationale**: confirmed empirically this session — plain `docker pull`
fails on this artifact ("unsupported media type
application/vnd.oci.empty.v1+json", since trivy-db uses an OCI artifact
manifest with an empty config, not a normal image manifest). The raw
registry API path swivy's own `src/registry.zig` already implements handles
this artifact manifest shape directly (it doesn't care about the config
media type, only about the layer blob it wants).

**Alternatives considered**: shelling out to `docker`/`oras` — rejected,
adds an external-tool dependency and breaks offline/single-binary use;
also demonstrated to fail on this specific artifact's media type anyway.

## Decision: extraction
**Decision**: `db.tar.gz` (the single layer blob) is gzip-decompressed
with `std.compress.gzip` and read as a tar stream with `std.tar`
(both stdlib, both already linked for image-layer extraction), streaming
straight to a temp file for `trivy.db` (too large, ~1.4 GB, to hold
in memory) and directly into memory for the small `metadata.json`.

**Rationale**: identical tooling to layer extraction; no new dependency.

## Decision: BoltDB on-disk format (scope for the new reader)
**Decision**: implement read-only traversal only, against bbolt's stable,
documented-by-source on-disk layout:
- File is a sequence of fixed-size pages (page size read from the first
  meta page, typically the OS page size, 4096).
- Two meta pages (page IDs 0 and 1) alternate; each has a checksum and a
  transaction ID. The reader picks the meta page with the higher valid
  txid whose checksum matches, exactly as bbolt itself does on open,
  which is what makes an ingest read tolerant of the file being one that
  was `Close()`d cleanly (trivy-db always is, since it's built offline).
- The valid meta page points at the root bucket's root page ID.
- Interior nodes are **branch pages** (pgid + separator key per entry,
  pointing at child pages); **leaf pages** hold either plain key/value
  entries or, when a key's value is itself a sub-bucket, an inline bucket
  header followed by that sub-bucket's own inline leaf page, or (when the
  sub-bucket is too big to inline) a bucket header whose root pgid points
  elsewhere in the file, walked the same way as the top-level bucket.
- The reader needs no write path, no freelist interpretation beyond
  skipping it, and no transaction/cursor mutation API — trivy-db is
  opened once, walked once, per `db update --source trivy-db` run.

**Rationale**: this is the minimum slice of BoltDB's format that
satisfies FR-003; matches the project's established practice (see
`src/pkgdb.zig`'s rpm BDB/sqlite/ndb readers) of implementing exactly the
read path a real, empirically-inspected file needs rather than a general
implementation of the upstream library.

**Validation plan**: a small fixture BoltDB file, built once with a real
Go program using `go.etcd.io/bbolt` (the same tool already used this
session to inspect the real artifact) containing every bucket shape this
spec documents, is committed at `tests/fixtures/trivydb/mini.trivy.db`
and is the target `zig build test` validates the reader against — not a
byte-format assumption, an empirically-generated real BoltDB file.

**Alternatives considered**: porting bbolt's freelist/write path — out of
scope, unnecessary for a read-only consumer, and a much larger surface to
get right and to keep in sync with format changes we don't control.

## Decision: mapping trivy-db records onto `AdvisoryRow`
**Decision**: reuse `partition.zig`'s existing per-record shape and
precedence rules rather than adding a second, parallel classification:
- `vulnerability` bucket's `Severity` string / `VendorSeverity` /
  `CVSS` map feed the same `pickCvss` precedence
  (`database_specific.severity` / CVSS v3 / CVSS v2 → `SeverityClass`)
  already used for OSV.dev's `database_specific` field, with trivy-db's
  string severity treated as the `database_specific.severity` input.
- OS-distro bucket records' `FixedVersion` string is encoded with
  `nativeSchemeForBase`'s existing per-ecosystem version scheme (the
  top-level bucket name, lowercased/stripped of its version suffix, maps
  to the same base ecosystem `partition.zig` already resolves for
  OSV.dev, e.g. `"debian 12"` → `Debian`'s scheme, `"ubuntu 22.04"` →
  Ubuntu's).
- Language-ecosystem bucket records' `VulnerableVersions` range strings
  are fed through the same range-flattening interval-sweep
  (`sweepRange`) already used for OSV.dev `affected[].ranges`, per that
  ecosystem's scheme.
- A record with a numeric `Severity` and no `FixedVersion` maps to an
  advisory row with severity set and no fixed version, identically to
  how an OSV.dev advisory with `database_specific.severity` but no fixed
  range is represented today.

**Rationale**: satisfies FR-004/FR-005 directly — avoids a second
severity/version-scheme implementation that could silently drift from
the OSV.dev path's behavior, which is exactly the kind of duplication
Constitution VI (prefer a plain function over an abstraction) argues
against once one already exists and fits.

## Open item carried into implementation (not blocking design)
The wolfi `"FixedVersion":"0"` sentinel's exact intended meaning (a
placeholder for "fix version not yet assigned" vs. some other convention)
is treated per spec.md's Edge Cases as equivalent to "no known fix";
implementation should re-confirm against a handful of real wolfi entries
whose CVE IDs have known public status before this ships, and note the
finding in tasks.md's outcome section either way.
