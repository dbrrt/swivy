# Contract: `swivy db update --source`

```text
swivy db update [--db-dir <dir>] [--ecosystems <a,b,c>] [--base-url <url>]
             [--parallel <n>] [--shard-bytes <n>] [--gc-grace <seconds>]
             [--wait[=<seconds>]] [--timings]
             [--source osv|trivy-db|both]
```

- `--source` is optional; omitting it is byte-for-byte identical to
  today's behavior (`osv`), including for `--ecosystems` filtering (which
  applies only to the `osv` source — trivy-db has no equivalent flag in
  this wave; ingesting a subset of trivy-db's ~100+ buckets is out of
  scope, tracked as future work if needed).
- `--source trivy-db` and `--source both` require network access (the
  `ghcr.io` pull) exactly as `--source osv`'s default already does;
  `--offline`/`--db-only` at scan time are unaffected either way.
- Exit codes, `--wait`/lock semantics (exit 75 on an uncompletable wait)
  and `--gc-grace` behavior are unchanged and apply uniformly across
  sources sharing one generation.

## Contract: `swivy db status`

Adds, only when the current generation includes trivy-db-sourced shards:

```json
{
  "trivy_db": {
    "version": 2,
    "updated_at": "2026-09-26T19:03:57Z",
    "next_update": "2026-09-27T19:03:57Z"
  }
}
```

Absent entirely (not `null`, not an empty object) when the current
generation has no trivy-db-sourced data — matches the existing pattern of
omitting fields that don't apply rather than emitting placeholders.

## Contract: `BoltDb` reader error surface

Any of the following MUST return a distinct, named error (never a panic,
never a silently-truncated read), so `db update --source trivy-db`
reports a clear failure rather than an incomplete database:
- `error.InvalidMetaPage` — both meta pages fail checksum/txid validation.
- `error.UnsupportedPageFlags` — a page's flags aren't one of
  branch/leaf/meta/freelist as this reader understands them.
- `error.TruncatedFile` — the mmap is shorter than a page it needs to read.
- `error.BucketNotFound` — `cursor()` given a bucket path that doesn't
  resolve (used by ingestion to detect trivy-db schema drift explicitly,
  rather than silently ingesting zero records for a renamed bucket).
