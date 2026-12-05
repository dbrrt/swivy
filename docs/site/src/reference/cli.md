# CLI reference

This page is generated from swivy's own `usage` strings — if it ever drifts
from what `swivy scan --help`-equivalent output actually says, the binary is
the source of truth.

## `swivy scan`

```text
usage: swivy scan (<image-ref> | --tar <path> | --oci-layout <dir> | --fs <dir> |
                   --repo <path|url> | --sbom <file>) [--from docker]
                   [--platform os/arch] [--username <user> --password <pass>]
                   [--format table|json|sarif|cyclonedx] [--chunk <n>] [--offline]
                   [--timings] [--no-cache] [--parallel <n>] [--scanners os|<list>]
                   [--skip-dirs <list>] [--skip-files <list>]
                   [--db-dir <dir>] [--db-max-age <secs>] [--db-only] [--online]
                   [--severity <list>] [--ignore-unfixed] [--ignorefile <path>]
                   [--exit-code <n>] [--output <file>] [--quiet] [--no-progress]
```

Exactly one of `<image-ref>`, `--tar`, `--oci-layout`, `--fs`, `--repo`,
`--sbom` may be given.

| Flag | Meaning |
|---|---|
| `--from docker` | Export via `docker save` instead of pulling from the registry directly (only with an image reference). |
| `--platform os/arch` | Platform to select from a multi-arch manifest or OCI index. Default `linux/amd64`. |
| `--username` / `--password` | Registry Basic credentials, or to answer a Bearer challenge. Both must be given together. |
| `--format table\|json\|sarif\|cyclonedx` | Output format. Default `table`. `sarif` is SARIF 2.1.0; `cyclonedx` is a CycloneDX 1.6 JSON BOM. |
| `--chunk <n>` | Packages per OSV.dev request when querying online. Default 100. |
| `--offline` | Inventory packages only — skip vulnerability matching entirely (not the same as `--db-only`, which still matches, just refuses to fall back online). |
| `--timings` | Print a per-stage timing breakdown on stderr; include a `timings` object in JSON output. |
| `--no-cache` | Bypass the layer-metadata cache: no lookup, no write. |
| `--parallel <n>` | Concurrency for the current source's parallel stage (layer downloads, filesystem-walk shards). |
| `--scanners os\|<list>` | Exact allow-list of which analyzers run — see [Choosing a scan target](../getting-started/targets.md). |
| `--skip-dirs` / `--skip-files` | Exclude paths (prefix / exact-name match, no globs) from even being opened. |
| `--db-dir <dir>` | Local database location. Default `$XDG_CACHE_HOME/swivy/db`. |
| `--db-max-age <secs>` | How old a local database may be before it's considered stale. |
| `--db-only` | Refuse to fall back to OSV.dev online when no fresh local database exists. |
| `--online` | Force the online OSV.dev path even when a fresh local database exists. |
| `--severity <list>` | Keep only findings at these severity classes (comma list, case-insensitive). |
| `--ignore-unfixed` | Drop findings with no fixed version at all. |
| `--ignorefile <path>` | Suppress specific vulnerability IDs; default `.swivyignore` if present. |
| `--exit-code <n>` | Exit code when findings survive filtering. Default 1. |
| `--output <file>` | Write the report there instead of stdout. |
| `--quiet` | Suppress the stdout table summary when `--output` is used. |
| `--no-progress` | Suppress ANSI color/progress output even on a real terminal. |

## `swivy db`

```text
usage: swivy db update   [--db-dir <dir>] [--ecosystems <a,b,c>] [--base-url <url>]
                          [--source osv|trivy-db|both]
                          [--parallel <n>] [--shard-bytes <n>] [--gc-grace <seconds>]
                          [--wait[=<seconds>]] [--timings]
       swivy db update   --mirror <url|dir> [--mirror-key <hex> | --insecure-mirror]
                          [--db-dir <dir>] [--parallel <n>] [--gc-grace <seconds>]
                          [--wait[=<seconds>]] [--allow-mirror-rollback]
                                                     (SWIVY_MIRROR_KEY is --mirror-key's fallback)
       swivy db status   [--db-dir <dir>] [--db-max-age <seconds>] [--ecosystems]
       swivy db verify   [--db-dir <dir>]
       swivy db gc       [--db-dir <dir>] [--gc-grace <seconds>]
       swivy db rollback [--db-dir <dir>]
       swivy db keygen   --out <secret-key-file>
       swivy db pack     --out <mirror-dir> --sign <secret-key-file> [--db-dir <dir>]
```

See [The local vulnerability database](../functionality/local-database.md)
for what each subcommand is for.

`--source osv|trivy-db|both` (default `osv`) picks `db update`'s data
source(s): `osv` is today's unchanged OSV.dev-only ingest, `trivy-db` fetches
and ingests Trivy's own published `ghcr.io/aquasecurity/trivy-db:2` OCI
artifact instead, and `both` ingests both into the same generation.
`--ecosystems` applies only to the `osv` source. `db status` reports
per-source advisory totals (`advisories:  osv=<n> trivy_db=<n>`) and, only
when the current generation includes trivy-db-sourced data, a `trivy_db:`
block with that artifact's own `version`/`updated_at`/`next_update`
freshness fields from its `metadata.json`.

## `swivy cache`

```text
usage: swivy cache gc [--cache-dir <dir>] [--max-size-mb <n>]
```

Reclaims the layer-metadata cache (`--no-cache`'s absence, `$XDG_CACHE_HOME
/swivy/layers` by default) down to `--max-size-mb` (default 1024), oldest
entries first, plus any stale `*.tmp-*` file a crashed cache write left
behind. The cache itself never expires an entry on its own — a changed
layer gets a new digest automatically, but nothing removes an *old* one —
so a CI pipeline that persists this directory across runs (to get the
5-100x warm-cache speedup over a cold registry pull; see `bench/README.md`'s
live-set results) should run `swivy cache gc` after each scan, or on a
schedule, to keep it bounded.

## `swivy --version`

Prints `swivy <version> (<git short sha>)` and exits 0.

## Environment variables

| Variable | Used by |
|---|---|
| `SWIVY_REGISTRY_TOKEN` | A pre-obtained bearer token for registry pulls, as an alternative to `--username`/`--password`. |
| `SWIVY_MIRROR_KEY` | Fallback for `db update --mirror`'s `--mirror-key`. |
| `XDG_CACHE_HOME` | Base directory for the local database and layer cache (`~/.cache` if unset). |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings survived filtering (or, for `db` subcommands, success). |
| `--exit-code`'s value (default 1) | Findings survived filtering. |
| 2 | A scan error. |
| 64 | A usage error (unrecognized flag, invalid value). |
| 75 | A `db update` couldn't acquire its lock (another update is running) and `--wait` wasn't given. |
