# Your first scan

## Scan a public image

```sh
swivy scan alpine:3.20
```

swivy pulls the image directly from the registry (no `docker pull` needed),
streams every layer through its classifiers, and prints a table:

```text
target: image alpine:3.20
scanned 1 layer(s), 14 package(s)

no known vulnerabilities found
```

If swivy finds something, the table lists package, version, and the
vulnerability IDs affecting it, grouped by severity.

## Scan without touching the network

If you already have the image loaded in Docker:

```sh
docker save alpine:3.20 -o alpine.tar
swivy scan --tar alpine.tar --offline
```

`--offline` skips vulnerability matching entirely and just inventories
packages — useful for a quick "what's in this image" check, or when you
have no network access and no local database yet (see
[The local vulnerability database](../functionality/local-database.md) for
the offline-but-still-matching path).

## Get real findings

For real findings without hitting OSV.dev on every scan, build a local
database once:

```sh
swivy db update
swivy scan alpine:3.20
```

The second command now matches against the local database automatically —
no `--offline`, no network round-trip per scan. See
[The local vulnerability database](../functionality/local-database.md) for
how this works and why it's built the way it is.

## Machine-readable output

```sh
swivy scan alpine:3.20 --format json
```

```json
{
  "schema_version": 2,
  "target": { "kind": "image", "path": "alpine:3.20", "commit": null },
  "layers_scanned": 1,
  "package_count": 14,
  "packages": [ { "name": "musl", "version": "1.2.5-r0", "ecosystem": "alpine", "...": "..." } ],
  "findings": [],
  "os": { "family": "alpine", "version": "3.20.3" }
}
```

or, for tools that consume SBOMs and SARIF directly:

```sh
swivy scan alpine:3.20 --format cyclonedx --output bom.json
swivy scan alpine:3.20 --format sarif --output results.sarif
```

See [CLI reference](../reference/cli.md) for every flag, and
[Report formats and policy](../functionality/reporting-and-policy.md) for
what's in each format and how `--severity`/`--exit-code` turn a scan into a
CI gate.
