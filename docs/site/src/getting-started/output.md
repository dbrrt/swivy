# Reading the output

## Table (default)

```text
target: image alpine:3.20
scanned 1 layer(s), 14 package(s)

2 vulnerable package(s):

PACKAGE                        VERSION              VULNERABILITIES
libssl3                        3.0.11-1~deb12u2     CVE-2024-0001
libc6                          2.36-9               CVE-2024-0002, CVE-2024-0003
```

Findings are grouped by target and sorted by severity, then package name;
severity is colored when stdout is a real terminal (suppressed under
`--no-progress` or when piped/redirected).

## JSON

Every scan's JSON report carries a `schema_version`. Version 2 (current)
adds severity, CVSS, aliases, fixed-version, and a `packages[]` list on top
of the original shape; a field is only ever *added* within a major version,
never removed or repurposed — see
[JSON report schema](../reference/report-schema.md) for the full field
list.

```json
{
  "schema_version": 2,
  "target": { "kind": "image", "path": "alpine:3.20", "commit": null },
  "layers_scanned": 1,
  "package_count": 14,
  "packages": [ "..." ],
  "findings": [
    {
      "package": { "name": "libssl3", "version": "3.0.11-1~deb12u2", "ecosystem": "debian" },
      "vulns": [
        {
          "id": "CVE-2024-0001",
          "severity_class": "high",
          "cvss_score": 7.5,
          "cvss_vector": "CVSS:3.1/AV:N/AC:L/...",
          "fixed_version": "3.0.11-1~deb12u3",
          "aliases": ["GHSA-...."]
        }
      ]
    }
  ],
  "os": { "family": "debian", "version": "12" }
}
```

## SARIF and CycloneDX

`--format sarif` produces a SARIF 2.1.0 document — one rule per distinct
vulnerability ID, stable across repeated runs of the same input, ready for
`github/codeql-action/upload-sarif`. `--format cyclonedx` produces a
CycloneDX 1.6 JSON BOM with one `component` per package
(`bom-ref: pkg:<ecosystem>/<name>@<version>`) and one `vulnerabilities[]`
entry per finding, cross-referencing components by `bom-ref` — including a
component for every package even when it has no findings, so the BOM is a
complete inventory, not just a vulnerability list.

## Turning a scan into a pass/fail

```sh
swivy scan alpine:3.20 --severity high,critical --ignore-unfixed --exit-code 1
```

- `--severity` filters findings to the given classes (comma list,
  case-insensitive).
- `--ignore-unfixed` drops findings with no fixed version at all.
- `--ignorefile <path>` (default `.swivyignore` if present) suppresses
  specific IDs, optionally with an expiry date.
- The exit code is 0 when nothing survives filtering, `--exit-code`'s value
  (default 1) when something does, `2` on a scan error, `64` on a usage
  error.

See [Report formats and policy](../functionality/reporting-and-policy.md)
for the full policy model.
