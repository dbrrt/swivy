# Report formats and policy

## Formats

| `--format` | Use for |
|---|---|
| `table` (default) | A human reading a terminal. |
| `json` | Scripting, or feeding another tool. Versioned (`schema_version`), additive-only within a major version — see [JSON report schema](../reference/report-schema.md). |
| `sarif` | GitHub code scanning (`github/codeql-action/upload-sarif` or equivalent). |
| `cyclonedx` | An SBOM with embedded vulnerabilities, for tools that consume CycloneDX directly. |

`--output <file>` writes the report there instead of stdout; the table
summary still prints to stdout unless `--quiet`.

## Enrichment

Every finding carries, when available: a severity class (unknown / low /
medium / high / critical) and numeric CVSS score, the CVSS vector string,
every known alias (so a GHSA advisory and its CVE both show up, with the
CVE preferred as the primary ID when one exists), a fixed version, and a
one-line summary.

## Turning findings into a decision

```sh
swivy scan myapp:latest \
  --severity high,critical \
  --ignore-unfixed \
  --ignorefile .swivyignore \
  --exit-code 3
```

- **`--severity <list>`** — only findings at these classes survive
  (case-insensitive comma list).
- **`--ignore-unfixed`** — drops findings with no fixed version at all
  (per-finding: a finding survives unless every one of its vulnerabilities
  is unfixed).
- **`--ignorefile <path>`** (default: `.swivyignore` in the current directory,
  if present) — suppresses specific vulnerability IDs:

  ```text
  # .swivyignore — suppressed indefinitely, until a date, or with a reason
  CVE-2023-1234
  CVE-2023-5678 expiry=2026-01-01
  CVE-2023-9999 reason=accepted risk, see JIRA-123
  ```

  A line starting with `#` (after trimming whitespace) is a full-line
  comment — there's no inline `#` syntax, since `reason=`'s value runs
  unquoted to the end of the line and may itself contain almost anything,
  including commas or spaces. A rule matches either the vulnerability's own
  ID or any of its aliases, so it doesn't matter whether you copy the CVE
  or the GHSA ID. An entry whose `expiry` has already passed is *not*
  applied — it's reported once as expired, not silently kept suppressing
  the finding forever.

- **`--exit-code <n>`** (default 1) — the exit code when findings survive
  filtering. `0` means "nothing survived filtering", not "nothing was
  found" — a scan with real findings that are all filtered out still exits
  `0`. A scan error exits `2`; a usage error (an unrecognized flag, an
  invalid `--severity` value) exits `64`.

## Table grouping

Table output groups findings by target — OS packages first, then each
distinct language-package path — and sorts by severity, then package name,
with color on a real terminal only.
