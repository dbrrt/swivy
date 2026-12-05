# Online matching against OSV.dev

When no fresh local database is present (or `--online` is passed
explicitly), swivy queries [OSV.dev](https://osv.dev)'s `querybatch` API
directly, fanning packages out in configurable chunks (`--chunk`, default
100) across concurrent requests.

- **Pagination** is followed to completion: any query whose result carries
  a `next_page_token` is re-queried, concurrently with every other
  still-paginating query, until nothing is left unresolved.
- **Transient failures** (HTTP 429, 5xx) retry with jittered exponential
  backoff (three attempts, 200 ms base, doubling) before the scan gives up.
- **Severity and fixed-version** are extracted from the same response:
  `severity[]` (CVSS vectors), `database_specific.severity` (preferred over
  a CVSS-derived class when both are present, since distro-specific
  severity is usually more accurate for OS packages), and — via swivy's own
  interval-sweep over `affected[].ranges[].events[]` — the actual fixed
  version, the same computation the local database does at build time.

## Choosing online vs. local

| | Local database | Online (OSV.dev) |
|---|---|---|
| Network per scan | None | One or more requests per scan |
| Setup | `swivy db update` once | None |
| Freshness | As of the last `db update` | Always current |
| Speed | Sub-millisecond matching | Network-round-trip-bound |

The default behavior — local if fresh, else online with a hint — means a
CI pipeline that runs `db update` once per day gets fully offline,
sub-millisecond scans the rest of the time, while a one-off local scan
still works with no setup at all.
