# OS package inventory

swivy detects the operating system from `etc/os-release` (or `usr/lib/os-release`)
after merging every layer, and inventories packages from whichever database
format the distro uses.

| Family | Database | Format(s) |
|---|---|---|
| Alpine | `lib/apk/db/installed` | Text records |
| Debian/Ubuntu | `var/lib/dpkg/status` | RFC-822-style stanzas |
| Distroless | `var/lib/dpkg/status.d/*` | One stanza per file, no `Status:` line |
| Red Hat family, SUSE, Amazon Linux, etc. | `var/lib/rpm/*` | SQLite, ndb, and legacy BerkeleyDB hash — all three, since real images in the wild still use each |

## Release-precise matching

The OS release maps to an OSV.dev ecosystem string at the *release* level,
not just the family — `Alpine:v3.20`, `Debian:12`, `Ubuntu:22.04:LTS`,
`Red Hat:enterprise_linux:9::baseos` (and every other channel a Red Hat
package might be shipped under). This is deliberately more precise than a
generic `"Alpine"`/`"Debian"` string: OSV.dev keys most advisories by exact
release, and a generic query either misses release-specific fixes or
over-reports advisories that don't apply. Getting this wrong was the
single largest source of false positives/negatives found scanning real
images (see [Benchmarking and parity](./benchmarking.md)).

## Layer semantics

Packages are correctly resolved across layers: an upper layer's whiteout
markers (`.wh.<name>`, `.wh..wh..opq`) remove what a lower layer
contributed, in manifest order, before the merged inventory is built — so
a package removed in a later `RUN` step doesn't show up as still installed.

## rpm specifically

All three on-disk formats rpm has used are supported, sharing one parser
for the actual package header format underneath:

- **SQLite** (`var/lib/rpm/rpmdb.sqlite`), the modern default — read via a
  from-scratch b-tree walker, not `libsqlite3` (keeping swivy a single static
  binary with no C dependency).
- **ndb** (`usr/lib/sysimage/rpm/Packages.db`), rpm 4.16+'s newer format.
- **BerkeleyDB hash** (`var/lib/rpm/Packages`), the legacy format still
  found on RHEL/CentOS 7-era images.

Packages carry epoch, version, release, and architecture; the version
string sent to OSV.dev is `[epoch:]version-release`, matching rpm's own
`rpmvercmp` semantics.
