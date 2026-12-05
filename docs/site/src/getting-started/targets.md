# Choosing a scan target

Exactly one target must be given; swivy refuses to guess.

| Target | Flag | Use when |
|---|---|---|
| Registry image | `swivy scan <ref>` | You just want to scan `name:tag` or `name@sha256:...` — the common case. |
| Registry image, via Docker | `swivy scan <ref> --from docker` | You need the daemon's own auth/mirror configuration, or the registry path doesn't reach your registry. |
| `docker save` tarball | `--tar <path>` | You already exported the image, or want a fully offline, no-registry-access scan. |
| OCI layout directory | `--oci-layout <dir>` | The image is on disk as an OCI layout (e.g. from `skopeo copy` or a build tool's output), not a single tarball. |
| Directory / extracted rootfs | `--fs <dir>` | You have a filesystem tree rather than an image — a mounted rootfs, an unpacked chroot, or just a project directory. |
| Git repository | `--repo <path\|url>` | You want dependency findings from a source tree, with the commit recorded in the report; a URL is shallow-cloned first. |
| Existing SBOM | `--sbom <file>` | You already have a CycloneDX or SPDX document and just want it matched against vulnerabilities, without re-inventorying anything. |

A `--platform os/arch` flag (default `linux/amd64`) selects the right entry
from a multi-arch registry manifest or OCI index.

## Registry authentication

```sh
swivy scan myregistry.example.com/app:latest \
  --username myuser --password "$MY_TOKEN"
```

or, for a pre-obtained bearer token:

```sh
SWIVY_REGISTRY_TOKEN=$TOKEN swivy scan myregistry.example.com/app:latest
```

The registry path handles the `WWW-Authenticate` challenge/token flow for
you; Docker Hub's own token endpoint is used as a fast path when pulling
from `docker.io`.

## Scope control

Every source honours the same three flags for narrowing what gets
inventoried:

```sh
swivy scan --fs ./myapp --scanners os                 # OS packages only, skip every language analyzer
swivy scan --fs ./myapp --scanners os,npm,pypi        # OS packages plus only these two language analyzers
swivy scan --fs ./myapp --skip-dirs vendor,node_modules/.cache
swivy scan --fs ./myapp --skip-files requirements.txt
```

`--scanners` is an exact allow-list, not an addition to a default set — name
every scanner you want, including `os` if you want OS packages inventoried
at all. The full set is `os,npm,pypi,go,maven,rubygems,cargo`, which is
also the default when the flag is omitted.

`--skip-dirs`/`--skip-files` match a path prefix or an exact filename (a
leading `/` is stripped, no glob syntax) — a directory is skipped whole,
never opened at all.

A skipped directory is never opened, not just excluded from the results —
this matters for large trees (see
[Benchmarking and parity](../functionality/benchmarking.md) for the
500,000-file benchmark this guarantee is measured against).
