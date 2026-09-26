# Language ecosystems

Each language analyzer runs inside the same per-layer (or per-filesystem-shard)
task that inventories OS packages — adding a language ecosystem costs
classification time on non-matching paths, not a new pipeline stage.

| Ecosystem | Sources read | Notes |
|---|---|---|
| npm | `package-lock.json` (v1/v2/v3), `node_modules/*/package.json` | Prefers `node_modules`'s actually-installed versions over the lockfile's resolved versions when they disagree, reporting both counts. |
| PyPI | `*.dist-info/METADATA`, pinned `requirements.txt` lines | Names normalized per PEP 503; unpinned `requirements.txt` lines are counted, not guessed at. |
| Go | ELF/Mach-O `.go.buildinfo` section | Read directly from the binary's section headers, without loading the whole binary — includes the Go toolchain's own `stdlib` as a pseudo-package, since stdlib CVEs are common. |
| Maven | `.jar`/`.war`/`.ear` central directories, `pom.properties`, nested jars | Recurses into nested jars up to a bounded depth; a fat jar with no `pom.properties` anywhere is still recorded, by its own filename, so it isn't silently invisible. |
| RubyGems | `Gemfile.lock`, `specifications/*.gemspec` | Bundled/vendored gemspecs are classified the same as any other gemspec. |
| crates.io | `cargo auditable`'s embedded dependency section | Read the same way as Go's build-info section. |

Every package a language analyzer finds carries its source path (e.g.
`node_modules/lodash/package.json`), shown in table, JSON, and CycloneDX
output — so a finding always points at where it came from, not just a bare
name and version.

## Scope

`--scanners` controls which analyzers run at all (see
[Choosing a scan target](../getting-started/targets.md)); a disabled
analyzer's paths aren't even classified, let alone parsed.
