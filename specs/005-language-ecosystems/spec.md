# Feature Specification: Language Ecosystem Analyzers

**Feature Branch**: `005-language-ecosystems`

**Created**: 2026-09-24

**Status**: Draft

**Input**: User description: "Language package ecosystem analyzers"

## Context

Trivy's everyday value comes as much from application dependencies as from OS
packages. This wave adds analyzers for the most common language ecosystems
found inside images. Each analyzer is a pure function from a file entry to a
package list and runs inside the existing per-layer streaming task
(`src/metadatasink.zig`'s `corail.tarwalk.Sink` implementation, wave 3), so
adding ecosystems adds no serial work and no new concurrency primitive.

## Clarifications

### Session 2026-09-24

- Q: How deep should nested-jar recursion go? → A: A fixed depth of 3 (jar-in-jar-in-jar), matching Trivy's default; deeper nesting is skipped and counted, not an error.
- Q: How is a Go binary's build-info section located without loading the whole binary? → A: Parse the ELF section headers (or Mach-O load commands) to find `.go.buildinfo`'s file offset and size, then read only that range; unsupported binary formats are skipped, not an error.
- Q: What happens when a lockfile and `node_modules` disagree? → A: Prefer `node_modules` (what's actually installed), report both counts in `--timings`/JSON so the discrepancy is visible, never silently pick one without recording it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Node.js and Python dependencies (Priority: P1)

A user scanning a Node or Python application image sees vulnerable npm and
PyPI packages alongside OS packages.

**Why this priority**: The two most common application runtimes in containers.

**Independent Test**: Fixture layers containing `package-lock.json`,
`node_modules/*/package.json`, `*.dist-info/METADATA` and `*.egg-info/PKG-INFO`
yield the expected inventories.

**Acceptance Scenarios**:

1. **Given** `package-lock.json` v1, v2 or v3, **When** scanned, **Then** every
   resolved dependency with its version is listed under ecosystem `npm`.
2. **Given** `node_modules/<name>/package.json` files without a lockfile,
   **When** scanned, **Then** installed packages are listed from those.
3. **Given** `site-packages/*.dist-info/METADATA`, **When** scanned, **Then**
   packages are listed under ecosystem `PyPI` with normalised names.
4. **Given** a Python `requirements.txt` with pinned versions, **When**
   scanned, **Then** pinned entries are listed and unpinned ones skipped with
   a warning count.

---

### User Story 2 - Go binaries and Java archives (Priority: P2)

A user scanning a Go service or a JVM application sees module and artifact
vulnerabilities.

**Acceptance Scenarios**:

1. **Given** an ELF binary with Go build info, **When** scanned, **Then** the
   main module and all dependencies with versions are listed under `Go`.
2. **Given** a `.jar`, `.war` or `.ear`, **When** scanned, **Then**
   `META-INF/maven/*/pom.properties` (and nested jars) yield Maven coordinates
   under ecosystem `Maven`.
3. **Given** a fat jar with shaded dependencies but no pom.properties,
   **When** scanned, **Then** the archive is listed by its own file name as
   an unresolved artifact and counted in the report.

---

### User Story 3 - Ruby and Rust (Priority: P3)

**Acceptance Scenarios**:

1. **Given** `Gemfile.lock` or `specifications/*.gemspec`, **When** scanned,
   **Then** gems are listed under `RubyGems`.
2. **Given** a Rust binary built with `cargo auditable`, **When** scanned,
   **Then** crates are listed under `crates.io`.

---

### User Story 4 - Scope control (Priority: P3)

**Acceptance Scenarios**:

1. **Given** `--scanners os`, **When** scanned, **Then** language analyzers
   are skipped entirely.
2. **Given** `--skip-dirs /app/test`, **When** scanned, **Then** entries under
   that prefix are ignored by language analyzers.

### Edge Cases

- Lockfile and node_modules disagree (prefer node_modules, report both counts).
- Vendored copies of the same package at different paths and versions (report
  each with its path).
- Very large jars (stream the zip central directory, do not buffer).
- Go binaries stripped of build info.
- Python packages with non-normalised names (`Django` vs `django`).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The layer classifier MUST recognise language manifest and
  metadata paths for npm, PyPI, Go binaries, Maven archives, RubyGems and
  crates.io, and MUST route each to its analyzer within the layer task.
- **FR-002**: Each analyzer MUST be a pure function of the entry content
  (plus path) returning packages with ecosystem, name, version and source path.
- **FR-003**: Go binary analysis MUST read the build-info section without
  loading the whole binary into memory.
- **FR-004**: Jar analysis MUST read the zip central directory from a
  streaming source and recurse into nested jars up to a bounded depth.
- **FR-005**: Package names MUST be normalised per ecosystem rules before
  matching (PEP 503 for PyPI, lower-case for npm scopes).
- **FR-006**: Every package MUST record its file path so reports can show
  where it was found.
- **FR-007**: `--scanners`, `--skip-dirs` and `--skip-files` MUST control
  analyzer scope.
- **FR-008**: The local database (wave 004) MUST include shards for every new
  ecosystem; the online path MUST use the matching OSV ecosystem names.

### Key Entities

- **Analyzer**: ecosystem, path matcher, parse function.
- **Package** (extended): ecosystem, name, version, path, layer index.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On reference application images (node, python, go, java), the
  package inventory matches Trivy's for the supported ecosystems.
- **SC-002**: Enabling all language analyzers adds no more than 15% wall time
  on OS-only images (classification cost only).
- **SC-003**: Peak RSS stays within the wave 003 budget on a 300 MB fat-jar
  image.

## Assumptions

- Ecosystems beyond the six listed (PHP Composer, .NET, Conan, Dart, Swift)
  are follow-up work using the same analyzer interface.
- License detection and secret scanning are out of scope for swivy for now.
