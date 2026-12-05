# Feature Specification: Filesystem, Repository and SBOM Scan Targets

**Feature Branch**: `main` | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Filesystem, rootfs, git repository and SBOM-input scan targets"

## Context

swivy scans images only. Trivy users also scan a directory (`trivy fs`), a
mounted rootfs, a source repository, and existing SBOMs. The inventory and
matching stages are target-agnostic already (they consume a merged set of
package databases, language manifests and os-release); this wave adds
target sources that feed the same `MetadataSink` classifiers from a
directory walk or an SBOM document.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Scan a directory or rootfs (Priority: P1)

`swivy scan --fs <dir>` walks the directory in parallel, classifies the same
paths as the image path does, and reports findings with file paths.

**Acceptance Scenarios**:
1. **Given** an extracted rootfs with `etc/os-release` and a dpkg database,
   **When** scanned with `--fs`, **Then** the result equals the image scan of
   the same content.
2. **Given** a project directory with `package-lock.json` and
   `requirements.txt`, **When** scanned, **Then** language packages are
   reported with their paths and no OS section.
3. **Given** `--skip-dirs node_modules/.cache`, **When** scanned, **Then**
   those subtrees are never opened.

### User Story 2 - Scan a git repository (Priority: P2)

`swivy scan --repo <path|url>` scans the working tree (or a shallow clone of a
URL) and reports the commit.

### User Story 3 - Scan an SBOM (Priority: P2)

`swivy scan --sbom bom.json` reads a CycloneDX 1.4+ or SPDX 2.3 JSON document,
extracts components as packages and matches them.

**Acceptance Scenarios**:
1. **Given** a CycloneDX BOM produced by swivy itself, **When** rescanned,
   **Then** findings equal the original scan's.
2. **Given** an SPDX document with purls, **When** scanned, **Then** every
   component with a supported purl type is matched; others are counted as
   unsupported.

### Edge Cases
- Directory walks crossing mount points or symlink loops: do not follow
  symlinks to directories; count skipped links.
- Huge trees: walk with bounded parallelism and no per-file allocation on
  the skip path.
- SBOM components without versions are reported as unmatched, not dropped.

## Requirements *(mandatory)*
- **FR-001**: A `TargetSource` MUST unify image layers (existing), directory
  walks and SBOM documents behind the same slot-per-task, arena-per-task
  concurrency model.
- **FR-002**: Directory walks MUST shard subtrees across `--parallel` tasks,
  each feeding its own `MetadataSink`, merged by the parent.
- **FR-003**: `--fs` and `--repo` MUST honour `--scanners`, `--skip-dirs`,
  `--skip-files`.
- **FR-004**: SBOM input MUST parse CycloneDX JSON and SPDX JSON, mapping
  purl types to swivy ecosystems.
- **FR-005**: Reports MUST name the target kind and path (or commit) in
  table, JSON, SARIF and CycloneDX outputs.

### Key Entities
- **TargetSource**: image | fs | repo | sbom, with per-kind metadata.
- **WalkShard**: a subtree assigned to one task.

## Success Criteria *(mandatory)*
- **SC-001**: `--fs` on an extracted reference image equals the image scan.
- **SC-002**: A 500k-file tree walks in under 2 seconds on 8 cores with
  peak RSS under 200 MB.
- **SC-003**: Round-trip through swivy's own CycloneDX output loses no
  findings.

## Assumptions
- `--repo <url>` shells out to `git clone --depth 1`; no in-process git.
