# Feature Specification: Additional Ecosystems

**Feature Branch**: `main` | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Composer, NuGet, Conan, Dart, Swift, Cocoapods analyzers; Wolfi, Chainguard, Azure Linux OS support"

## Context

Wave 5 covered the six most common language ecosystems and wave 4's
database maps version schemes for them. Trivy also inventories PHP, .NET,
C/C++ (Conan), Dart, Swift and Cocoapods, and recognises newer distros. This
wave extends analyzers, name normalisation and version schemes together so
each new ecosystem matches correctly, not just appears in the inventory.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - PHP and .NET (Priority: P1)
`composer.lock`, `packages.lock.json`, `*.deps.json` yield Packagist and
NuGet packages matched with the correct version ordering (NuGet's
case-insensitive four-part versions, Composer's `dev-` branches excluded).

### User Story 2 - Newer distros (Priority: P1)
Wolfi and Chainguard images (apk with `ID=wolfi`/`chainguard`) match against
OSV's `Wolfi`/`Chainguard` ecosystems; Azure Linux / CBL-Mariner (rpm) and
Photon OS map to their OSV names.

### User Story 3 - Conan, Dart, Swift, Cocoapods (Priority: P2)
`conan.lock`, `pubspec.lock`, `Package.resolved`, `Podfile.lock` yield
packages matched with per-ecosystem ordering.

### User Story 4 - rpm source names (Priority: P2)
Resolve wave 4's open question Q2: rpm matching uses the binary name by
default (Trivy behaviour) with `SOURCERPM` recorded and used as a fallback
probe; parity fixtures from wave 7 decide any per-distro override.

### Edge Cases
- NuGet `deps.json` lists runtime packs that are not vulnerabilities'
  subjects; filter by `type: package`.
- Composer platform packages (`php`, `ext-*`) are not packages.
- Swift `Package.resolved` v1 vs v2 layouts.

## Requirements *(mandatory)*
- **FR-001**: Analyzers in `src/lang/{composer,nuget,conan,pub,swift,cocoapods}.zig`
  with fixtures under `testdata/lang/`.
- **FR-002**: `db/names.zig` normalisation and `db/version/{nuget,composer}.zig`
  comparators and encoders with reference vectors; Conan/Dart/Swift/Cocoapods
  use semver with documented divergences.
- **FR-003**: `osrelease.zig` maps wolfi, chainguard, azurelinux, mariner,
  photon to OSV ecosystem strings; `pkgdb.zig` classifies their database
  paths.
- **FR-004**: The database's `nativeSchemeForBase` and default ecosystem set
  gain the new ecosystems.
- **FR-005**: rpm queries probe binary name first, then `SOURCERPM` name,
  deduplicating advisories.

## Success Criteria *(mandatory)*
- **SC-001**: Zero unexplained inventory differences versus Trivy on a
  php, dotnet and wolfi reference image (wave 7 harness).
- **SC-002**: Encoder gates pass for NuGet and Composer vectors.

## Assumptions
- OSV ecosystem names: `Packagist`, `NuGet`, `ConanCenter`, `Pub`,
  `SwiftURL`, `CocoaPods` (verified against the live ecosystem list in
  wave 7's parity run).
