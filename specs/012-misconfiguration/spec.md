# Feature Specification: Misconfiguration Checks

**Feature Branch**: `main` | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Dockerfile and Kubernetes manifest misconfiguration checks"

## Context

Trivy's `config` scanner evaluates IaC against built-in policies. swivy scopes
this to the two inputs every image scan already has or commonly ships with:
the image's own build history (equivalent to its Dockerfile) and Kubernetes
manifests found in the target. Checks are declarative Zig tables, not a
policy language, in keeping with Constitution V and VI.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Image configuration checks (Priority: P1)
From the image config (history, user, exposed ports, env, healthcheck),
report: runs as root, no HEALTHCHECK, `latest` base tag, secrets in ENV,
`ADD` of remote URLs, `apt-get` without cleanup, exposed port 22.

### User Story 2 - Kubernetes manifest checks (Priority: P1)
For YAML manifests found in `--fs`/`--repo` targets: privileged containers,
missing resource limits, `hostNetwork`, `runAsNonRoot` unset, `latest`
images, writable root filesystem, missing probes.

### User Story 3 - Policy control (Priority: P2)
`--misconfig-severity`, per-check ignore via `.swivyignore` (check id), and
SARIF output with one rule per check.

### Edge Cases
- Multi-document YAML and Helm-templated files with unrendered `{{ }}`:
  skip templated documents and count them.
- Image config without history (squashed): report only config-level checks.

## Requirements *(mandatory)*
- **FR-001**: Read the image config blob on every image source (registry,
  tarball, OCI layout) and expose `ImageConfig` to a `misconfig` stage.
- **FR-002**: A stdlib-only YAML subset parser sufficient for Kubernetes
  manifests (mappings, sequences, scalars, multi-doc, block scalars).
- **FR-003**: Checks MUST be table-driven: id, title, severity, target kind,
  evaluation function; new checks are one table entry plus a test.
- **FR-004**: Results MUST carry check id, severity, resource (image or
  `kind/name` in file:line) and a remediation string.
- **FR-005**: Table, JSON (`misconfigurations[]`) and SARIF outputs.

## Success Criteria *(mandatory)*
- **SC-001**: Every check has a positive and negative fixture.
- **SC-002**: On the reference images, swivy's image-config results agree with
  Trivy's Dockerfile checks for the overlapping check set.
- **SC-003**: Kubernetes manifest scanning of 1 000 files completes in
  under 1 second.

## Assumptions
- Terraform, CloudFormation and docker-compose are out of scope for this
  wave (backlog).
