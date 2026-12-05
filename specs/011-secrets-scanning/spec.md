# Feature Specification: Secrets Scanning

**Feature Branch**: `main` | **Created**: 2026-09-25 | **Status**: Draft

**Input**: "Streaming secret detection across layer contents"

## Context

Trivy's secret scanner flags credentials baked into images. swivy's layer
pipeline already streams every entry through a sink that decides per entry
whether to read the body; secrets scanning is a second sink mode that reads
text-like files in bounded chunks and runs a rule set over them, in the same
per-layer parallel task, with no whole-file buffering.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Detect common credentials (Priority: P1)
`--scanners secret` reports AWS access keys, GitHub/GitLab tokens, private
key blocks, Slack tokens, generic `password=` assignments and JWTs with
file path, line and a redacted match.

### User Story 2 - Tune and suppress (Priority: P2)
A `.swivysecrets.toml` file disables rules, adds custom regex rules, and
allowlists paths or match patterns; `--severity` applies to secrets too.

### User Story 3 - Output (Priority: P2)
Secrets appear in table, JSON (`secrets[]`), and SARIF (`rule` per secret
rule) with severity; CycloneDX omits them.

### Edge Cases
- Binary files: skip after sniffing the first 8 KiB for NUL bytes.
- Files larger than a limit (default 10 MiB): scan only the head and count.
- Matches spanning chunk boundaries: overlap chunks by the longest rule's
  maximum length.
- Whiteouts: a secret in a lower layer removed in an upper layer is still
  reported (it is in the image history) with `deleted_in_layer` set.

## Requirements *(mandatory)*
- **FR-001**: A `SecretSink` mode in `metadatasink.zig` MUST stream text
  entries in fixed chunks with overlap and run compiled rules per chunk.
- **FR-002**: Rules MUST be a built-in table (id, description, regex,
  severity, optional keyword prefilter) with a custom-rule file.
- **FR-003**: The regex engine MUST be stdlib-only: a small backtracking-free
  matcher supporting the subset the built-in rules need (character classes,
  repetition, alternation, anchors), with a keyword prefilter to keep the
  per-chunk cost linear.
- **FR-004**: Findings MUST be redacted (first and last 4 characters) and
  never written unredacted to any output.
- **FR-005**: Secrets MUST be reported per layer with the layer digest and
  whether a later layer deleted the file.

## Success Criteria *(mandatory)*
- **SC-001**: On Trivy's secret test corpus (recreated as fixtures), swivy
  detects every sample Trivy's default rules detect, with zero
  unredacted output.
- **SC-002**: Enabling secret scanning adds at most 2x wall time on the
  large local reference image and no proportional memory growth.

## Assumptions
- No Rego or external regex library (Constitution V).
