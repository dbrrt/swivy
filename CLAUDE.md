# z2

High-performance, highly parallel container image vulnerability scanner in Zig
(a Trivy clone focused on speed). Zig 0.16, `std.Io` structured concurrency.

## Commands

- `just build` / `just test` / `just fmt` / `just ci`
- `zig build run -- scan --tar <file>` to scan a `docker save` tarball

## Spec-driven workflow (Spec Kit)

Work is organised in waves, one Spec Kit feature per wave. See
`specs/ROADMAP.md` for order and dependencies and
`.specify/memory/constitution.md` for the principles every plan must satisfy.

For a wave: `export SPECIFY_FEATURE=<spec dir>` (e.g. `001-os-detection-layer-semantics`),
then `/speckit-clarify` → `/speckit-plan` → `/speckit-tasks` → `/speckit-implement`.
Update the status table in `specs/ROADMAP.md` as each step lands.
All work is committed directly on `main`; do not create feature branches.

## Conventions

- Concurrent tasks own a slot and an arena; parents merge after `await`.
- No network in `zig build test`; use fixtures under `testdata/`.
- Stdlib first; every new dependency is justified in the plan.
