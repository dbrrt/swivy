# swivy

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

## CI

`.github/workflows/ci.yml` checks out swivy and the private `dbrrt/zocker`
side by side (`swivy/`, `zocker/`) with zocker pinned to the commit in
`zocker.lock`, then runs `just zocker-check`, `just ci` and `just bench-check`
(plus `just parity-check` when the repository variable `PARITY` is `1`). The
workflow stays disabled until the owner adds the `ZOCKER_DEPLOY_KEY` secret
(a read-only deploy key for `dbrrt/zocker`) and re-enables it with
`gh workflow enable CI`; agents never enable it. Locally, `just zocker-check`
keeps the lock honest: bump `zocker.lock` in the same commit as any change
that needs a newer zocker.

## Conventions

- Concurrent tasks own a slot and an arena; parents merge after `await`.
- No network in `zig build test`; use fixtures under `testdata/`.
- Stdlib first; every new dependency is justified in the plan.
