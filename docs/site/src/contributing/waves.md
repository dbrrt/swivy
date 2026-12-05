# The wave workflow

swivy's work is organized as a sequence of **waves**, each a
[Spec Kit](https://github.com/github/spec-kit) feature under
`specs/NNN-<name>/`, moving through the same four artifacts every time:

1. **`spec.md`** — user stories, acceptance scenarios, functional
   requirements, success criteria. Ambiguities are resolved in a
   `## Clarifications` section, recorded as explicit questions and answers
   before any code is written, not discovered by accident during
   implementation.
2. **`plan.md`** — technical context and, critically, a **Constitution
   Check**: every principle in `.specify/memory/constitution.md` is
   checked off explicitly against the plan, or the deviation is justified
   in a **Complexity Tracking** table. A dependency, a new abstraction, or
   a format that seems more complex than necessary needs a one-line reason
   here before it's allowed to land.
3. **`tasks.md`** — a dependency-ordered, checkbox task list, one task per
   concrete unit of work, each naming its files.
4. Implementation, followed by an **adversarial review pass** that
   independently re-runs the work's own claims rather than trusting a
   "tests pass" report.

All of this lives directly on `main` — this project uses no feature
branches; the spec directory (or `.specify/feature.json`) selects the
active wave, not a git ref.

## The constitution

`.specify/memory/constitution.md` is the one document every wave's plan is
checked against. Its six principles, in short:

1. **Performance is the product** — every stage is streaming and parallel
   by construction; nothing buffers a whole layer or image.
2. **Structured concurrency, exclusive ownership** — see
   [The structured-concurrency pattern](../internals/concurrency.md).
3. **Trivy parity is the correctness bar** — measured continuously, not
   assumed (see [Benchmarking and parity](../functionality/benchmarking.md)).
4. **Fixture-driven, network-free tests** — non-negotiable; see
   [Testing philosophy](../internals/testing.md).
5. **Single static binary, stdlib first** — see
   [Why Zig, why fast](../internals/why-zig.md).
6. **Simplicity and explicit resource ownership**.

## Reading the roadmap

`specs/ROADMAP.md` lists every wave in dependency order, with a status
table recording what's clarified, planned, tasked, and implemented — and,
honestly, what targets a wave's own adversarial review found unmet, with
numbers, rather than silently dropped. If you're picking up work on this
project, that file (and the individual wave's `tasks.md`, which often
carries an "Outcome" section written after implementation) is the fastest
way to see exactly where things stand.
