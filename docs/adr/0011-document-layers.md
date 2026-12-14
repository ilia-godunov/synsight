# ADR-0011 — Three document layers, and what belongs in each

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0001 (ADRs), `SPEC.md`, `AGENTS.md`

## Context

Three kinds of document can all claim to describe "what the system does":
`SPEC.md`, `openspec/specs/`, and the change documents under `openspec/changes/`.
Without a rule, they drift. The failure is quiet and expensive: the implementation
follows one, the review follows another, and the difference surfaces as a "finding"
that is really a documentation conflict.

The source material makes this concrete. The architecture review contains normative
statements (the scope, the non-goals), behavioural statements (what a UDP flow is),
and implementation statements (which tracepoint to use) in one document. Each
belongs to a different layer, and only one of them is checked by a validator.

A second, sharper reason: Claude Code does not load `SPEC.md` automatically. Only
`AGENTS.md` (or `CLAUDE.md`) is read into every session. If requirements live in a
file the agent does not read, the agent implements from whatever it does read.

## Decision

Three layers, each with a single job and a different change cadence:

| Layer | File | Answers | Changed by | Read by |
| --- | --- | --- | --- | --- |
| Agreement | `SPEC.md` | why, what the product must do, non-goals, platforms | owner, per scope decision | humans; agents on request |
| Behaviour | `openspec/specs/<capability>/spec.md` | observable behaviour with testable scenarios | OpenSpec change, on archive | agents, validator |
| Decision | `docs/adr/NNNN-*.md` | what was chosen among alternatives, and why | new ADR supersedes old | agents when cited, humans |

Rules:

- **`SPEC.md` carries IDs** (`SS-n`) and a mapping table to capabilities. A
  requirement with no mapped capability is a gap and is reported as one.
- **Behaviour, not implementation, in specs.** Class and function names, library
  choices and step-by-step plans belong in a change's `design.md` or in an ADR.
  The test: if the implementation can change without observable behaviour changing,
  it does not belong in a spec.
- **The openspec spec wins for implementation.** If `SPEC.md` and a capability spec
  disagree, the code follows the spec and `SPEC.md` is corrected within the same
  change — never silently, and never in the other direction.
- **`AGENTS.md` is the entry point**: it names this order and points at the files.
  A brief that needs product context cites the `SPEC.md` sections and ADRs by
  identifier, so the agent reads them deliberately instead of loading the whole
  product document into every session.

## Consequences

- Each fact has exactly one home, so a correction has one destination.
- The requirement-to-capability map makes coverage mechanical: a `SPEC.md` item that
  no capability covers can be found by a script, not by memory.
- The cost is discipline at write time: the author must decide which layer a
  statement belongs to. Reviewers enforce it, and the validator enforces the
  behaviour layer mechanically.
- Rejected alternatives: **`SPEC.md` as the only document** (not machine-checkable,
  and too coarse to implement against); **specs only** (loses the owner-facing
  agreement and the non-goals, which no test expresses); **importing `SPEC.md` into
  `CLAUDE.md` so every session loads it** (technically possible with an `@` import,
  but it spends context on every run for a document read once per change, and it
  blurs the layer boundary that this ADR exists to keep).
