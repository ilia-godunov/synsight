# ADR-0001 — Record cross-cutting decisions as ADRs

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0011 (layering), `AGENTS.md`

## Context

The project keeps its requirements in OpenSpec. Each change carries a `design.md`,
whose purpose is "how to build *this* change": local choices, alternatives weighed
for one iteration, and the trade-offs that stop mattering once the change lands.

Several decisions made before the first line of code do not fit that shape. The
licence split, the choice of clock domain, the shape of the stop contract and the
privilege model are not scoped to one change: they constrain every later change, and
they cannot be revised without touching call sites scattered across the codebase.
They are also the decisions a future reader is most likely to question, and the ones
whose *reasoning* is hardest to recover from the code — code shows what was chosen,
never which alternatives were rejected and why.

The repository is also a teaching artifact for agent-driven development. A decision
whose rationale exists only in a chat log is, for that purpose, a decision with no
rationale at all.

## Decision

Cross-cutting decisions are recorded as Architecture Decision Records under
`docs/adr/`, numbered `NNNN-slug.md`, in Nygard format: Context, Decision,
Consequences, Status. Each is short enough to read in a minute and states what was
rejected, not only what was chosen.

The split is by lifetime and blast radius, not by size:

- `docs/adr/` — decisions that outlive a change and constrain future ones.
- `<change>/design.md` — how one change is built, including alternatives that were
  only relevant to it. It links to the ADRs it depends on instead of restating them.

An ADR is never edited to reflect a new decision. It gets a successor that
supersedes it, and its status changes to `superseded by NNNN`; the history of the
reasoning is the point.

## Consequences

- The "why" of a cross-cutting choice survives session resets, agent context loss and
  staff turnover. This matters more here than usual: the implementation is produced
  by agents with no memory between runs, so the rule has to live on disk or it does
  not exist.
- Agents can be pointed at a specific ADR in a brief, which is cheaper and more
  precise than restating the reasoning in every prompt.
- A cost: every cross-cutting decision now needs a document. The mitigation is the
  split above — anything that does not constrain future changes stays in `design.md`
  and costs nothing extra.
- Rejected alternatives: a single `DECISIONS.md` (no stable identifiers to cite, so
  briefs and specs cannot point at one decision); relying on commit messages (the
  reasoning is not where anyone looks, and it is not searchable by subject).
