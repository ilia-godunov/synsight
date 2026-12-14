# ADR-0017 — C++ style: vendored skill removed; AGENTS.md and .clang-tidy carry the standard

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0014 (superseded), ADR-0011 (document layers), ADR-0004
  (stop/error contract)

## Context

ADR-0014 vendored the MIT `cpp-coding-standards` skill — a digest of the C++
Core Guidelines — at `.claude/skills/cpp-coding-standards/SKILL.md`, with
`PROVENANCE.md`, a `NOTICE` entry, an `AGENTS.md` "C++ style" section pointing
at it, a `.hermes/skills` symlink, and a root `.clang-tidy` enforcing the
naming. The skill was named the single written standard, with the repository's
own decisions overriding it in four named places.

The transcripts of the poc-v1 runs show the skill never carried that role.
Claude Code injects only the skill's *description* into each run's system
prompt; the full 22 KB text loads only when the agent itself calls the `Skill`
tool. Across every run of poc-v1, that call happened exactly once
(`{"skill": "cpp-coding-standards"}`), and that run was killed before it
completed any work. The conventions the skill was meant to carry — the naming,
the header rules, the error boundary — were already enforced mechanically by
the root `.clang-tidy` and stated in the `AGENTS.md` "C++ style" section,
which every run reads first. The skill's added value, the idiomatic guidance
beyond those conventions, never actually loaded. It is dead weight: a 22 KB
reference that no completed run reads.

## Decision

- **The vendored skill is removed.** The C++ standard is now the `AGENTS.md`
  "C++ style" section plus the root `.clang-tidy`: the written standard every
  run reads, and the mechanical enforcement every build runs.
- **The four overrides survive unchanged, re-homed.** What ADR-0014 recorded
  as overrides of the skill — PascalCase types, snake_case methods and
  members, `ErrorCode` at the API boundary, `.hpp` + `#pragma once` — is now
  the repository's own standard, owned by the `AGENTS.md` "C++ style" section
  rather than by a skill. `bpf/` remains C and out of scope, and `.clang-tidy`
  still enforces the naming conventions mechanically.
- **ADR-0014 is superseded in full.** Its decision named three components as
  the operative standard — the skill, `.clang-tidy`, and `AGENTS.md` — and
  this record replaces the skill component while the other two survive. The
  ADR rule names no partial-status form, so ADR-0014's status line carries
  the standard pointer and this sentence is the scoping statement that keeps
  it honest.

## Consequences

- The standard now has two homes, both operative by construction: `AGENTS.md`,
  read into every session, and `.clang-tidy`, run by the build. Nothing
  depends on an agent remembering to load a skill.
- The vendoring machinery around the skill — `PROVENANCE.md`, the `NOTICE`
  entry, the `.hermes/skills` symlink — goes away with it, and so does the
  upstream-update process ADR-0014 described. What remains of ADR-0014 is
  the standard itself, which no longer tracks any upstream digest.
- This is a decision of the repository, so it is recorded here, in the
  decision layer (ADR-0011). `AGENTS.md` states the standard; it does not
  carry the reasoning or the rejected alternatives, and the removal is not
  recorded merely as `AGENTS.md` prose.
- Rejected alternatives: **keeping the skill** (dead weight — the transcripts
  show no completed run ever loads it); **forcing runs to load it** (a
  prompt or contract change that pushes the full 22 KB into every run spends
  context on guidance `AGENTS.md` already carries — the same cost-discipline
  argument ADR-0011 used when it rejected importing `SPEC.md` into
  `CLAUDE.md`); **rewriting ADR-0014's body** (forbidden — an ADR is never
  rewritten to mean something new; only its status line changes).
