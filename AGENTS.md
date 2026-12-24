# AGENTS.md — working contract for this repository

Read this before touching anything. It is loaded into every agent session.

## Commands

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug   # configure
cmake --build build                                     # build
ctest --test-dir build --output-on-failure              # tests (no privileges needed)
scripts/verify.sh                                       # build + tests + openspec validate (when installed)
scripts/apply-caps.sh build                             # capabilities for privileged binaries
```

`scripts/verify.sh` is the only definition of "green". A task is not done because
the code compiles.

> **Input limits and per-model settings:** what differs from the installed defaults is
> recorded in `docs/agents/settings.md`; work that hits a limit is described in
> `docs/agents/learned-limits.md`. Write both here rather than leaving the knowledge in
> the working session — this file is read at the start of every run, and that is why a
> correction has to land here to be worth anything. Leave the defaults alone where they
> work; add a note with evidence, and a concrete workaround.

Nothing is deleted wholesale to get past a limit. If a cap blocks the work, record
it, name the scope of the exemption, and decide it deliberately — an unexplained
relaxation is indistinguishable from a mistake later.

## Layout

| Path | Holds |
| --- | --- |
| `include/synsight/` | public headers; no platform headers, no `<bpf/*>` |
| `src/core/` | platform-independent engine: tracker, queue, dispatcher, classifier |
| `src/linux/` | Linux backend: `SOCK_DIAG`, `/proc`, libbpf consumer |
| `bpf/` | BPF C programs and their headers (GPL-2.0-only) |
| `tests/unit/` | hermetic tests, no privileges, fake platform backend |
| `tests/e2e/` | tests that need capabilities; tagged, not run by default |
| `bench/` | load generators and measurement harness |
| `openspec/` | capability specs, changes, task files |
| `docs/adr/` | architecture decision records |
| `docs/history/` | how the project was set up and how it is run |
| `docs/economics/` | cost forecast and measured actuals |

## Roles

The role is derived from the artifacts touched, not from a list in a prompt. Any
change to a tested surface means the suite runs, and running the suite while mapping
spec scenarios to tests *is* QA.

The **run lead is a coordinator only**: it does not implement. A slice that
produces code, tests, CLI plumbing, build glue, product docs or mechanical
edits is delegated to the owning role (`implementer` for code, tests, build
glue, CLI plumbing, product docs and mechanical edits), never performed by the
lead. The lead
reads the specification, slices the work, delegates, verifies the evidence and
makes the checkpoint commit. "Implement it directly" is a contract violation,
not a shortcut.

| Role | Model | Effort | Owns | Edit tools |
| --- | --- | --- | --- | --- |
| `architect` | pro | max | design decisions, spec/code contradictions, ADRs | `docs/adr/`, `design.md` |
| `implementer` | flash | inherits | code and tests for the task file, plus build system, CLI plumbing, test scaffolding, docs, mechanical edits | `bpf/`, `src/linux/`, `src/core/`, `src/windows10/`, `include/synsight/`, build files, CLI, tests, product docs |
| `qa` | flash | inherits | running the suite, mapping scenarios to tests, evidence | no |
| `reviewer` | pro | max | independent review of the diff against the spec | no |
| `release` | flash | inherits | build/release mechanics, packaging | yes |

The **run lead** runs at effort `high` (the session default, set by
`CLAUDE_CODE_EFFORT_LEVEL`). `architect` and `reviewer` override it to `max`
via their `effort:` frontmatter; `implementer`/`qa`/`release` inherit `high`.
Effort matters only on the pro lane — flash roles generate almost no thinking
tokens, so their effort level has negligible cost effect.

`architect` and `reviewer` deliberately stay apart: the architect may now write ADRs
and `design.md`, but no code, and the reviewer edits nothing at all. A role that both
designs and writes the change cannot be the one that reviews it.

## Rules

- The OpenSpec change's `tasks.md` is the work queue. Tick an item only with
  evidence: a green test, a measurement, a validator run. Never "discussed".
- The run lead makes the checkpoint commit (evidence in the message) and never
  pushes; the orchestrator verifies the tree and pushes. The orchestrator commits
  only when a run dies before its checkpoint commit.
- If a finding contradicts this brief or an ADR, say so with the evidence. Do not
  quietly drop it.
- Do not edit `SPEC.md`, `openspec/specs/`, `docs/adr/` or `docs/history/` — those
  are the orchestrator's artifacts. Report what should change instead, except in the
  role that owns the file: `architect` writes `docs/adr/` and the change's
  `design.md`; everything else is reported.
- An ADR is written only after the decision is accepted, and says so in its status.
  It is never rewritten to mean something new: add a successor and mark the old one
  `superseded by NNNN`. The only permitted edit to an existing ADR is that status
  line.
- `bpf/` is GPL-2.0-only. Every new file there carries
  `// SPDX-License-Identifier: GPL-2.0-only`. Everything else carries
  `// SPDX-License-Identifier: Apache-2.0`.
- No network access in tests. No sleeping to "wait for" a condition — wait on the
  observable.
- Public headers must not include platform headers. If you need one, the abstraction
  is in the wrong place.
- A slice that touches a tested surface runs its QA inside the run: the run lead
  delegates the `qa` role as a synchronous subagent (`run_in_background: false`)
  before ticking tasks or making the checkpoint commit. The orchestrator never
  launches a role as a top-level run. A role's `model:` lane applies only when
  the role runs as a subagent, never at top-level invocation.
- The run lead does not implement. Every implementation slice — code, tests,
  CLI plumbing, build glue, product docs, mechanical edits — is delegated to
  its owning role (`implementer`); the lead coordinates,
  verifies evidence and makes the checkpoint commit, and never does the
  slice's work itself (decided at the 2026-12-15 retro).
- Before launching a run, the orchestrator states the split before spending
  tokens: the run lead, the roles to be delegated with their lanes, who owns
  the checkpoint commit, and who pushes. A mis-assignment must be visible
  here, not caught after the fact (decided at the 2026-12-15 retro).
- Commits never mix the two hands: the orchestrator's artifacts (`SPEC.md`,
  `openspec/specs/`, `docs/adr/`, `docs/history/`) and role-owned files
  (everything else, including `openspec/changes/` — a checkpoint commit stages
  code with its `tasks.md` ticks) land in separate commits. `.githooks/pre-commit`
  enforces this mechanically; a commit that genuinely spans the boundary is made
  with `--no-verify` and the message says why.

## Run-lead report

A run that changes the tree reports four things, or the work is not done:

1. **Files touched** — every path, including the ones the run did NOT touch
   that the task implied it might.
2. **Verification output** — the verbatim `scripts/verify.sh` result (or the
   named validator for non-code artifacts), not a summary of it.
3. **Evidence per task** — the green test / measurement / validator run that
   justifies each tick in `tasks.md`.
4. **Contradictions** — anything that disagrees with the brief, the delta
   specs, an ADR, or this file, stated with the evidence, never quietly
   dropped.

The run reads the specification itself: `tasks.md` (the queue), the delta
specs (the behaviour), `design.md` (the structure) and the ADRs are the source
of truth and live in the repository. The brief is not a restatement of them —
it carries only what a scoped session cannot recover (which change to work on,
the state left by a previous run, boundaries not already implied by the role
table), plus the execution mechanics above.

## C++ style

C++ code follows the repository's own conventions, decided in ADR-0014 and kept
by ADR-0017 after the vendored skill was removed: PascalCase types, snake_case
methods/members, `ErrorCode` at the API boundary instead of escaping exceptions,
`.hpp` + `#pragma once`. `bpf/` is C and out of scope, and `.clang-tidy` at the
repository root enforces the naming conventions mechanically.

## Specification order

`SPEC.md` (agreement) → `openspec/specs/<capability>/spec.md` (behaviour, source of
truth for code) → `openspec/changes/<change>/` (this iteration's delta) →
`tasks.md` (the queue). When `SPEC.md` and an openspec spec disagree, the openspec
spec wins for implementation and `SPEC.md` is corrected in the same change.
