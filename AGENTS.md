# AGENTS.md — working contract for this repository

Read this before touching anything. It is loaded into every agent session.

## Commands

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug   # configure
cmake --build build                                     # build
ctest --test-dir build --output-on-failure              # tests (no privileges needed)
scripts/verify.sh                                       # build + tests + openspec validate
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

| Role | Model | Owns | Edit tools |
| --- | --- | --- | --- |
| `architect` | pro | design decisions, spec/code contradictions, ADRs | `docs/adr/`, `design.md` |
| `implementer` | pro | code and tests for the task file | `bpf/`, `src/linux/`, `src/core/` |
| `implementer-lite` | flash | build system, CLI plumbing, test scaffolding, docs, mechanical edits | everything else |
| `qa` | flash | running the suite, mapping scenarios to tests, evidence | no |
| `reviewer` | pro | independent review of the diff against the spec | no |
| `release` | flash | build/release mechanics, packaging | yes |

`architect` and `reviewer` deliberately stay apart: the architect may now write ADRs
and `design.md`, but no code, and the reviewer edits nothing at all. A role that both
designs and writes the change cannot be the one that reviews it.

## Rules

- The OpenSpec change's `tasks.md` is the work queue. Tick an item only with
  evidence: a green test, a measurement, a validator run. Never "discussed".
- Leave the working tree dirty and list every file you touched. Do not commit unless
  the task file says the run lead owns the commit.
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
  launches a role as a top-level run, and a brief never enumerates roles — the run
  derives the role composition from this file's role table and the paths it touches.
  A role's `model:` lane applies only when the role runs as a subagent, never at
  top-level invocation.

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

C++ code follows `.claude/skills/cpp-coding-standards/SKILL.md` (a vendored,
MIT-licensed digest of the C++ Core Guidelines). Where that skill conflicts with
`SPEC.md`, the openspec specs, ADR-0004 or the existing public API, those win;
`PROVENANCE.md` next to the skill is the list of known overrides (PascalCase types
and snake_case methods/members, `ErrorCode` at the API boundary instead of escaping
exceptions, `.hpp` and `#pragma once`). `bpf/` is C and out of scope, and
`.clang-tidy` at the repository root enforces the naming conventions mechanically.

## Specification order

`SPEC.md` (agreement) → `openspec/specs/<capability>/spec.md` (behaviour, source of
truth for code) → `openspec/changes/<change>/` (this iteration's delta) →
`tasks.md` (the queue). When `SPEC.md` and an openspec spec disagree, the openspec
spec wins for implementation and `SPEC.md` is corrected in the same change.
