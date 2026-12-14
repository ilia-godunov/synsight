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

| Role | Model | Owns |
| --- | --- | --- |
| `architect` | pro | design decisions, spec/code contradictions, ADR drafts |
| `implementer` | pro | code and tests for the task file |
| `qa` | flash | running the suite, mapping scenarios to tests, evidence |
| `reviewer` | pro | independent review of the diff against the spec |
| `release` | flash | build/release mechanics, packaging |

## Rules

- The OpenSpec change's `tasks.md` is the work queue. Tick an item only with
  evidence: a green test, a measurement, a validator run. Never "discussed".
- Leave the working tree dirty and list every file you touched. Do not commit unless
  the task file says the run lead owns the commit.
- If a finding contradicts this brief or an ADR, say so with the evidence. Do not
  quietly drop it.
- Do not edit `SPEC.md`, `openspec/specs/`, `docs/adr/` or `docs/history/` — those
  are the orchestrator's artifacts. Report what should change instead.
- `bpf/` is GPL-2.0-only. Every new file there carries
  `// SPDX-License-Identifier: GPL-2.0-only`. Everything else carries
  `// SPDX-License-Identifier: Apache-2.0`.
- No network access in tests. No sleeping to "wait for" a condition — wait on the
  observable.
- Public headers must not include platform headers. If you need one, the abstraction
  is in the wrong place.

## Specification order

`SPEC.md` (agreement) → `openspec/specs/<capability>/spec.md` (behaviour, source of
truth for code) → `openspec/changes/<change>/` (this iteration's delta) →
`tasks.md` (the queue). When `SPEC.md` and an openspec spec disagree, the openspec
spec wins for implementation and `SPEC.md` is corrected in the same change.
