# How this project is run

The project is built by two cooperating agents, plus a specification toolchain.
This file is the human-readable map of that arrangement; the authoritative
contract that every agent session reads first is `AGENTS.md`, and the concrete
knobs (models, endpoints, limits) are in `docs/agents/settings.md`.

## The two agents

**Hermes — the orchestrator (admin).** Coordinates, reads and verifies; it does
not implement and does not run the test suite. Its own artifacts are `SPEC.md`,
the OpenSpec delta specs, `tasks.md`, and `docs/history/`. It inspects the tree,
reads the run's evidence, and pushes. When a run dies before its checkpoint
commit, the orchestrator commits the verified tree because no run lead is left
to do it — but that is the exception, not the role.

**Claude Code — the development agent.** All project-owned files (code, specs,
docs, `.claude/`, `CLAUDE.md`, `AGENTS.md`) are modified by invoking Claude Code,
never by hand. It runs in one-shot `claude -p` sessions, one per slice or gate;
the coordinating session inside such a run is the **run lead**, which reads the
specification, slices the work, and delegates every implementation slice to the
project's role agents as subagents — it writes no code, tests, CLI plumbing,
build glue, product docs or mechanical edits itself.

The boundary is by *action type*, not just file membership: diagnosing a failure
is orchestrator work (read-only), but the moment the next step is an edit to
project code or a build/release mechanic, it belongs to a run.

## Guardrails

Two mechanisms keep the role boundary, decided at the 2026-12-15 retro:

- **Pre-launch split (before).** The orchestrator states, before a run spends
  tokens: the run lead, the roles to be delegated with their lanes, who owns
  the checkpoint commit, and who pushes.
- **Two-hands commit hook (after).** `.githooks/pre-commit` refuses a commit
  that stages orchestrator artifacts (`SPEC.md`, `openspec/specs/`, `docs/adr/`,
  `docs/history/`) together with role-owned files — the two hands are
  mechanically separated. `openspec/changes/` is the role side, so a checkpoint
  commit can stage code with its `tasks.md` ticks. A commit that genuinely spans
  the boundary uses `--no-verify` with the reason in the message.

The file-only hook cannot catch non-file slips (a misstated release figure, a
re-checked state); the pre-launch split is what catches those, cheaply, before
the run starts.

## Roles and model lanes

The role is derived from the artifacts touched, not from a list in a prompt.

| Role | Lane | Owns |
| --- | --- | --- |
| `architect` | pro | `docs/adr/`, the change's `design.md` (decision documents only) |
| `implementer` | flash | `bpf/`, `src/linux/`, `src/core/` (+ their public headers) |
| `implementer-lite` | flash | build glue, CLI plumbing, test scaffolding, docs, mechanical edits |
| `qa` | flash, read-only | running the suite, mapping spec scenarios to tests, evidence |
| `reviewer` | pro, read-only | independent review of the diff against the specs |
| `release` | flash | build/release mechanics, packaging |

Lane mapping (`pro` → `deepseek-v4-pro`, `flash` → `deepseek-flash`) lives in
one place — `~/.claude/settings.json` — and an agent file names `model: opus` /
`model: haiku`, never a provider id. A role's `model:` lane fires only when the
role runs as a **subagent**; a top-level `claude -p "@role"` inherits the session
model instead. `qa` and `reviewer` are delegated by the run lead, never launched
by the orchestrator as a top-level run.

The run lead is a **coordinator only**: every implementation slice is delegated
to the owning role — `implementer` (flash since 2026-12-17, was pro) for
core/backend code and its tests, `implementer-lite` (flash) for build glue,
CLI plumbing, test scaffolding, product docs and mechanical edits — and the
lead never does the slice's work itself. Decided at the 2026-12-15 retro;
recorded in `docs/history/lessons-learned.md`.

## The specification order

`SPEC.md` (the agreement) → `openspec/specs/<capability>/spec.md` (behaviour,
source of truth for code) → `openspec/changes/<change>/` (this iteration's
delta) → `tasks.md` (the queue). When `SPEC.md` and an openspec spec disagree,
the openspec spec wins for implementation and `SPEC.md` is corrected in the same
change (ADR-0011).

A change runs as sequential slices, each a scoped `claude -p` session finished
with a checkpoint commit. The slice table (slice → tasks → lane → role gate) is
maintained in `tasks.md` and dies with the archive.

## The C++ standard

C++ code follows the repository's own conventions — PascalCase types, snake_case
methods/members, `ErrorCode` at the boundary, `.hpp` + `#pragma once` (decided
in ADR-0014, kept by ADR-0017 after the vendored skill was removed) — with
`bpf/` as C out of scope. The root `.clang-tidy` enforces the naming
mechanically.

## Host and privileges

The target host is this machine (Ubuntu 24.04, kernel 6.8). Two privilege
states, nothing in between (ADR-0005):

- **Snapshot** works unprivileged — `SOCK_DIAG` and `/proc` for one's own
  processes need no capability.
- **Stream** needs kernel capabilities (`unprivileged_bpf_disabled = 2`, so no
  unprivileged eBPF). Capabilities are granted only to build-tree binaries by
  `scripts/apply-caps.sh` (file capabilities, `=ep`), never to installed
  binaries, and are lost on relink — so apply-caps runs after every build.

`sudo` needs a password on this host; unattended privileged work uses a
privileged `docker`/`nsenter` helper. The full environment facts are in
`docs/agents/settings.md` §5.

## Commands

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug   # configure
cmake --build build                                     # build
ctest --test-dir build --output-on-failure              # hermetic tests
scripts/verify.sh                                       # build + tests + openspec validate (when installed)
scripts/apply-caps.sh build                             # capabilities for privileged binaries
scripts/build-release.sh                                # Release build of lib + CLI
```

`scripts/verify.sh` is the only definition of "green".
