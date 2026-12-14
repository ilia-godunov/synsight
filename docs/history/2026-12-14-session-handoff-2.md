# Session handoff — 2026-12-14 (second, at ~17:50 UTC)

State of the `poc-v1` change at session close, for a fresh orchestrator session.
Read this first, then `AGENTS.md`, then `openspec/changes/poc-v1/tasks.md`.

## Where the change stands

Repository `/home/dev/workspace/synsight`, branch `main`, remote
`git@github.com:ilia-godunov/synsight.git`, clean tree, HEAD `dd0cdcd`.

Committed and pushed (in order): `1766ae1` (change docs) → `f3e25c0` (slice 1)
→ `fbc99f5` (slice 2) → `d3e9aa8` (QA gaps) → `4cc182b` (design align) →
`8db25af` (slice 3) → `05d53a2` (observability) → `2f8c1e1` (slice 4) →
`152ea61` (lessons) → `b51a506` (snapshot-caps fix) → `86759cc` (ADR-0005) →
`dd0cdcd` (design7 + ADR-0013 align).

Done: slices 1–4 (build+API, core engine, snapshot backend, stream+BPF), the
observability iteration (ADR-0015, SS-19, `DiagnosticsSink` + bounded ring +
`trace-humanize.py`), and the QA-found snapshot-caps defect + two doc-alignments.

Remaining tasks (unticked): 5.1–5.5 (CLI), 6.1–6.2 (tests), 7.1–7.2 (bench/NFR).
Task 1.4 (`SYNSIGHT_FUZZ`) is deliberately deferred and stays unticked.

## In flight at close

Nothing running. Next step (agreed with the owner, not yet launched): **slice 5
(CLI, tasks 5.1–5.5), implementer-lite lane (flash)**, plus the README changes
in the same run — red `non-functional` Shields badge, fix the broken ADR link
(`0010-windows-backend-deferred` → `0012-windows-backend-deferred`), status line
→ "in progress", and an explicit meta-goal paragraph (the project studies and
demonstrates agent-driven development).

## Decisions locked (do not re-litigate)

- Six slices; execution-order table lives in `tasks.md` and is maintained only
  while the change is active (one rule: a change to task/lane/gate lands in the
  same commit).
- Roles: architect owns `docs/adr/` + `design.md` (even a one-line edit goes
  through an architect run, never the orchestrator's hand); implementer owns
  `bpf/`+`src/linux/`+`src/core/`; implementer-lite owns build/CLI/docs;
  qa (flash, read-only) and reviewer (pro, read-only) are DELEGATED BY THE RUN
  LEAD as subagents, never launched by the orchestrator as a top-level run.
- Orchestrator (Hermes) edits only SPEC.md, the delta specs, tasks.md,
  docs/history/; runs no suite/linter itself (qa does); inspects the tree and
  pushes. Run lead runs verify.sh, ticks tasks, makes checkpoint commits.
- Model lanes: `ANTHROPIC_DEFAULT_HAIKU_MODEL = deepseek-flash` (qa,
  implementer-lite, release); pro = deepseek-v4-pro (implementer, architect,
  reviewer). A `model:` frontmatter only fires when the role runs as a
  SUBAGENT, not as top-level `claude -p "@role"`.
- Briefs are NOT a restatement of specs: they carry only what a scoped session
  cannot recover (which change, prior-run state, boundaries) + execution
  mechanics. The run reads tasks.md/specs/design/ADRs itself.
- Reserve the last ~15 turns of a run for verify + tick + qa + commit; a
  turn-cap death leaves a resumeable dirty tree — resume, don't hand-finish.
- Observability: opt-in, `diagnostics_enabled` default off in the library; the
  CLI turns it on by default (`--no-trace` to disable). Trace records carry
  pid, tid, BOOTTIME ts_ns, module id, function id, severity, message; wall
  time is derived, never stored.

## Open items for the owner (do not act unilaterally)

1. Approve launching slice 5 (CLI). (Agreed in principle; confirm.)
2. The three "repo-meta" blocks the owner wants fixed in-repo are PARTIALLY
   done. Still owed: `docs/process.md` (Hermes=admin, Claude Code=dev agent,
   OpenSpec, C++ skill, host+VPS config — orchestrator writes it) and
   `docs/history/README.md` (timeline + links — orchestrator writes it); the
   README meta-goal paragraph rides with slice 5.
3. Repo will be made PUBLIC after the next push. Internal details that will then
   be visible were accepted "as-is" by the owner, but this is the last chance to
   reconsider (`docs/agents/settings.md` endpoint/limits, `docs/history/`,
   `docs/economics/`).
4. Coverage gaps QA reported (no test for "only outbound observed", "failed
   attempt" only tracker-level, "same process same identifier" weak) are parked
   for the reviewer gate before archive.

## Process lessons already recorded

`docs/history/lessons-learned.md` holds the session's process problems (role
re-performance, briefs re-typing specs, top-level role launch, chat-only plan,
turn-cap budgeting). Append there, don't repeat.
