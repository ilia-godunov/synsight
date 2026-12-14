# Lessons learned — process problems seen while building this project

This file records process-level problems that surfaced during the build, for
later analysis. It is not a changelog and not a spec: an entry is a problem as
observed, what it cost, and where it stands. Entries are dated; nothing here is
actioned until the owner decides. This is distinct from
`docs/agents/learned-limits.md` (which is about model/input limits, not process).

## Entries

### 2026-12-14 — Red runs were being root-caused by the orchestrator, not a run

The orchestrator, on a red delegated run, began reading the failing backend
implementation line-by-line to find the bug itself, before the owner asked "why
is the orchestrator doing this instead of the sub-agent?". The correct boundary
— localise (exit code, failing test/assertion, deterministic vs flaky, dirty-tree
inventory), hand the symptom to a fresh run, never chase the root cause through
`src/` — is now fixed in the delegation skill. Cost: wasted orchestrator turns
and the owner's correction. Status: resolved; rule in skill.

### 2026-12-14 — Briefs re-typed the project's own artifacts

Implementation briefs grew to restate the design document (same types, levers,
trace points) that a scoped session reads from the repository anyway. The owner
asked what the brief adds that is not already in the project's `.md`. Fix: the
brief carries only what a scoped session cannot recover (which change, prior-run
state, boundaries) + execution mechanics; the static contract lives in
`AGENTS.md`, the dynamic state in `tasks.md` ticks + git. Status: rule added to
`AGENTS.md` ("Run-lead report") and the delegation skill.

### 2026-12-14 — Role lanes silently ignored at top-level invocation

`qa` (a `model: haiku` role) was launched as `claude -p "@qa …"` and ran on
`deepseek-v4-pro` — the `model:` frontmatter is ignored for a top-level `@role`
invocation, which inherits `ANTHROPIC_MODEL` instead. Flash never appeared in
billing because no flash-lane run had actually happened. Fix: roles run as
subagents of the run lead (the frontmatter only fires there); verify the actual
model from `modelUsage` in the run JSON, never from the frontmatter. Status:
resolved; rule in delegation skill.

### 2026-12-14 — Run plan lived only in the chat

The six-slice execution plan was declared in conversation and never written to a
repo file, so it would not survive a session reset. Fix: an "Execution order
(slices)" table + a maintenance rule now live in `tasks.md`; the plan is
maintained only while the change is active and dies with the archive. Status:
resolved.

### 2026-12-14 — docs/history/ drifting into fragmentary fix-notes

`docs/history/` accumulated session-handoff and zero-iteration notes plus
per-change fix notes with no clear statement of what the directory is for. Open
question (tracked in todo): is `docs/history/` the right home, and in what form.
Status: open.
