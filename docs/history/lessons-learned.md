# Lessons learned — process problems seen while building this project

This file records process-level problems that surfaced during the build, for
later analysis. It is not a changelog and not a spec: an entry is a problem as
observed, what it cost, and where it stands. Entries are dated; nothing here is
actioned until the owner decides. This is distinct from
`docs/agents/learned-limits.md` (which is about model/input limits, not process).

## Entries

### 2026-12-14 — Orchestrator re-performed a role three times in one session

The same category error appeared three times, each caught by the owner: (1) the
orchestrator root-caused a red run by reading `src/` itself instead of handing
the symptom to a run; (2) the orchestrator re-ran `verify.sh`/`clang-tidy`
instead of commissioning the `qa` role; (3) the orchestrator planned to launch
`qa` as a separate top-level run instead of having the run lead delegate it.
The pattern: any time a role (`implementer` fixing, `qa` verifying, `reviewer`
checking, `architect` writing docs) owns an action, the orchestrator performing
it "to be faster" or "to be sure" is the bug, not diligence. The roles exist in
`AGENTS.md` precisely to absorb those actions; the orchestrator's job is to
commission and read, not to execute. Status: resolved; three rules in the
delegation skill now say so, and the slice briefs require `@qa` delegation.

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

### 2026-12-14 — implementer-lite (flash) lane never materialised as a subagent

The lane table assigns build glue, CLI plumbing, test scaffolding, docs and
mechanical edits to `implementer-lite` (flash). But the flash model only fires
when a role runs as a **subagent** (`subagent_type`), and across the whole
`poc-v1` change `implementer-lite` was delegated exactly once; slices 5 and 6
(the CLI and the test/bench work) were produced by the run lead itself on pro
(~$16 across the two slices), because the brief's "implement it directly, or
delegate" always resolved to "directly". The lane table says *what* lite owns,
not *how* it is launched, and that gap is the whole of the problem.

The delegation conditions are unresolved: the owner asked what makes delegation
mandatory, and the three candidate rules (lead = coordinator only / lead does
the work on pro, lite is persona-only / re-scope so CLI-with-contract is
`implementer` not `implementer-lite`) each imply a different cost model and a
different lead brief. None was chosen. Status: **open — no rule decided; left
as-is by the owner.** The measurable consequence for the forecast is that
implementer-lite work is being billed on the pro lane, not flash.
