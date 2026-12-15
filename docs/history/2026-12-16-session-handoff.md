# Session handoff — 2026-12-16 (written 2026-12-15 23:27 CET)

> Supersedes the in-flight state of `2026-12-15-session-handoff.md`. This file is
> the pointer, not the source of truth: every count/SHA below is re-derivable
> from `git log`, the tree, and `openspec/changes/windows-v1/`.

## State at handoff

- Branch `main`, **clean**, synced with `origin/main`. HEAD = `87033c7`
  (`docs(windows-v1): close task 4.3 with live evidence; reconcile design Decisions 1-2`).
- Change `openspec/changes/windows-v1/` is **valid** (`openspec validate windows-v1` green).
- CI green (Linux `verify` + Windows MSVC build/hermetic/CLI-smoke).
- windows-v1 slices 1–4 are DONE and ticked. Slice 5 (release) not started.

## What is done (this session)

- `poc-v1` → archived. Relases v0.1.0–v0.1.2 pre-existing.
- windows-v1: IP Helper parsers (1.x), Windows10Backend + clock split + CMake (2.x),
  MSVC CI 17/17 hermetic (3.x), Windows CLI check/snapshot + monitor/sync refuse + docs (4.x),
  task 4.3 live-verified on the owner's Windows machine (4.3).
- Defects found live and fixed: `image_path()` NULL-buffer sizing (→ `6106a4f`, real 32768-unit buffer);
  `mincore.lib` link (→ `1370f11`); include order (→ `9b5da18`); msvc-dev-cmd toolchain (→ `a3b2476`);
  CI smoke YAML colon (`4dcf209`) and `$LASTEXITCODE` reset (`c66d044`).
- CLI artifact `synsight-cli-windows` uploaded by the windows CI job (run 49658486285).

## Live 4.3 evidence (the facts that now drive remaining doc work)

- `check` unelevated: `elevated: no`, iphlp available, snapshot supported, stream `InsufficientPrivileges`. Elevated: `elevated: yes`.
- `snapshot` **unelevated returns the FULL OWNER_PID table** (System pid=4 + foreign PIDs present) —
  NOT the "own-process subset" that `specs/snapshot/spec.md`, `proposal.md`, ADR-0018, and
  `docs/building.md §7` currently claim. Foreign/unopenable processes are `completeness:1` (AccessDenied),
  TIME_WAIT rows pid=0 `completeness:2` (ProcessExited).
- `snapshot` elevated (post-`6106a4f`): attribution works — app PIDs get non-empty `exe_path`+`short_name`,
  non-zero quantised `start_time_ns`, `completeness:0`. System services stay AccessDenied (SS-2 "mark, never drop").
- `start_time_ns` is stable per PID (identity `(pid, start_time)` holds).

## Remaining work (NOT yet started — this is the queue for the new session)

### A. Behaviour-truth reconciliation (the live run falsified the "own-process subset" wording)
1. **ADR-0018 successor** — ARCHITECT (via architect run). The current ADR claims the unelevated
   set is "own-process". Live shows full table. Write a successor ADR (never rewrite 0018; mark it
   `superseded by NNNN`), record the verified table-class behaviour.
2. **delta-spec `openspec/changes/windows-v1/specs/snapshot/spec.md`** — ORCHESTRATOR (direct edit; a
   delta spec is the orchestrator's artifact). Fix the "without elevation = own-process connections" wording.
3. **`proposal.md` Decision 11** — ORCHESTRATOR (direct). Same correction if it repeats the claim.

### B. Docs + lessons
4. **`docs/building.md` §7** (lines ~214-216) — IMPLEMENTER-LITE. Same stale wording + the now-stale
   task-4.2 tick reference.
5. **`docs/history/lessons-learned.md`** — ORCHESTRATOR (direct). Record this cycle's findings:
   (a) the lane errors (see "Lane rules" below) and their root cause (delegation skill not reloaded);
   (b) the live-vs-doc "own-process subset" falsification; (c) dual-stack question still open.

### C. Stale code comments (mechanical, cosmetic)
6. **IMPLEMENTER-LITE**: `src/windows10/iphlp_transport.cpp:21-25`, `windows10_probe.hpp:33-36`,
   `windows10_backend.cpp:64`, `iphlp_transport.hpp:68-69`, `iphlp_parse.hpp:89` — comments still say
   "provisional until 4.3". Align to the now-verified facts.

### D. Task bookkeeping
7. **tasks 2.1–2.3** are UNTICKED while the slice table says "ticked by slice 3 green". Decide (with
   the owner) and tick via a run lead if the evidence (slice-3 CI green) justifies it. Tick marks are
   the run lead's, not the orchestrator's.

### E. Open questions / not-yet-decided
8. **Dual-stack** — still OPEN. The 4.3 live output had no dedicated dual-stack observation; do not
   mark it settled. Needs a targeted live check (dual listener on `::` + snapshot) if the owner wants it closed.
9. **Slice 5 — release v0.2.0** (task 5.1): Windows `synsight-cli.exe` + `synsight.lib` packaged,
   `release` role. Not started; needs the owner's go-ahead.

## Lane rules (the binding "who does what" — read the skill, do not re-derive from memory)

- Load **`claude-code-delegation`** skill FIRST (it was pruned mid-session and the whole delegation
  governance lives there). It is the authority for everything below.
- **ADR / `design.md`** → architect only (via architect run, `--permission-mode acceptEdits`).
  Never the orchestrator, even a one-line edit — "the boundary is file membership, not edit size".
- **delta specs, `proposal.md`, `tasks.md` content, `SPEC.md`, `docs/history/`** → orchestrator (me/direct).
- **Code / build glue / CLI / product docs (`docs/building.md`) / mechanical comments** → `implementer`
  or `implementer-lite` (via run lead delegation), never the orchestrator.
- **Tick marks** in `tasks.md` → run lead, not orchestrator.
- **Diagnosis vs fix**: orchestrator localises a red run (symptom, not root cause); the run lead's
  `@qa`/`@implementer` diagnose and fix. A brief carries the symptom, never my diagnosis.
- **Briefs never restate project artifacts** (point at the file) and **never originate behaviour/structure**
  (write the owning artifact first, then point). Before quoting a claim as "design.md says X", grep it.
- **Run lead = coordinator only**, runs PRO; delegates roles as SYNCHRONOUS subagents
  (`run_in_background: false`); makes the checkpoint commit; never pushes. **Orchestrator verifies + pushes.**
- **Two-hands commits**: orchestrator artifacts (`SPEC.md`, `openspec/specs/`, `docs/adr/`, `docs/history/`)
  never mix with role-owned files in one commit; `.githooks/pre-commit` enforces it. The change's working
  dir (`openspec/changes/`) is the ROLE's side.
- The three lane errors from this session (do NOT repeat): (1) orchestrator root-caused the CI smoke bug
  instead of delegating; (2) a brief quoted a non-existent `design.md` "SeDebugPrivilege" claim (memory, not
  the artifact) — grep before quoting; (3) orchestrator proposed to hand-edit an ADR.

## Reminder for the owner

The durable process contract is `AGENTS.md` + the `claude-code-delegation` skill. The resume prompt for
the new session is short precisely because this file and that skill carry everything else.
