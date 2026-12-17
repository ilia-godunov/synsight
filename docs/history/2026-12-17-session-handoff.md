# Session handoff — 2026-12-17 (windows-v2 ready to build)

> The pointer, not the source of truth: every count/SHA below is re-derivable
> from `git log`, the tree, and `openspec/changes/windows-v2/`.

## State at handoff

- Branch `main`, **clean**, synced with `origin/main`. HEAD = `6025837`
  (`openspec(windows-v2): tasks — five slices, implementer on flash`).
- `windows-v2` change is **fully planned and valid**: proposal, delta specs
  (`cli`, `tcp-events`), design.md (architect), tasks.md — `openspec validate
  --changes windows-v2` green, 4/4 artifacts.
- `windows-attribution-spike` is **still active** (not archived): 2/7 tasks
  ticked (4.1, 5.1). Its findings (`reference/findings.md`, verdict GO) are the
  input windows-v2 was built on. The 5 unticked tasks are honest residual
  markers (IPv6, Win11, QPC interval, `Performance Log Users`, socket-outlives-
  process) that are **carried to windows-v2** slice 4, not lost. Leave it active
  as reference; archive after windows-v2 closes its residuals.

## What landed this session

- **Spike closed**: all four experiments PASS on Win10 22H2 (privilege floor,
  payload-PID on every lifecycle event, 500/500 short-lived Start+Stop with zero
  loss, bit-identical `(PID, CreateTime)` convergence). Verdict = outcome 1
  (windows-v2 GO). Findings + five corrections to the reference doc in
  `windows-attribution-spike/reference/findings.md`.
- **implementer lane switched pro→flash** (`3904dd2` + `1750723`), owner
  decision, full switch. Evaluation criteria recorded in
  `docs/history/lessons-learned.md` (status: pending — result appended after the
  first windows-v2 implementer slice).
- **windows-v2 planned** (`02d9e9f` proposal+specs+design, `6025837` tasks):
  five slices, `implementer` on flash for slices 1–3, `implementer-lite` flash
  for slice 4, `release` flash for slice 5. Reviewer gate (pro, read-only) at
  archive. Live verification is the human bridge.

## The lane rules still binding (from the delegation skill — do not re-derive)

- Load **`claude-code-delegation`** skill FIRST. It is the authority.
- **ADR / `design.md`** → architect only. **delta specs / proposal / tasks.md
  content / SPEC.md / docs/history/** → orchestrator (me). **Code / build glue /
  CLI / docs / mechanical edits** → run lead's delegated roles.
- **Run lead = coordinator only, runs pro**; delegates roles as SYNCHRONOUS
  subagents (`run_in_background: false`); makes the checkpoint commit; never
  pushes. **Orchestrator verifies + pushes.**
- **Tick marks** → run lead (with evidence), except a `[human confirmation]`
  item → orchestrator at acceptance.
- Briefs never restate artifacts (point at the file) and never originate
  behaviour. Before quoting a claim as "design.md says X", grep it.
- **NEW this session — owner rule: request the owner's explicit confirmation
  before every launch.** State the split (run lead / roles-with-lanes / who
  commits / who pushes) AND wait for a "go"; do not auto-proceed. This
  overrides the skill's default "launch without asking inside an agreed goal".

## The queue for the new session

1. **Slice 1 — decoders + clock** (`tasks.md` 1.1–1.3), lane `implementer`
   (flash — the owner's lane experiment). Pure payload decoders, QPC→
   `QueryInterruptTime` conversion, process-event decoder, all fixture-tested on
   Linux. This is the low-risk first polygon for the flash experiment.
2. Slice 2 — state machine + process cache (2.1–2.3), implementer flash.
3. Slice 3 — ETW consumer + backend (3.1–3.4), implementer flash, MSVC+CI.
4. Slice 4 — CLI + live (4.1–4.4), implementer-lite flash, reviewer gate.
5. Slice 5 — release v0.3.0 (5.1), release flash.

After slice 1: evaluate the flash experiment against the criteria in
`lessons-learned.md` (no rework cycle from a wrong invariant; reviewer findings
comparable to pro; measured per-slice cost from the DeepSeek portal), and
append the result there — do not leave it pending.

## Reminder for the owner

The durable process contract is `AGENTS.md` + the `claude-code-delegation`
skill. The resume prompt is short because this file and that skill carry
everything else.
