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
different lead brief. The owner chose **"lead = coordinator only"** at the
2026-12-15 retro. Status: **resolved.** The measurable consequence for the forecast is that
implementer-lite work is being billed on the pro lane, not flash.

The whole-project dollar figure, from the DeepSeek Platform portal (the
authoritative billing source): **$18.52 total** ($13.95 + $4.57, 2026-12-14 and
2026-12-15). An earlier figure here — $142.97, summed from Claude Code's
`modelUsage.costUSD` — was withdrawn as wrong by ~8×: Claude Code prices
DeepSeek-route models with `costBasis: "unknown"`, so its per-run `costUSD`
uses the wrong rate table. The lane *shape* is a transcript fact regardless of
dollars: flash materialised almost exclusively as the `qa` subagent (plus one
`release`); implementation work ran on pro, because the lead did the
`implementer-lite` volume itself instead of delegating it to the flash lane.
The owner flagged this as the concern that matters ("99% of the work was done
by Pro"). Status: **resolved.** The dollar magnitude is in
`docs/economics/usage_actuals.md`, the shape here.

The exact subagent invocation count, from every Claude Code transcript's
`Agent`/`Task` tool-use (`subagent_type`): **qa 11, implementer 4, architect 2,
implementer-lite 1, release 1, reviewer 1 — 20 total.** This is the same fact
as the paragraph above, now precise: `qa` dominates as designed; the three
one-shot gates (architect/reviewer/release) each fired once; `implementer` ran
four times (the core/backend slices); and `implementer-lite` ran once — the
whole CLI/test/bench/docs volume went through the lead's pro lane instead.

Resolution (2026-12-15): the owner chose **"lead = coordinator only"** — the
run lead writes no implementation; every slice is delegated to its owning role
(`implementer` pro, `implementer-lite` flash), which removes the "implement it
directly" escape that routed lite work to the pro lane. The rule is in
`AGENTS.md` (Roles + Rules) and `docs/process.md`.

### 2026-12-14 — The vendored C++ style skill never actually loaded

ADR-0014 vendored the MIT `cpp-coding-standards` skill (a 22 KB digest of the
C++ Core Guidelines) as the "single written standard" for C++. The premise was
that both agents load it through the `.hermes/skills` symlink. It did not hold:
Claude Code injects only the skill's *description* into each run's system
prompt; the full text loads only when the agent itself calls the `Skill` tool.
Audited across the whole `poc-v1` run history, the `Skill` tool was invoked with
`cpp-coding-standards` exactly once — and in a run killed before it did any
work. Meanwhile the conventions the skill was meant to carry (naming, headers,
error boundary) were already enforced mechanically by the root `.clang-tidy`
and stated in the `AGENTS.md` "C++ style" section every run reads first.

The owner audited this ("Используется ли cpp скилл при написании кода?") and
decided to remove the skill rather than force runs to load it: the skill was
passive reference material, not an operative standard. Removed in ADR-0017
(successor to ADR-0014): the standard is now `AGENTS.md` + `.clang-tidy` alone.
Status: **resolved** — skill, symlink, PROVENANCE and the NOTICE entry removed;
ADR-0014 superseded by ADR-0017. Lesson: a "standard" artifact that no run
actually reads is documentation theatre — verify a gate is exercised (grep the
transcripts) before trusting it, the same check that caught the implementer-lite
lane never materialising.

### 2026-12-14 — `.clang-tidy` was also claimed but never wired into the gate

Removing the skill surfaced the same defect one level down: `.clang-tidy` (the
root config that carries the naming rules) is described in `AGENTS.md` and
`docs/process.md` as enforcing the naming "mechanically" — but nothing runs it.
It is invoked by neither `scripts/verify.sh`, nor `CMakeLists.txt` (no
`CMAKE_CXX_CLANG_TIDY`), nor any CI workflow. Grepping the run transcripts shows
clang-tidy was run by hand 40 times across 8 transcripts, concentrated in slices
1–2 where the naming conventions were introduced, then it quietly stopped —
exactly the drift pattern of a check that is not part of "green".

The claim and the reality diverged: "enforces mechanically" means "a manual
lint the agent ran until it got bored", and a naming regression after slice 2
would ship green. The owner asked about the skill's neighbour ("clang-tidy
остался?") and this fell out. Fix: wired clang-tidy into `scripts/verify.sh`,
and narrowed `.clang-tidy`'s `Checks:` line from the broad
`-*,cppcoreguidelines-*,modernize-*,bugprone-*,performance-*,…` to
`-*,readability-identifier-naming` — the broad line was pulling 438 diagnostics
(262× `modernize-use-trailing-return-type` alone) that no ADR adopted, and
"naming" is what the docs actually claim is enforced. The gate now runs the
naming rules on every `verify.sh` and fails on a violation. Status: **resolved.**
Lesson: the skill and `.clang-tidy` are two instances of one class — a standard
that lives as a file but is not part of the definition of green. When a
convention "is enforced mechanically", the mechanism must be in the gate, not in
the prose.

### 2026-12-15 — The owner keeps catching the orchestrator on role boundaries

Three times in one session the owner caught the orchestrator doing the wrong
thing against the role contract, each of which the contract already prohibited:
(1) it proposed writing the CI workflow itself before the owner reminded it
that the run lead decides how work is delegated — the orchestrator must not
assign a role directly; (2) it misstated a release figure; (3) it kept
re-checking state the owner had already corrected. The owner asked "how do I
stop having to catch you — can we install hooks or guardrails?" and then chose
to record it here instead of deciding a mechanism now.

The underlying problem is not that the rules are missing — they are in
`AGENTS.md` and the delegation skill — but that the orchestrator does not
consistently apply them in the moment, and nothing structural *forces* it to.
Candidates for a future mechanism, left undecided at the owner's direction:
- a pre-launch checklist the orchestrator must state before every run (roles,
  lane, who commits, who pushes), so a mis-assignment is visible before tokens
  are spent;
- a git hook or `scripts/` guard that refuses a commit when the orchestrator's
  own artifacts (SPEC.md, docs/history/, tasks.md) are staged together with
  role-owned files in the same commit — mechanically separating the two hands;
- a per-run "state the split" line the orchestrator posts before launching
  (run lead / @qa / orchestrator), so the owner can correct it cheaply.

Status: **resolved (2026-12-15).** The owner chose A + B: the **pre-launch
split** (before — the orchestrator states the run lead, roles-with-lanes, who
commits, who pushes, before a run spends tokens) and the **two-hands commit
hook** (after — `.githooks/pre-commit` refuses a commit staging orchestrator
artifacts `SPEC.md`/`openspec/`/`docs/adr/`/`docs/history/` together with
role-owned files, `--no-verify` with a stated reason as the escape). Candidate C
("state the split") was rejected as a separate mechanism and folded into the
pre-launch split. The hook is mechanical and fires at commit time; the split
catches the non-file slips (a misstated figure, a re-checked state) that no
hook can see. The recurring cost is the owner's attention: the same correction,
re-derived in conversation, instead of caught by a standing rule. Lesson: a
rule that exists only in prose and is applied only "when remembered" is the
same documentation-theatre defect as the skill and clang-tidy — it needs a
mechanism that fires before the mistake, not after.

### 2026-12-15 — Commit ownership surfaced three unresolved findings

The guardrails work (2026-12-15, above) fixed the *boundary* but left commit
ownership as prose, and today's first `windows-v1` slice exposed the gap three
ways. Each is a finding to think through separately; none is a bug to fix right
now.

1. **The static contract contradicted itself.** `AGENTS.md` still carried the
   pre-retro rule "Leave the working tree dirty… Do not commit unless the task
   file says the run lead owns the commit" *next to* the retro decision "the run
   lead makes the checkpoint commit". The orchestrator wrote a brief from the
   stale line ("Do NOT commit"), which the owner caught. The contradiction was
   removed the same session (the rule now reads: run lead commits and never
   pushes; the orchestrator verifies and pushes, and commits only when a run
   dies before its checkpoint). Lesson: a decision recorded in two places
   drifts — the retro resolution must replace the old wording in the same file,
   not sit beside it.
2. **git identity cannot distinguish the two hands.** Every commit in history has
   `author == committer` (all `BlaineZeMono <igodunov75@gmail.com>`), because
   both the orchestrator and the run lead run under one host user. So "who made
   this commit" is not recoverable from git, and the pre-launch split + the
   two-hands hook still leave *who owns the commit* as a prose assertion, not a
   checkable fact. A deterministic control mechanism — distinct committer
   identity per hand, or a staging/commit guard — is the open item; no mechanism
   chosen. Status: open; tracked in the todo list, not acted on.
3. **Direct top-level `@architect` runs have no run lead, so the commit is the
   orchestrator's.** A top-level role launch (docs-only, `acceptEdits`) bypasses
   the run lead entirely, so "the lead commits" cannot apply — there is no lead.
   It happens to stay consistent with the two-hands rule because the architect's
   files (`docs/adr/`, the change's `design.md`) live in the orchestrator's own
   commit-hand, but that is a coincidence of file membership, not a stated rule.
   The split is: `@architect` as a subagent inside a slice → the run lead
   commits; `@architect` launched top-level → the orchestrator commits. Status:
   recorded, not yet written into the contract.

### 2026-12-15 — Delegation skill pruned mid-session and not reloaded: three lane errors in one session

The `claude-code-delegation` skill is the authority for the role/lane/commit
split. Mid-session it was pruned out of context and the orchestrator did not
reload it, then re-derived the governance from memory and violated it three
times in one session: (1) root-caused the CI smoke bug itself instead of
delegating the diagnosis to a run; (2) quoted a non-existent `design.md`
"SeDebugPrivilege" claim into a brief (memory, not the artifact — the claim
is not in `design.md`); (3) proposed to hand-edit an ADR, which `AGENTS.md`
prohibits (only the status line is editable, and only by the architect role).
The rules were never missing — they are in `AGENTS.md` + the skill — the
failure was acting on a degraded memory of them after the skill was pruned.
Status: **resolved** — the `2026-12-16-session-handoff.md` makes loading the
skill the first instruction of the new session, and it was loaded before any
launch. Lesson: the delegation governance lives in the skill, not in the
orchestrator's memory; when the skill is pruned, the only correct move is to
reload it before any run, not to reconstruct it.

### 2026-12-15 — Live evidence falsified the "own-process subset" prediction (live-vs-doc drift)

ADR-0018, the snapshot delta spec and `proposal.md` all stated that an
unelevated Windows snapshot sees "the own-process subset" of the connection
table. Task 4.3 (live verification on the owner's Windows machines)
falsified this: the OWNER_PID table classes return the FULL table at both
elevation levels, and the unelevated-vs-elevated difference is attribution
only. The code was already correct (one unconditional table-class constant);
only the documents were wrong. Resolved in ADR-0020 (successor to ADR-0018's
privilege-model wording), the corrected delta spec + `proposal.md`, and the
aligned `docs/building.md` §7 and `src/windows10/` comments. Lesson: a
documented behaviour prediction that no live run has exercised is a
hypothesis, not a fact; the first live check settles it, and the correction
must reach every document that quoted the prediction (ADR, delta spec,
proposal, build docs, code comments), not just the ADR.

### 2026-12-15 — Dual-stack dedup open question (settled 2026-12-16)

Whether a dual-stack socket appears in both the IPv4 and IPv6 OWNER_PID
tables (double-reporting a connection) was left open after task 4.3, which
had no dedicated dual-stack observation. Settled 2026-12-16 by a dedicated
live test on the owner's Windows machine (dual-mode `TcpListener` on
`[::]:45678` + IPv4 client to `127.0.0.1:45678`): the established connection
appeared in its native IPv4 family only — no IPv4-mapped `::ffff:127.0.0.1`
duplicate in the IPv6 table — and the `0.0.0.0:45678` / `:::45678` Listen
pair is legitimate (the API cannot distinguish one dual-stack socket from two
separate binds), so a dedup rule would collapse a real two-socket bind into
one. Status: **resolved — no dedup rule needed**; recorded in `design.md`
(Risks + Open Questions). Lesson: an open question that a live check can
settle cheaply is worth settling before release, rather than carrying the
"known limitation" into the release notes — the one command here answered it
in the favourable direction and left the code untouched.

### 2026-12-16 — windows-v1 archive gate: four doc findings, none blocking

The slice-4 reviewer gate (read-only, before archive) found no red test and
no spec-implementation mismatch — gate pass. Four documentation-level
findings, dispositioned:

1. **ADR-0020 still listed dual-stack dedup as "open"** after the change
   settled it (no rule needed). Disposition: **accepted as history** — an
   ADR's "Open:" flag is a point-in-time record; the settlement lives in
   `design.md` and the dual-stack lesson above. An ADR is never rewritten to
   a new meaning (AGENTS.md), so no edit.
2. **`superseded by NNNN` overstates partial supersession** (ADR-0018 is
   superseded only for its privilege-model wording; the rest stands, and
   `design.md` still relies on its toolchain/naming/min-version). Disposition:
   **accepted** — inherent to the mandated status-line format; the nuance is
   recorded in ADR-0020's Consequences ("superseded only for this
   privilege-model wording"), the only place AGENTS.md permits it.
3. **`§6.2` cross-references** in the delta snapshot spec, `proposal.md` and
   `design.md` point at a SPEC.md section that no longer exists (the
   graceful-degradation promise now lives in SPEC.md §7 "Privilege model").
   Disposition: **fixed in the delta spec + proposal** (orchestrator
   artifacts, before archive — they are promoted into the live spec);
   `design.md:41` and ADR-0010's `§6.2` left as historical (frozen/archived
   records, never rewritten).
4. **Stale decision-number comments** — `src/windows10/windows10_backend.hpp:44`
   cites "design.md Decision 12" and `windows10_backend.cpp:97` cites
   "Decision 9"; design.md has Decisions 1–7 only. The observability wiring is
   actually ADR-0015; the "core classifies" note needs no decision number.
   Disposition: **deferred** — two cosmetic comment strings in role-owned
   files being frozen into the archive; a fix run for two cross-reference
   typos is disproportionate at archive time, and the correct references are
   recorded here so a future touch-up can apply them.

### 2026-12-17 — implementer lane switched pro→flash (owner experiment, full switch)

The `implementer` role (the platform-invariant code: `bpf/`, `src/linux/`,
`src/core/`) was moved from the pro lane (`deepseek-v4-pro`) to the flash lane
(`deepseek-flash` / DeepSeek V4.1-Flash) by owner decision — a **full switch**,
not per-slice, to test how the newly improved V4.1-Flash handles implementation
work. The `reviewer` gate stays pro and read-only, so it remains the independent
check no matter which lane wrote the code; the run lead also stays pro (the
lane applies to the subagents it spawns, never to the lead — delegation skill).

Changed in four places at once, the drift lesson applied: a lane fact recorded
in several files must change in the same commit. `.claude/agents/implementer.md`
frontmatter `model: opus → haiku`; the role table in `AGENTS.md` and
`docs/process.md` (`implementer | pro → flash`); the cost-control table in
`docs/agents/settings.md`. The `haiku → deepseek-flash` mapping in
`~/.claude/settings.json` was already correct and is unchanged.

Success criteria to evaluate after the next `implementer`-owning slice
(`windows-v2`): (1) no rework cycle traceable to a wrong invariant — the exact
failure this lane split existed to prevent, plausible-but-wrong code that
compiles and passes shallow tests; (2) `reviewer` findings comparable in rate
and severity to the pro lane; (3) measured per-slice cost from the DeepSeek
portal, not the local `modelUsage` estimate. Cheap to revert: one frontmatter
line plus the three table rows.

Status: **pending** — the result of this analysis is recorded here after the
first windows-v2 implementer slice.

### 2026-12-17 — Pushed unverified code with no receipt path for its CI result

The orchestrator pushed checkpoint `2ae2c9d` — the Windows-only TDH half
("written, unverified", so the CI job is its first compile) — and reported
"CI queued, will report on completion", but had set up no mechanism to
receive that completion. A background push emits no CI notification; no
`gh run watch` was started and no poll scheduled. CI ran ~2 minutes and went
red (one C2664 in the new `tdh_schema_compiler.cpp`), and the orchestrator
only learned of it when the owner asked "why is CI red". The owner caught
the failure first. Root cause: "I'll report when it finishes" is a promise,
not a mechanism — a pushed unverified commit needs an active receipt path
(background `gh run watch <id> --exit-status --interval 10` with
`notify=true`), not prose. The owner then gave the standing instruction to
record process findings like this in this file rather than leaving them in
chat. Status: **resolved** — the `gh run watch` receipt path was approved and
the rule is in the delegation skill; this entry is the first written under
the standing instruction.

### 2026-12-21 — windows-v2 archive gate: six findings, none blocking

The slice-4 reviewer gate (read-only, pro lane, before archive) found no red
test and no spec-implementation mismatch — gate pass. Six documentation /
coverage-level findings, dispositioned:

1. **Decision 6 containment measurement was never done** (`tasks.md` 4.3
   text requires "measure the tombstone W skew and the QPC containment
   delta", and `etw_process_cache.cpp:14-16` falsely claimed W was "replaced
   by the measured containment skew at slice 4"). Disposition: **resolved by
   measurement** — live-bridge run on Win10 22H2 (200 short-lived `curl.exe`,
   400/400 events attributed `completeness: 0`, zero unattributed) met
   Decision 6's gate (≥ 99.5% containment-join, zero false attribution) at
   100%; W = 15 s retained, `design.md` Decision 6 corrected by an architect
   run (no point-skew instrumented — no requirement depends on it), the false
   `.cpp` comment fixed, and the evidence recorded in `tasks.md` 4.3.
2. **Phantom design.md cross-refs** in new windows-v2 code ("Decision 12" ×3,
   unqualified "Decision 7" ×1, "Decision 6/7" ×1 — windows-v2's design.md has
   six decisions). Disposition: **fixed** (implementer run) — comments
   corrected; the `src/core/`/`src/linux/` "Decision 12"/"Decision 7" refs
   point at the archived poc-v1 design.md (which genuinely has those
   decisions) and were left alone.
3. **SPEC.md staleness** — SS-14 "Linux only… Windows represented by
   abstractions only" and the "Any Windows behaviour" non-goal contradicted
   the shipped Windows stream. Disposition: **fixed** (orchestrator) — SS-14
   rewritten to name the Windows backend, non-goal narrowed to "no
   Windows/Linux stream parity (no attempt phase, windows-v2 Decision 2)".
4. **Stale CI/CMake comments** — `ci.yml` release step still said "v0.2.0",
   CMakeLists "DEVIATION from task-3.4" no longer a deviation. Disposition:
   **fixed** (implementer run) — comments corrected.
5. **"Refused without starting a session" vs the mechanism** (StartTrace runs
   first, then EnableTraceEx2 fails and the hollow-session guard stops it).
   Disposition: **accepted** — design.md Decision 5 explicitly defines this
   interpretation ("no hollow session left running"); live evidence confirms
   the observable contract (exit 3, stderr diagnostic, no session residue).
6. **Parser truncation drops are uncounted** while design.md calls them "the
   same documented drop". Disposition: **accepted/deferred** — the kernel
   supplies `UserDataLength`, making the drop effectively unreachable; no
   counter added, recorded here.

The final control-pass reviewer (run after archive) found three pre-existing
cosmetic residuals, all **deferred** (the windows-v1 precedent: at archive
time a fix-run for cross-reference typos in role-owned files is
disproportionate — recorded here so a future touch-up can apply them):

- `src/windows10/etw_process_cache.hpp:29-31` — the sibling of the fixed
  `.cpp` comment still says W is "to be replaced by the measured skew at
  slice 4, Decision 4/6 — PROVISIONAL". The `.cpp` twin was fixed (finding
  1); the `.hpp` is left as-is, per the no-code-edit boundary the owner
  reaffirmed at push time.
- Unqualified "design.md Decision 7" refs in `clock_win32.cpp:8`,
  `iphlp_transport.cpp:8`, `iphlp_transport.hpp:12` (plus "Decision 5" in
  clock_win32) — correct pointers to windows-v1 §7 (Build) / §5 (clock), but
  left unqualified while `windows10_backend.{hpp,cpp}` carry the
  "windows-v1" qualifier.

### 2026-12-21 — "stream absence" diagnostic wording drift, deferred

The README/quickstart touch-up runs corrected the unelevated `monitor`/`sync`
diagnostic from "naming the stream absence" to "naming the elevation
requirement" (windows-v2 Decision 5: `InsufficientPrivileges — the event
stream is unavailable without an elevated (Administrator) token`). That
surface fix left the SAME stale phrase in seven places across four more files,
and the actual message names BOTH (unavailability *and* elevation), so the
tree now carries three variants of one phrase. All are wording-only — the
behaviour is correct everywhere (exit 3, `InsufficientPrivileges`, no session
left running). The owner chose to **defer** the cleanup (zero user benefit,
behaviour unchanged; a run touching the normative spec + code + CI for words
is disproportionate — same rationale as the cosmetic residuals above).
Recorded here so a future touch-up applies them in one pass:

- **Already accurate** (name both absence and elevation — no change needed):
  `src/cli/stream_refusal.hpp:11`, `tests/unit/test_windows10_probe.cpp:30`,
  `docs/building.md:250`.
- **Inaccurate** (name only "stream absence", dropping the elevation
  requirement that is Decision 5's point):
  `openspec/specs/cli/spec.md:46,58` (orchestrator artifact — normative),
  `docs/building.md:160`, `src/cli.cpp:1658` (CLI help text),
  `.github/workflows/ci.yml:176,211,344` (throw-message strings; the
  assertions at those lines only check `$stderr -notmatch 'stream'`, so this
  is wording, not an assertion mismatch).

The canonical wording for the eventual fix is the one the README/quickstart
now carry and the message itself uses: the diagnostic names the stream
unavailability *and* the elevation requirement.

### 2026-12-21 — "fable" lane anomaly: unmapped alias landed on flash, resolved

Cost-accounting surfaced 308 subagent calls whose transcript `message.model`
was `claude-fable-5-2` (not `deepseek-flash`) — one slice-3 implementer+qa
pair and one verification-only qa pass. Three facts, each verified from the
transcripts and a live API probe:

1. **The request really went out as `claude-fable-5-2`.** The `api-request`
   record shows `params.model = "claude-fable-5-2"`, and the run lead's `Agent`
   tool call carried an explicit `"model": "fable"`. The lead injected that
   alias on its own — the orchestrator's briefs never named a model.
2. **Why "fable" resolved to a real model name.** `~/.claude/settings.json`
   maps only `opus`/`sonnet`→pro and `haiku`+`CLAUDE_CODE_SUBAGENT_MODEL`→flash.
   `fable` is unmapped, so an explicit `model: fable` in a delegation overrides
   the role frontmatter's `haiku` (which is what fires the flash lane) and
   Claude Code resolves "fable" to its built-in `claude-fable-5-2`.
3. **Which model actually served it.** The endpoint is DeepSeek's
   Anthropic-format shim (`api.deepseek.com/anthropic`); the owner has no
   Anthropic subscription, so real fable could not have run. DeepSeek accepts
   the foreign name, echoes it back as `response_model`, and routes it to the
   **flash** lane — proven by a throughput fingerprint: `claude-fable-5-2`
   ≈ 223–258 tok/s, `deepseek-flash` ≈ 237 tok/s, `deepseek-v4-pro` ≈ 62 tok/s
   (same 800-token generation, ~4× gap). So the "fable" calls burned tokens at
   the flash lane, not pro; the cost impact is negligible (~$0.24 at flash
   rates, which is the correct pricing; earlier transcript sums overstated
   this because they counted duplicate assistant records — see the
   transcript-dedup lesson below).

Lesson: **an explicit `model:` in a delegation overrides the role frontmatter's
lane, and an unmapped alias silently defeats the haiku→flash mapping.** The
`message.model` field cannot be trusted to identify the served lane when the
name is foreign to the provider — a throughput fingerprint (or the billing
export) is the only ground truth. Two cheap fixes, not yet applied: map
`ANTHROPIC_DEFAULT_FABLE_MODEL`→`deepseek-flash` in `~/.claude/settings.json`
so even an explicit "fable" lands on the intended lane, and have the
orchestrator's briefs state the lane boundary explicitly ("the lead must not
inject a model alias"). Status: recorded; fixes deferred pending owner's call.

### 2026-12-24 — Claude Code transcripts duplicate every assistant record; dedup by `message.id` before summing usage

While reconciling transcript-level cost against the DeepSeek portal, the
transcript sum came out ~3× too high (run-lead alone "375M tokens" vs the
portal's full-period figure). Root cause: every assistant record in
`~/.claude/projects/**/*.jsonl` is written **2–3 times under the same
`message.id`** with different millisecond `timestamp` values (an identical
`input_tokens`/`cache_read_input_tokens`/`output_tokens` block repeated, the
timestamps advancing by ~0.2–0.6s). Deduplicating by `(message.id, timestamp)`
misses these; **dedup by `message.id` alone** collapses them correctly (7 111
raw records → 2 582 unique on the pro run-lead stream). The correct way to
sum: keep the first occurrence of each `message.id`, discard the rest.

Consequences of the over-count, now corrected:
- run-lead (pro) cost ≈ **$15.07**, not the earlier $45.37; whole Claude Code
  spend ≈ **$18.28**, not $56.96.
- The dashboard-vs-transcript "contradiction" (run-lead alone bigger than the
  whole portal) was an accounting bug, not a real mismatch. With the dedup the
  numbers reconcile to within ~7% of the portal (~$44.8 estimate vs $48.36
  billed), the residual explained by peak/off-peak pricing and Hermes's
  estimated (not actual) cost column.

Lesson: **never sum `usage` fields from Claude Code jsonl without deduping on
`message.id`.** `cache_read_input_tokens` is per-request (it grows
monotonically within a session only because the context grows), but the
duplicate records make any naive `sum()` triple-count. A "session too big to
be true" number is the tell.
