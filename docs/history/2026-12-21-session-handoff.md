# Session handoff — 2026-12-21 (windows-v2 closed, ready to archive)

State as of this session's end. The durable source of truth is the repo, not
this file: re-derive every fact below from git/the task files before acting.

## Where the project stands

`windows-v2` (the Windows ETW event stream backend) is **fully closed**:
0 open ticks, 15 ticked, `v0.3.0` pre-release published. `main` is clean at
`bf413b3`; `origin/main` matches. CI green (both Linux verify.sh and Windows
MSVC jobs).

The whole change's arc this session was a live-capture falsification and its
recovery under **Variant A**:

1. Live `logman` capture falsified design.md Decision 2 ("attempt-annotated
   outbound"): opcode 12/28 is the client-side **Established** signal (fires
   post-handshake, not SYN_SENT — its TDH template carries `sndwinscale`),
   opcode 15/31 fires only on the accepting side, opcode 16 (Reconnect) is
   SYN-retransmit and common (87× in ~40 s), not "observed once".
2. Independent expert review confirmed and sharpened it; the owner chose
   **Variant A** (stay on `Kernel-Network` alone): 12/28→Established,
   13/29→Close, 15/31 consumed (accept-side only), 16 consumed, 10/11/14/18
   consumed. Limitations accepted and recorded in design.md Decision 2:
   no SYN_SENT phase, failed attempts unobservable, partial Linux symmetry.
   Variant B (hybrid with `Microsoft-Windows-TCPIP` for true SYN_SENT + failed
   attempts) is **deferred** by the owner.
3. Architect rewrote design.md Decision 2 + the opcode map + added the
   "Variant A — limitations" subsection; ticks 1.1/2.1 were withdrawn then
   re-earned after the implementer rewrote the decoder/state-machine/transport.
4. Live re-verify on the owner's Win10 22H2 machine (human bridge) confirmed:
   12→Established (15/80 events, zero Attempt), IPv6 decode correct (link-local
   fe80::, zero v4-mapped-v6), socket-outlives-process (curl killed mid-run →
   its close still delivered, attributed Complete), Kernel-Process semantics
   (Start Ver3 Unicode full path + variable SID, Stop Ver2 Ansi short name;
   consumed templates carry zero InType=16 pointer fields). Tasks 4.3/4.4 ticked
   with owner-confirmed evidence.
5. Release `v0.3.0` published (pre-release, assets `synsight-cli.exe` +
   `synsight.lib`), docs updated (quickstart.md gained "Scenario 3 — Windows").

## Remaining open items (the queue for the next session)

1. **Two small doc edits (report from the architect, NOT yet applied):**
   - `README.md:11` — `Windows 10 (version 1809+)` → `Windows 10 1809+ /
     Server 2019+ (build 17763)` (align the floor with ADR-0018/building.md).
   - `docs/building.md` ~217-221 — `task 4.3 of windows-v2` → `tasks 4.3/4.4
     of windows-v2`; and (architect's additional finding) the same sentence
     misattributes the snapshot items (IP Helper table contents, unelevated
     table-class, OpenProcess attribution) to windows-v2 — they were verified
     in **windows-v1** task 4.3; only "live ETW event content" is windows-v2.
     These are implementer-owned product docs → delegate to `@implementer`
     (a small docs-only run), or apply via run per the artifact-ownership rule.
2. **Archive `windows-v2`** via OpenSpec (it is fully closed and ready). The
   specs carry forward; the tasks/design/proposal go to the archive.
3. **Loose end to confirm:** `openspec/changes/windows-attribution-spike/`
   is still in `changes/` (its proposal/design text says "archived 2026-12-17"
   but it was never moved into `archive/`). Decide whether to archive it too.
4. **ADR staleness — RESOLVED, no action.** The architect ruled that
   ADR-0018's "own-process subset / full set" and "no stream path on this host"
   body lines are already correctly handled (status line `superseded by 0020`
   + ADR-0020's "superseded only for this privilege-model wording" + design.md
   Decision 5). ADR bodies are point-in-time records; do NOT edit them, do NOT
   add a successor ADR for the stream framing (owner already declined via the
   Non-goals "No new ADR" line).
5. **Deferred (owner decision): Variant B** — hybrid `Microsoft-Windows-TCPIP`
   for SYN_SENT + failed attempts. If ever revisited, needs EventId/keyword
   verification on Win10+11 via `TdhEnumerateManifestProviderEvents`,
   TDH schema cache, and `EVENT_FILTER_TYPE_EVENT_ID` (never `~0` keywords).

## Standing rules that matter for continuation

- Load the `claude-code-delegation` skill FIRST (it is the governance
  authority). The `human-bridge-verification` skill drives Windows live checks.
- Pre-launch split before every run: state run lead / roles-with-lanes / who
  commits / who pushes, and WAIT for the owner's "go" — never auto-launch.
- Run lead (pro) coordinates and commits (checkpoint with evidence); the
  orchestrator pushes and, for release/publish tasks, tags + creates the GitHub
  release + ticks the task. `[human confirmation]` and release/publish ticks are
  the orchestrator's, with the owner's confirmation / the published artifact as
  evidence.
- Architect edits only `docs/adr/` + the change's `design.md` (and only an ADR's
  status line, never its body). The orchestrator's own artifacts are `SPEC.md`,
  the delta specs, `tasks.md`, `docs/history/` — edits there are direct.
- ADR bodies are immutable point-in-time records; supersede via a successor +
  status line, never rewrite.
- Push carries unverified platform code only when the CI job is its first
  compile — and a push whose CI is the first signal needs an active receipt
  path: `gh run watch <id> --exit-status --interval 10` in the background with
  `notify=true`. Never rely on a prose "I'll report when it finishes".
- Windows live checks: commands write to a file by default (`> out.txt`), never
  paste walls of output; the owner's binary lives at
  `C:\Documents and Settings\Polzun\Desktop\synsight\`; kernel-provider
  captures need an elevated shell and a `logman query` Provider-block
  confirmation before generating traffic (hollow-session trap).

## Prompt for the new session

> Continue SynSight (`/home/dev/workspace/synsight`). First read
> `docs/history/2026-12-21-session-handoff.md`, then load the
> `claude-code-delegation` skill, then re-derive state from the repo
> (git log/status, `openspec/changes/windows-v2/tasks.md`). `windows-v2` is
> fully closed and `v0.3.0` published. The remaining queue: (1) two small doc
> edits in README.md + docs/building.md (architect's report is in the handoff),
> (2) archive `windows-v2` via OpenSpec, (3) confirm/archive the
> `windows-attribution-spike` loose end. Confirm with me before launching any
> run, and state the split first.
