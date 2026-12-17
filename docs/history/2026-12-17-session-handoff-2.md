# Session handoff — 2026-12-17 (evening; windows-v2 mid-4.3)

> The pointer, not the source of truth: every count/SHA below is re-derivable
> from `git log`, the tree, and `openspec/changes/windows-v2/`.

## State at handoff

- Branch `main`, **clean**, synced with `origin/main`. HEAD = `81de05a`
  (CI allowlist fix; CI green on `50169307045`).
- `windows-v2` change: slices 1–3 and slice-4 phase 1 (CLI+docs) are done and
  pushed. Slice 4.3 (live) is IN FLIGHT and surfaced a MAJOR defect that
  forced an architecture change. See "What happened today".

## What happened today (the 4.3 live finding)

The live verification on the owner's Win10 22H2 machine (`delivered=0` on
real traffic) falsified the hand-coded ETW payload decoders. Root cause,
established by a manifest dump + a runtime TDH schema dump + raw-hex capture:

1. Task IDs are 10 (TCPIP) / 11 (UDPIP), not the 1000/1001 placeholders.
2. The opcode map was wrong (12=attempt, 15=accepted, 13=disconnect, 10/11/18=
   data, 14=retransmit, 17/49=failed; 42/43=UDP send/recv).
3. Payload layout varies BY EventId/opcode, and field order is PID@0 size@4
   (the code had it inverted) — not one fixed 28/52-byte shape.
4. Process decoder: PSN is version-dependent (Start Ver 3, Stop Ver 2, at
   offset 4), ImageName is UnicodeString on Start vs AnsiString on Stop.

**Resolution: the payload decoders move to TDH-schema-compiled plans**
(design.md Decision 3 rewritten, Decision 4 corrected). A Windows-only schema
compiler (`tdh_schema_compiler`) turns `TRACE_EVENT_INFO` into an
OS-independent `EventLayoutPlan` keyed `(ProviderGuid, EventId, Version,
Is64Bit)`; a pure C++20 parser executes it. Sole schema source is TDH at
runtime — never hand-transcribed offsets.

## Ground truth now committed (openspec/changes/windows-v2/reference/)

- `kernel-network-manifest.xml` — the provider manifest (field names/inType).
- `kernel-network-process-tdh-schema.txt` — runtime TDH dump of BOTH
  providers, every (EventId, Version), with InType/OutType per field.
- `raw-hex-fixtures.txt` — raw UserData hex from a live capture (Kernel-
  Network v4 TCP Id 10/11/12/13/15/16/18/42/43 + Kernel-Process Start Ver 3,
  Stop Ver 2, thread/image/priority events). These are the Linux parser
  fixtures.

## Tasks.md tick state (9 ticked, 6 open)

Ticked: 1.2, 2.1, 2.2, 2.3, 3.2, 3.3, 3.4, 4.1, 4.2.
Open: **1.1** (tick WITHDRAWN — network decoder falsified, rebuild on TDH
plans), **1.3** (tick WITHDRAWN — process decoder falsified), **3.1**
(compile proven; lifecycle smoke = the re-run live after the rewrite), **4.3**
(in flight), **4.4** (residual), **5.1** (release).

## Next step — the implementer run (split already agreed with owner)

Rewrite the decoders + transport on TDH plans. Split:
- run lead (pro, coordinator) → delegates @implementer (flash) synchronously:
  `tdh_schema_compiler` (Windows-only), `payload_parser` (pure C++20),
  `etw_transport` rekeyed to (EventId, Version, Is64Bit) with Task 10/11,
  delete falsified `etw_parse.*`/`etw_process_parse.*`, new Linux tests on the
  (plan, raw UserData) fixtures → then @qa (flash) synchronously runs
  scripts/verify.sh.
- run lead makes the checkpoint commit; the orchestrator pushes.
- MSVC boundary: `tdh_schema_compiler` compiles only on Windows CI
  ("written, unverified"); the pure `payload_parser` IS locally verifiable
  against the committed fixtures — this is the first fix whose core is NOT
  written blind.
- Re-tick 1.1 + 1.3 only with green verify.sh evidence; leave MSVC-half to the
  orchestrator's CI tick after push.

## Findings that lived only in this conversation — now all closed

1. **Reconnect (Id=16) observed once — CLOSED.** The raw-hex capture caught a
   real `Kernel-Network Id=16` event; the architect decoded the bytes to
   `10.9.9.3:13929 → 93.184.216.34:443` (real outbound HTTPS, NOT loopback —
   a misattribution in the first handoff was corrected). design.md + tasks.md
   4.4 now say "observed once; frequency/trigger unmeasured; unconsumed".
2. **CI red on "Scan for secrets" — CLOSED.** The scanner false-positived on
   long CamelCase ETW manifest symbols in `reference/kernel-network-manifest.xml`.
   Fixed by allowlisting `openspec/changes/windows-v2/reference/` in
   `scripts/check-secrets.sh` (both scan modes, negative control proved the
   detector still catches real keys). CI green on `50169307045`.
3. **Flash experiment observations (interim).** No rework cycle traceable to a
   wrong invariant in flash-authored code — every failure this session was a
   plan/design defect (unpinned offsets/opcodes), not a flash lane error. Two
   MSVC breakages were caught by gates (QA before commit, CI after push). Full
   evaluation still pending the reviewer gate + the owner's DeepSeek portal
   number; append to `docs/history/lessons-learned.md` then.
4. **em-dash mojibake.** `src/cli.cpp` stream-refusal string renders `тАФ` on
   the Windows ANSI console (em-dash in the user-facing string). Cosmetic;
   fix via implementer (role-owned code), ASCII-only.
5. **Diagnostic dumpers** (`etw_dump.cpp`, `etw_hexdump.cpp`) live in the
   orchestrator's scratch dir, not the repo. They are diagnostic tooling, not
   project code; if worth keeping, commit them under reference/.

## Reminder for the owner

The durable contract is `AGENTS.md` + the `claude-code-delegation` skill. Load
the skill FIRST (it is the authority). The pre-launch split is stated before
every launch and waits for a "go" — that owner rule overrides the skill's
auto-launch default and is still in force.
