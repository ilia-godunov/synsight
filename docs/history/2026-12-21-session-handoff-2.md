# Session handoff — 2026-12-21 (session 2: windows-v2 + spike archived, CI green)

State as of this session's end. The durable source of truth is the repo, not
this file: re-derive every fact below from git/`openspec` before acting.

## Where the project stands

`windows-v2` and `windows-attribution-spike` are both **archived**. `main` is
clean at `51ab46e`; `origin/main` matches. CI green (run `50699051997`:
Linux `verify.sh` + Windows MSVC build + hermetic tests + all CLI smokes,
`conclusion: success`). `openspec/changes/` contains only `archive/`
(poc-v1, windows-v1, windows-attribution-spike, windows-v2).
`openspec validate --all` → 8 passed. `v0.3.0` pre-release published.

The previous session closed windows-v2 (15/15 tasks, v0.3.0); this session ran
the archive gate and the archival itself. The whole arc:

1. **Reviewer archive gate** (read-only, pro) → PASS, six doc/coverage
   findings. All dispositioned in `docs/history/lessons-learned.md`
   (2026-12-21 entry).
2. **Decision 6 measurement** (the one substantive finding): a live-bridge run
   on the owner's Win10 22H2 — 200 short-lived `curl.exe`, 400/400 events
   attributed `completeness: 0` (Complete), zero unattributed → 100%
   containment-join, zero false attribution. W = 15 s retained; an architect
   run corrected `design.md` Decision 6 (no point-skew instrumented). Evidence
   in the archived `tasks.md` 4.3.
3. **Implementer run** (comment/doc only): phantom `Decision 12` refs in new
   windows-v2 code, stale ci.yml/CMake comments, README support floor
   (`Windows 10 1809+ / Server 2019+ (build 17763)`), building.md
   attribution fix (snapshot items → windows-v1 4.3; live ETW → windows-v2
   4.3/4.4).
4. **Orchestrator direct** (its own artifacts): `SPEC.md` SS-14 no longer
   "Linux only" (Windows backend now exists), and `openspec/specs/tcp-events`
   attempt-phase qualified Linux-only (windows-v2 Decision 2, Variant A).
5. **Archival** ×2: windows-v2 promoted `cli` + `tcp-events` deltas into
   `openspec/specs/`; spike archived `skip_specs` with 5 unticked tasks left
   `[ ]` as the honest signal (its GO verdict was already consumed).
6. **CI fix**: `scripts/check-secrets.sh` allowlist moved from the fixed
   `openspec/changes/windows-v2/reference/` path to a `reference/` path
   component — archiving had moved the ETW manifest out from under the prefix,
   tripping 19 high-entropy false positives and failing CI.

## Deferred / open (no action this session)

- **`src/windows10` comment residuals — DEFERRED, no code edits.** The owner
  reaffirmed at push time: the orchestrator does not edit code. Left unfixed:
  `etw_process_cache.hpp:29-31` (the sibling of the fixed `.cpp` W-comment
  still says "replaced by the measured skew"); unqualified "design.md Decision
  7" in `clock_win32.cpp:8`, `iphlp_transport.cpp:8`, `iphlp_transport.hpp:12`.
  Recorded in `lessons-learned.md` 2026-12-21. A future touch-up run may fix
  them.
- **Spike's 5 unticked tasks** — archived as-is (Win11, `Performance Log
  Users` group, in-spike IPv6, QPC interval containment). Residuals were
  carried into windows-v2; the `[ ]` marks are the honest signal, not pending
  work.
- **Node.js 20 deprecation** annotation on CI (`actions/upload-artifact@v4`,
  `ilammy/msvc-dev-cmd@v1`) — non-blocking warning, not a failure. Future
  action if the actions stop working.
- **Variant B** (hybrid `Microsoft-Windows-TCPIP` for SYN_SENT + failed
  attempts) — **rejected 2026-12-21** (disproportionate work for unclear
  benefit); see `2026-12-21-variant-b-rejected.md`.

## Standing rules that matter for continuation

- Load the `claude-code-delegation` skill FIRST (governance authority); the
  `human-bridge-verification` skill drives Windows live checks.
- Pre-launch split before every run (lead / roles-with-lanes / who commits /
  who pushes), and WAIT for the owner's "go".
- **Orchestrator does NOT edit code** (reaffirmed this session). Role-owned
  files (code, build, product docs) change only via a run. Orchestrator's own
  artifacts: `SPEC.md`, `openspec/specs/`, `tasks.md`, `docs/history/`, and
  only an ADR's status line.
- Push is the orchestrator's; a push whose CI is the first signal needs an
  active receipt (`gh run watch <id> --exit-status --interval 10` background
  `notify=true`).
- Archive commit uses `git commit --no-verify` (spans the two-hands hook) with
  the reason in the message.

## Prompt for the new session

> Continue SynSight (`/home/dev/workspace/synsight`). First read
> `docs/history/2026-12-21-session-handoff-2.md`, then load the
> `claude-code-delegation` skill, then re-derive state from the repo (git
> log/status, `openspec/changes/`, `openspec validate --all`). `windows-v2`
> and `windows-attribution-spike` are archived, `v0.3.0` published, CI green
> at `51ab46e`. No work is in flight. Deferred items to review: (1)
> `src/windows10` comment residuals (deferred — no code edits by the
> orchestrator), (2) Node.js 20 deprecation annotation in CI, (3) Variant B.
> Confirm with me before launching any run, and state the split first.
