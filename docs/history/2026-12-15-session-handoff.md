# Session handoff — 2026-12-15 (Windows planning, at session close)

State of the project at the end of the session that finished `poc-v1` end to
end and started planning the Windows backend. Read this first in a fresh
orchestrator session, then `AGENTS.md`, then `docs/history/README.md` (the
timeline) and `docs/history/lessons-learned.md`.

## Where the project stands

Repository `/home/dev/workspace/synsight`, branch `main`, remote
`git@github.com:ilia-godunov/synsight.git`, **public**, clean tree, HEAD
`34708a7`.

- `poc-v1` is **archived**: 8 capability specs live in `openspec/specs/`, the
  change in `openspec/changes/archive/2026-12-14-poc-v1/`.
- **CI is live** (`.github/workflows/ci.yml`): push/PR to `main` runs
  `scripts/verify.sh` on `ubuntu-24.04` — build + clang-tidy naming gate + bpf
  smoke + hermetic ctest + openspec — plus a `check-secrets.sh` step. Green.
  Privileged e2e is excluded by design (ADR-0005: runners can't grant file
  capabilities).
- **Three pre-releases**: `v0.1.0`, `v0.1.1` (tracepoint-check fix), `v0.1.2`
  (`exe=` full path in human output). All carry `synsight-cli`,
  `libsynsight.a`, a tarball. The release shortcut `releases/latest/download/…`
  does NOT work (all pre-release) — pin the tag.
- The library/CLI work and both live scenarios (discovery + monitoring) were
  verified on the owner's VPS `gtr-pro` (user `polzun`) as an end user.

## Decisions locked this session (do not re-litigate)

- `openspec` is **optional** in the build/test path; `verify.sh` skips spec
  validation when absent. A fresh clone builds and runs the CLI with no openspec.
- The vendored `cpp-coding-standards` skill was **removed** (ADR-0017 supersedes
  ADR-0014) — it never actually loaded. The C++ standard is now `AGENTS.md`
  "C++ style" + root `.clang-tidy` (naming-only: `-*,readability-identifier-naming`),
  wired into `verify.sh` and CI.
- Economics actuals are **$18.52** ($13.95 + $4.57) from the DeepSeek Platform
  portal — authoritative. Claude Code's local `modelUsage.costUSD` overstates
  ~8× (it prices DeepSeek models at `costBasis: "unknown"`); use the portal for
  dollars, local accounting for shape only. Files: `docs/economics/usage_forecast.md`
  + `usage_actuals.md`.
- Subagent invocation count (from transcripts): qa 11, implementer 4, architect 2,
  implementer-lite 1, release 1, reviewer 1. `qa` always ran on deepseek-flash;
  `implementer`/`architect`/`reviewer` on pro.

## Open items for the owner (do not act unilaterally)

1. **Retro decisions** (a cron reminder fires 2026-12-15 13:00; deliver=origin):
   - `implementer-lite` lane rule (flash almost never materialised as a subagent;
     measured shape + the portal dollar figure are in lessons-learned).
   - Parked QA gaps: SIGINT path, human-mode monitor/sync, sync-disagreement.
   - `src/linux/bpf_stream.cpp:213` — `write()` return ignored (`-Wunused-result`,
     Release-only warning).
2. **Role-boundary guardrails** — the owner repeatedly caught the orchestrator
   re-violating the role contract. Candidates recorded in lessons-learned (pre-launch
   checklist / staging guard / per-run "state the split"); no mechanism decided.
3. **Windows backend** — the likely next change (see below).

## The Windows backend (next change, being planned)

The seam (`PlatformBackend`: `take_snapshot` / `start_stream` / `stop_stream` /
`set_diagnostics_context`) is already there; core is platform-free; ADR-0012
states the reopen trigger — "a Windows environment that can run privileged e2e
tests" — which the owner now has. The plan, agreed in discussion (not yet written
as an OpenSpec change):

- **Form:** a new change `windows-v1` (proposal → delta specs → design → tasks →
  slices → gates), snapshot first, ETW stream second (stream needs a spike for
  attribution before code).
- **Windows mechanisms:** snapshot = IP Helper API (`GetExtendedTcpTable`/
  `GetExtendedUdpTable` with `TCP_TABLE_OWNER_PID_ALL` — pid is in the table, so
  no inode→pid walk; path via `OpenProcess` + `QueryFullProcessImageNameW`);
  stream = ETW (`Microsoft-Windows-Kernel-Network` / `Microsoft-Windows-TCPIP`).
- **Testing strategy for the owner's NAT-isolated Windows machines:**
  - parser/transport split: Windows parsers as pure functions, unit-tested on
    **Linux CI** against byte fixtures (as we did for netlink/proc);
  - Windows build + smoke on **GitHub Actions `windows-latest`** (MSVC) — reachable
    via `gh`, no inbound access needed;
  - privileged/live on the owner's machines as a **human bridge** (agent gives
    commands, owner pastes output) — same pattern as the VPS session.
- **Decisions still open:** snapshot-first scope; MSVC vs clang-cl; min Windows
  version (10 1809+/Server 2019+); netns identity on Windows (likely zeros, ADR-0009).
- **Known blocker on the owner's work laptop:** Claude Code + DeepSeek auth fails
  (settings token ignored → falls back to dead OAuth; corporate policy suspected).
  If fixed, the laptop becomes an autonomous Windows agent host and removes the
  NAT bridge entirely.

## Where the durable docs are

- Timeline: `docs/history/README.md` · lessons: `docs/history/lessons-learned.md`
- Economics: `docs/economics/usage_forecast.md` + `usage_actuals.md`
- Process (roles/lanes): `docs/process.md` · contract: `AGENTS.md`
- Build/toolchain: `docs/building.md` · hands-on: `docs/quickstart.md`
