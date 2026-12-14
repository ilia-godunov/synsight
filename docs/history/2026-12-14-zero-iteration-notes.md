# Zero iteration — state and resume notes (2026-12-14)

Paused at 09:31 UTC at the owner's request; work resumes at the next DeepSeek
off-peak window (10:00 UTC / 13:00 MSK). This file is the resume anchor: a fresh
session reads it instead of the chat.

## Done and on disk (uncommitted)

```
~/workspace/synsight  (git init, branch main)
  LICENSE            Apache-2.0, from /usr/share/common-licenses/Apache-2.0
  NOTICE             split licensing + third-party components
  README.md          what the project is, layout, build, licence
  SPEC.md            SS-1..SS-18 + capability map (agreed 2026-12-14)
  AGENTS.md          commands, layout, role table, rules, spec order
  .gitignore
```

## Decisions locked (do not re-litigate)

1. Host is this machine. Privileges via `setcap` on build-tree binaries, applied by
   `scripts/apply-caps.sh` through the privileged docker/nsenter helper (no sudoers
   edit).
2. Local git only, no remote; publication later under `ilia-godunov`.
3. All artifacts in English.
4. Mandate: goal = "PoC per the approved OpenSpec change"; launches inside it need no
   per-run approval; every control point is the owner's decision; heavy runs
   off-peak.
5. Zero iteration = scaffold only; the change documents (proposal/specs/design/
   tasks) are a separate review.
6. PoC slicing after zero iteration: (1) build skeleton + `check`; (2) snapshot TCP
   via SOCK_DIAG + /proc mapping; (3) eBPF TCP events; (4) UDP flows; (5)
   `start_with_sync`; (6) netns/containers — deferred beyond the PoC; (7) NFR
   measurements.
7. Windows: header-level abstraction only, no `_WIN32` files, no MSVC/mingw targets.
8. NFR: functional invariants are the gates; the six metrics are a measurement
   protocol whose targets are set after the first round. Load = Python generator in
   `bench/` plus a small C++ helper for burst/latency.
9. `stop()` contract: async (`request_stop()`, `is_running()`), sync helper
   (`ErrorCode stop()`, `ErrorCode stop(timeout)`) built on public primitives only;
   `InvalidContext` means "called from the dispatcher thread".
10. Time: BOOTTIME everywhere (`bpf_ktime_get_boot_ns` + `CLOCK_BOOTTIME`), snapshot
    start time normalised to a 10 ms quantum (USER_HZ ticks), wall clock as a
    `{mono, wall}` anchor pair, not a per-event field.
11. `UdpFlowExpired`: dedicated timer thread with a min-heap of deadlines; expired
    events enter the same bounded queue ordered by deadline; no flush on `stop()`.
12. Licensing: Apache-2.0 user space, GPL-2.0-only for `bpf/`, owner Ilia Godunov.
13. ADRs record the reasoning for these and future cross-cutting decisions.
14. `SPEC.md` is not auto-loaded by Claude Code; `AGENTS.md` is the entry point and
    briefs point at the relevant `SPEC.md` sections.
15. Two implementer lanes, chosen by the paths in the task file: `implementer` (pro)
    owns `bpf/`, `src/linux/`, `src/core/` — where the hidden invariants live;
    `implementer-lite` (flash) owns the build system, CLI plumbing, test scaffolding,
    docs and mechanical edits. A task file that mixes lanes is split, not handed to
    the higher lane whole. `architect` and `reviewer` have no edit tools by design.
    The prior "whole implementer on pro, everything else cheap" arrangement was
    rejected as too coarse; putting the coder entirely on flash was rejected because
    the hidden-invariant work is where a plausible-but-wrong result is most expensive.

## Remaining in this iteration

1. `docs/adr/0001..0011` (list and one-line intent below).
2. `docs/history/2026-12-14-inception.md` — the discussion that produced `SPEC.md`,
   in the original language where quoted.
3. `docs/economics/` — forecast with assumptions, and the measured-codepoint data
   already gathered (Claude Code longeared transcripts: 223 calls, 1,053,153 miss
   input, 6,503,680 cache-read, 188,512 output; Hermes session
   `20261214_085515_d51bccda` cost $0.065).
4. Toolchain install (cmake, ninja, clang-18/lld, libbpf-dev, libelf-dev,
   zlib1g-dev, libcap-dev, pkg-config, llvm) + a `clang -target bpf` smoke build.
5. `CMakeLists.txt` skeleton, `scripts/verify.sh`, `scripts/apply-caps.sh`,
   `.claude/agents/*.md`, `.claude/settings.json`.
6. `openspec init` in the repo.
7. First commit.

## ADR list

| # | Decision |
| --- | --- |
| 0001 | Record decisions as ADRs, separate from OpenSpec `design.md` |
| 0002 | Apache-2.0 user space + GPL-2.0-only BPF programs |
| 0003 | Clock model: BOOTTIME, 10 ms normalisation, wall anchor |
| 0004 | `stop()` asynchronous contract with a synchronous helper |
| 0005 | Privileges via file capabilities applied by a script |
| 0006 | NFR as baseline measurement, not acceptance gates |
| 0007 | Linux first, Windows as abstraction |
| 0008 | UDP flow expiry in a dedicated timer thread |
| 0009 | Two-field network namespace identity (`netns_inode`, `netns_cookie`) |
| 0010 | Windows backend deferred; no build targets |
| 0011 | Layers: SPEC.md agreement / openspec behaviour / ADR decisions |

## Open items

- `CLAUDE.md` write was blocked by the agent-instruction guard and awaits the
  owner's approval. Not critical: Claude Code reads `AGENTS.md` natively.
- GitHub Actions workflow deferred to the moment a remote exists (tracked in the
  task list).
