# ADR-0019 — Windows clock source: `QueryInterruptTime` as the monotonic base, not QPC

- **Status:** accepted
- **Date:** 2026-12-15
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0003 (successor for the clock-source half), ADR-0018 (Windows 10 backend)

## Context

ADR-0003 fixed the event-stream clock as a monotonic base that survives
suspend, with a 10 ms process-start quantum and wall time derived from an
anchor (never stored in events). Its consequences anticipated a future
Windows backend and named QPC (`QueryPerformanceCounter`) as the monotonic
base for it. That wording predates any Windows work; when the Windows backend
(ADR-0018, windows-v1) was designed, the actual Windows clock sources were
examined against ADR-0003's own defining property — "monotonic, survives
suspend" (recorded in the windows-v1 design, Decision 5).

## Decision

- **On Windows the monotonic base is `QueryInterruptTime`** — 100 ns units
  since boot, documented to advance through sleep and hibernation. It is the
  Windows source with `CLOCK_BOOTTIME`'s defining property.
- **The wall anchor keeps ADR-0003's two-layer shape unchanged**:
  `{mono_ns, wall_ns}` where `mono_ns` is the interrupt-time base and
  `wall_ns` is the current wall time as FILETIME converted to the Unix epoch
  (`GetSystemTimePreciseAsFileTime` on the 1809+ floor). The consumer formula
  `wall = wall0 + (mono − mono0)` is unchanged.
- **Rejected: `QueryPerformanceCounter` (QPC) as the monotonic base** — not
  specified to advance across suspend, so it silently loses the
  suspend-survival property ADR-0003 chose BOOTTIME for. **Rejected:
  `QueryUnbiasedInterruptTime`** — explicitly excludes suspend, the wrong
  direction. **Rejected: `GetTickCount64`** — 1 ms granularity, and redundant
  on the 1809+ floor where `QueryInterruptTime` always exists.

## Consequences

- **Only the Windows monotonic source changes.** ADR-0003's clock *model* —
  one domain, suspend-survival, the 10 ms quantum, wall time derived not
  stored, `CLOCK_REALTIME` never in events — is unchanged and still
  authoritative. This ADR supersedes only the "QPC" consequence wording.
- **The consumer formula and the anchor shape are unchanged**, so the
  aggregator and the JSONL contract do not change.
- **ADR-0003 is marked `superseded by 0019` only for this correction**; the
  rest of ADR-0003's decisions stand as the model this one refines.
