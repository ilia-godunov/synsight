# ADR-0020 — Windows snapshot privilege model: the OWNER_PID tables return the full connection set at both elevation levels

- **Status:** accepted
- **Date:** 2026-12-15
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0018 (successor for its privilege-model wording)

## Context

ADR-0018's privilege model stated that without elevation the Windows snapshot
sees "the own-process subset of the connection table" and with elevation "the
full set"; its consequences went further, concluding that the full table and
the other-process paths "genuinely require elevation". That wording predates
any live Windows evidence — it predicted, from the API's documented intent,
that the `OWNER_PID` table classes branch on the caller's elevation level.

Task 4.3 of the windows-v1 change (live verification on the owner's Windows
machines, 2026-12-15, recorded in `openspec/changes/windows-v1/tasks.md`)
falsified that prediction: an unelevated `snapshot` returned the FULL table —
System (pid 4) and foreign PIDs present — exactly as an elevated one does.

## Decision

- **The `OWNER_PID` table classes return the FULL connection table at BOTH
  elevation levels.** `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL`
  and `GetExtendedUdpTable` with `UDP_TABLE_OWNER_PID` return System (pid 4)
  and foreign PIDs to an unelevated caller exactly as they do to an elevated
  one. Live-verified on the owner's Windows machines (task 4.3,
  2026-12-15); the evidence is recorded in
  `openspec/changes/windows-v1/tasks.md` task 4.3.
- **The unelevated-vs-elevated difference is attribution only.** Unelevated,
  rows for processes the caller may not query carry `completeness:1`
  (`AccessDenied`) with an empty path; TIME_WAIT rows carry pid 0 with
  `completeness:2` (`ProcessExited`). Elevated, the same table resolves
  those paths wherever the ambient token allows.
- **Enrichment failure marks a record, never drops it (SS-2)** — unchanged
  from ADR-0018.
- **The library never self-elevates** — unchanged from ADR-0018 (the library
  is a passive consumer of the ambient token).
- **ADR-0018's privilege-model wording is falsified and superseded.**
  ADR-0018 claimed "no elevation → the own-process subset of the connection
  table; elevation → the full set" in both its Decision and Consequences
  sections. The task-4.3 live evidence contradicts that claim; this ADR
  replaces that wording.
- **Rejected: the "own-process subset" claim of ADR-0018** — the `OWNER_PID`
  table classes do not branch on elevation; an unelevated caller already
  receives the full table. No two-class selection mechanism exists or is
  needed — the transport holds a single unconditional table-class constant.

## Consequences

- **One unconditional table-class constant in the transport serves both
  elevation levels**; there is no elevation-dependent class-selection logic
  and none is to be added.
- **ADR-0018 is superseded only for this privilege-model wording.** Its
  other decisions — the reopen, snapshot-first scope, toolchain and naming,
  minimum version 1809+, network-namespace zeros, `start_stream()` →
  `InsufficientPrivileges` — stand unchanged.
- **The Windows unprivileged snapshot is now documented as
  full-table-with-attribution-marks**, closer to Linux's "list all, mark the
  unreadable" than ADR-0018 stated. The remaining Windows/Linux difference
  is not enumeration breadth but where the mark lands.
- **Open: dual-stack dedup.** Whether a dual-stack socket appears in both
  the IPv4 and IPv6 `OWNER_PID` tables — and therefore whether a cross-table
  dedup rule is needed — is not settled here and remains open.
