# ADR-0018 — Windows support reopened: the Windows 10 snapshot backend via IP Helper

- **Status:** superseded by 0020
- **Date:** 2026-12-15
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0012 (predecessor), ADR-0007 (the seam), ADR-0009 (netns identity), ADR-0003 (clock model)

## Context

ADR-0012 deferred all Windows code until a Windows environment could run
privileged end-to-end tests, and stated the reopen trigger so the decision
would not depend on remembering why it was made. The trigger is now met: the
owner has Windows machines that can run privileged e2e — behind NAT, driven
via a human bridge (the orchestrator gives commands, the owner pastes the
output). ADR-0007 built the `PlatformBackend` seam precisely so a second
platform could land without disturbing the platform-free core, and the fake
backend has kept the seam honest in the meantime.

This ADR reopens Windows support and records its scope: the first Windows
backend is the point-in-time snapshot (`windows-v1`). The event stream is a
separate change.

## Decision

- **Reopen Windows support. `windows-v1` is the Windows 10 snapshot backend
  only**, implemented via the IP Helper API — `GetExtendedTcpTable` /
  `GetExtendedUdpTable` with the `OWNER_PID` table classes. The owning PID is
  a field of every table row, so there is no inode→PID walk; the process path
  comes from `OpenProcess` + `QueryFullProcessImageNameW`.
- **Snapshot first.** The ETW event stream is a separate change,
  `windows-v2`, gated on an attribution spike before any stream code is
  written.
- **Toolchain and shape**: MSVC (not clang-cl), CMake, code in
  `src/windows10/` behind a `Windows10Backend` class, dispatched via `_WIN32`
  in `make_backend()`.
- **The directory and class are named `windows10` / `Windows10Backend`
  explicitly** because Windows has no cross-generation compatibility
  mechanism (unlike Linux's CO-RE / graded attach): Win7/WinXP use different
  API surfaces (`GetTcpTable` + `GetOwnerModuleFromTcpEntry`, PSAPI
  `GetModuleFileNameEx`, no OWNER_PID `GetExtended*Table`, no
  `QueryFullProcessImageNameW`) and would be sibling backends, not version
  tiers of this one.
- **Minimum version: Windows 10 1809+ / Server 2019+ (build 17763).** The
  APIs predate this floor; it bounds support and testing, not API
  availability.
- **Network-namespace identity is zero on Windows** (ADR-0009):
  `netns_inode=0`, `netns_cookie=0`, `is_container=false`.
- **Privilege model**: no elevation → the own-process subset of the
  connection table; elevation → the full set; an enrichment failure marks a
  record incomplete, never drops it (SS-2). **The library never
  self-elevates** — it operates under whatever token the integrating process
  already holds, and the integrating application requests elevation; the
  library is a passive consumer of the ambient privilege level.
- **`start_stream()` on Windows reports `InsufficientPrivileges`** — the
  existing convention for "no stream path on this host". The public API is
  unchanged; a new `ErrorCode::Unsupported` is added only if a later platform
  genuinely has no stream at all.
- ADR-0012's rejections stand: no mingw cross-compilation, no compile-only
  stubs, no kernel driver.

## Consequences

- **The Linux path is unchanged.** `include/synsight/` stays platform-free
  (ADR-0007), and the only platform conditional in `src/core/` is the single
  dispatch point in `make_backend()` that this ADR itself mandates; every
  other platform-touching primitive (clock reads, pid/tid, probes) lives in
  `src/windows10/`.
- **The parser/transport split keeps the Windows parsers unit-testable on
  Linux CI against byte fixtures** — the table decoders, UTF-16 conversion,
  basename and error mapping are pure functions; only the thin OS-calling
  layer is Windows-only.
- **The full table and the other-process paths genuinely require elevation**,
  so the Windows unprivileged snapshot differs from Linux: Linux lists all
  sockets and marks the unreadable ones `AccessDenied`; Windows without
  elevation sees only the caller's own connections. The difference is a
  documented consequence of the privilege model, not an accident.
- The reopen is exercised the way ADR-0012 required: a Windows CI job
  (`windows-latest`, MSVC) builds and runs the hermetic suite, and live
  privileged behaviour is verified on the owner's machines through the human
  bridge before the change is archived.
