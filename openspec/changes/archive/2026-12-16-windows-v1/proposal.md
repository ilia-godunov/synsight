# Proposal: Windows v1 — snapshot backend via IP Helper API

## Why

ADR-0012 deferred all Windows code until a Windows environment could run
privileged end-to-end tests; the owner now has Windows machines (behind NAT),
which is the stated reopen trigger. ADR-0007 established the `PlatformBackend`
seam precisely so a second platform could land without disturbing the
platform-free core. This change realises the first half of that port: the
point-in-time snapshot backend on Windows. The event stream (ETW) is a separate
change (`windows-v2`) and is out of scope here.

## What Changes

- A `src/windows10/` backend implementing `take_snapshot()` via the IP Helper API
  (`GetExtendedTcpTable` / `GetExtendedUdpTable` with the `OWNER_PID` table
  classes). The owning PID is in the table, so there is no inode→PID walk; the
  process path comes from `OpenProcess` + `QueryFullProcessImageNameW`.
- A parser/transport split: the IP Helper table decoders are pure functions,
  unit-tested on Linux CI against byte fixtures — the same pattern that made the
  netlink/proc parsers testable without privileges. The OS-calling layer (the
  `GetExtended*Table` / `OpenProcess` calls) stays thin and Windows-only.
- An MSVC build in CMake (Windows 10 1809+ / Server 2019+), plus a
  `windows-latest` GitHub Actions job that builds and runs the hermetic suite
  (parsers + fake-backend core tests).
- `make_backend()` dispatches to the Windows backend under `_WIN32`.
- Network-namespace identity is zero on Windows (ADR-0009): `netns_inode=0`,
  `netns_cookie=0`, `is_container=false`.
- The CLI's `check`/`snapshot` report truthfully on Windows: snapshot
  supported, stream unsupported (no ETW backend until `windows-v2`).

## Decisions

The scope, as a list of decisions for the owner to confirm.

1. **Form** — a new OpenSpec change `windows-v1` through the full chain:
   proposal → delta specs → design → tasks → slices → gates.
2. **Scope** — snapshot backend only (IP Helper API). The ETW stream is
   `windows-v2`, gated on an attribution spike before any stream code.
3. **Snapshot mechanism** — `GetExtendedTcpTable` / `GetExtendedUdpTable` with
   the `OWNER_PID` table classes; the PID is in the table, no inode→PID walk.
4. **Path resolution** — `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
   `QueryFullProcessImageNameW`; short name from the image-name basename.
5. **Toolchain** — MSVC (not clang-cl), CMake, code in `src/windows10/`, dispatch
   via `_WIN32` in `make_backend()`. **The directory and backend are named
   `windows10` / `Windows10Backend` explicitly** because Windows has no
   cross-generation compatibility mechanism (unlike Linux's CO-RE/graded
   attach): Win7/WinXP use different API surfaces (`GetTcpTable` +
   `GetOwnerModuleFromTcpEntry`, PSAPI `GetModuleFileNameEx`, no
   `GetExtended*Table` OWNER_PID, no `QueryFullProcessImageNameW`) and would be
   sibling backends, not version tiers of this one (owner, 2026-12-15).
6. **Minimum version** — Windows 10 1809 / Server 2019 (build 17763). The APIs
   predate this floor; it bounds support and testing, not API availability.
7. **netns identity** — zeros (`netns_inode=0`, `netns_cookie=0`,
   `is_container=false`), carried from ADR-0009 into the delta spec.
8. **Parser/transport split** — decoders are pure functions, unit-tested on
   Linux CI against byte fixtures.
9. **Windows CI** — GitHub Actions `windows-latest`: MSVC build + hermetic
   smoke (parsers + fake-backend core tests). Reachable via `gh`, no inbound
   access needed.
10. **Live/privileged** — on the owner's Windows machines behind NAT, via the
    human bridge (agent gives commands, owner pastes output).
11. **Privilege model** — the Windows snapshot mirrors the §7 (Privilege model) graceful-
    degradation promise: `take_snapshot()` works without elevation, and any
    unresolvable path is marked incomplete, never a hard failure. **The
    library never self-elevates**: it operates under whatever token the
    integrating process already holds, and the integrating application
    requests elevation — the library is a passive consumer of the ambient
    privilege level (owner, 2026-12-15).
    **Correction (ADR-0020):** the OWNER_PID table classes return the full
    connection set at both elevation levels, so the unelevated-vs-elevated
    difference is attribution only, not enumeration breadth. The "own-process
    subset" wording this decision originally carried was falsified by the
    task-4.3 live evidence (2026-12-15).
12. **Out of scope** — no ETW code, no kernel driver / `.sys`, no mingw
    cross-compile (ADR-0012 already rejected compile-only stubs).

## Capabilities

### New Capabilities

None — the Windows backend implements the existing `snapshot` and
`process-attribution` capabilities behind the `PlatformBackend` seam.

### Modified Capabilities

- `snapshot` — gains a Windows privilege-model requirement: the enumerated set
  is the full connection table at both elevation levels, the unelevated-vs-
  elevated difference being attribution only (ADR-0020); enrichment failure
  marks a record, never drops it.
- `cli` — gains a Windows command-surface requirement: `check` and `snapshot`
  are exposed; `monitor` and `sync` are refused (exit 3, stream unsupported)
  because the event stream does not exist on Windows (windows-v2).

Unchanged, recorded for an explicit capability map:

- `process-attribution` — the existing identity scenarios are satisfied on
  Windows by `(pid, process creation time)`; the mechanism difference from
  `/proc` is a `design.md` detail, not a behaviour change.

## Impact

- Code: `src/windows10/` (new), `src/core/platform_backend.cpp` (`_WIN32`
  dispatch), `src/cli.cpp` (Windows `check`/`snapshot` path), `tests/unit/`
  (parser fixtures + tests), `CMakeLists.txt` (MSVC + `iphlpapi`), and
  `.github/workflows/` (Windows job).
- Public API: none required. `include/synsight/` stays platform-free (ADR-0007);
  the Windows backend sits behind the existing seam. One open question — whether
  the Windows `start_stream()` should report `InsufficientPrivileges` (the
  existing convention for "no stream path on this host") or a new
  `ErrorCode::Unsupported` — is decided in `design.md`; see Open Questions.
- Privileges: the Windows privilege model differs from Linux (Decision 11);
  documented in the delta spec and `design.md`.
- Dependencies: `iphlpapi.lib` (system), no new third-party deps.
- No breaking changes to the installed surface.

## Open Questions

- **Decision 11 (privilege model)** — **corrected** (ADR-0020): the Windows
  snapshot returns the full connection set at both elevation levels, the
  unelevated-vs-elevated difference being attribution only; the library never
  self-elevates (the integrating application requests elevation). The original
  "own-process subset" wording was falsified by task-4.3 live evidence
  (2026-12-15); the delta-spec wording above reflects the correction.
- **`start_stream` error on Windows** — **decided** (owner, 2026-12-15):
  `InsufficientPrivileges`, the existing convention for "no stream path on this
  host". The public API stays untouched; `windows-v2` replaces the stub with the
  real ETW stream, where the code becomes accurate again. A new
  `ErrorCode::Unsupported` is introduced only if a later platform genuinely has
  no stream at all.
- **Release** — **decided** (owner, 2026-12-15): `windows-v1` produces Windows
  release artifacts — `v0.2.0` with `synsight-cli.exe` and `synsight.lib` — via
  a `release`-role run (task 5.x).
