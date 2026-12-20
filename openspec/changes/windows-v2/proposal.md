# Proposal: Windows v2 — the ETW event stream backend

## Why

ADR-0018 gated the Windows event stream on an attribution spike before any
stream code; the spike (`windows-attribution-spike`, archived 2026-12-17)
returned **GO — outcome 1, achievable with caveats**. `windows-v1` delivered the
snapshot; the stream surface on Windows is the agreed absence convention
(`monitor`/`sync` exit 3, `start_stream()` → `InsufficientPrivileges`). This
change replaces that stub with a real ETW event stream, built on the spike's
live-verified facts (owner PID on every event, temporal join for short-lived
processes, bit-identical `(PID, CreateTime)` convergence with the snapshot).

## What Changes

- A **native ETW real-time consumer** in `src/windows10/` (not `tracerpt` — the
  diagnostic tooling is wall-clock-only and unreadable on the Linux host): one
  real-time session subscribing to `Microsoft-Windows-Kernel-Network` and
  `Microsoft-Windows-Kernel-Process`, pumping `EVENT_RECORD`s on a background
  thread through a `StreamSource`.
- **Pure payload decoders** (opcode → transition kind, payload `PID`/address/
  port/`connid` extraction) unit-tested on Linux against byte fixtures — the
  same parser/transport split that made the windows-v1 IP Helper parsers
  verifiable without a Windows host.
- A **per-connection state machine** mapping the data-plane opcodes
  (`Connection attempted` (12 — the client-side established signal, Variant A),
  `Disconnect issued`, `Data sent`/`received`) onto `TcpTransition`
  (`Established`/`Close`) and `UdpDatagram`, with establishment-dedup and
  always-close.
- A **process cache** seeded via `NtQuerySystemInformation(SystemProcessInformation)`
  (for processes that predate the session) and maintained by `Kernel-Process`
  `ProcessStart`/`ProcessStop`; key `(PID, ProcessSequenceNumber, CreateTime)`; a
  tombstone window for late-arriving events; `EventsLost` surfaced through
  `dropped_os_buffer()`.
- **Clock translation**: the ETW session clock is QPC; the stored monotonic base
  stays `QueryInterruptTime` (ADR-0019). How one maps to the other is the
  deferred design question the spike's Reconciliation 1 handed to this change.
- `Windows10Backend::start_stream()` returns a real `StreamSource`;
  `stop_stream()` stops the session; unelevated `start_stream()` keeps the
  existing `InsufficientPrivileges` convention.
- The **CLI un-refuses `monitor` and `sync` on Windows** (the exit-3
  preprocessor branch goes away); `check` reports stream truth per elevation.
- Release `v0.3.0` (Windows stream), matching the `v0.2.0` pattern.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cli` — the "Windows command surface" requirement is MODIFIED: `monitor` and
  `sync` are no longer refused; they run the stream when elevated, and `check`
  reports stream availability per elevation instead of a flat "unsupported".
- `tcp-events` — gains a Windows stream privilege requirement: the stream runs
  elevated; unelevated `start_stream()` reports `InsufficientPrivileges` (the
  existing no-stream-path convention), and the library never self-elevates.

Unchanged, recorded for an explicit capability map:

- `udp-flows`, `process-attribution`, `initial-sync`, `core-engine`, `snapshot` —
  platform-neutral or already-covered; they are now satisfied on Windows by the
  ETW backend, with the mechanism difference carried in `design.md` (and any
  ADR the architect writes), not in the specs.

## Decisions

1. **Mechanism** — a native user-mode ETW consumer (real-time session,
   `Kernel-Network` + `Kernel-Process`), per the spike's confirmed shape. No
   kernel driver (`.sys`), no WFP, no `Microsoft-Windows-TCPIP`. Variant A
   keeps `Kernel-Network` alone; its limitations (no `SYN_SENT` phase, failed
   attempts unobservable) are recorded in design.md Decision 2 and accepted by
   the owner. Variant B (hybrid `Microsoft-Windows-TCPIP`) is deferred.
2. **Privilege** — elevated execution is accepted for the stream (owner,
   2026-12-16); the library remains a passive consumer of the ambient token and
   never self-elevates (ADR-0018/0020). Unelevated `start_stream()` returns
   `InsufficientPrivileges`, the existing convention.
3. **Identity** — `(PID, ProcessSequenceNumber, CreateTime)` from
   `Kernel-Process`, converging with the snapshot's `(PID, CreateTime)`
   (bit-identical, spike experiment 4). The product `ProcessInstanceId` keeps
   the 10 ms quantisation (ADR-0003, windows-v1 Decision 4).
4. **Clock** — the session clock (QPC) orders events; the stored monotonic base
   is `QueryInterruptTime` (ADR-0019, unchanged). The QPC→`QueryInterruptTime`
   mapping is a `design.md` decision, not a proposal choice.
5. **Residuals carried forward** — IPv6 (untested in the spike), the
   socket-outlives-process edge (tuple-correlation fallback), and the tombstone
   sizing (5–15 s) are designed and live-verified in this change, not assumed.

## Impact

- Code: `src/windows10/` (ETW consumer, decoders, process cache, state machine),
  `src/core/platform_backend.cpp` (unchanged — the seam already routes
  `start_stream`), `src/cli.cpp` (un-refuse monitor/sync under `_WIN32`),
  `tests/unit/` (decoder + state-machine fixtures), `CMakeLists.txt`
  (`winhttp`/`advapi32` if the consumer needs them; the core stays
  platform-free per ADR-0007).
- Public API: none — `include/synsight/` is untouched; the stream arrives
  behind the existing `PlatformBackend` seam.
- Dependencies: Windows system libraries only (`advapi32` for the trace API),
  no third-party deps.
- No breaking changes to the installed surface.

## Open Questions

- **QPC → `QueryInterruptTime` translation** — the one design-level unknown the
  spike explicitly deferred. Resolved in `design.md` by the architect; if it
  warrants a cross-cutting record, an ADR (`ADR-0021`) is written there.
- **Direction determination** — `tcp-events` requires "only outbound observed";
  how the backend distinguishes outbound from inbound in `Kernel-Network` events
  is a `design.md` decision (opcode semantics, not proposal scope).
- **Acceptance thresholds** — the spike's Pass criteria were placeholders
  (owner-confirmed at findings review); the live-verification task in this
  change re-states them as the concrete gate.
