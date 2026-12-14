# ADR-0015 — Observability: injected diagnostics sink, structured records, bounded tail

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0006 (no unbounded RSS), ADR-0004 (lifecycle/threads),
  SS-8/SS-9 (loss counters), SS-16 (static library)

## Context

The library delivers observability today through structure, not text:
`Monitor::stats()` counters (`dropped_os_buffer`, `dropped_internal_queue`,
`callback_exceptions`, per-kind delivered — SS-8/SS-9, ADR-0006), `ErrorCode` at
the boundary, and per-record `Completeness` marks (SS-2). There is no logging
framework and no text trace anywhere in `src/core/`, `src/linux/` or
`include/synsight/` — deliberate so far, but nowhere recorded as a decision.

The gap: when the library ships inside a production integration, incident
investigation needs traces that can be collected from the user's side. A library
that writes nothing but counters leaves a post-mortem that can only read the
counters and the external debugger — it cannot reconstruct what the
collector/dispatcher/timer threads were doing around a failure. The owner judged
this a real deficiency, and the decision below is the response.

A second, independent motive is internal to how this project is built: the same
trace is the tool by which a failing slice or qa run is investigated from the
run's own logs (the library's ring buffer and sink), instead of from the
orchestrator's Claude Code transcript. The later backend slices exercise the real
kernel and will flake for scheduler reasons that a transcript cannot show; a
bounded trace captured at the point of failure is the evidence those
investigations need. Both consumers — the production integrator and the
development loop — are served by one mechanism.

Two constraints already in force shape the answer: ADR-0006 ("no unbounded RSS
growth" — any trace buffer must be bounded) and SS-16 / the static-library
delivery form (no new runtime dependency, no platform headers in the public API).

## Decision

- **An injected diagnostics sink, no built-in logger.** The public API gains a
  `DiagnosticsSink` interface (a `MonitorConfig` field). The library emits
  structured diagnostics records to the sink and never decides where they go; the
  integrator plugs in its own sink (syslog, file, its logging framework). The
  default is a no-op sink — zero overhead and behaviour identical to today unless
  the integrator opts in.
- **Structured records, not prose.** A record carries, at minimum, the fields the
  owner named as the contract for a usable trace: **process id, thread id, event
  timestamp (BOOTTIME), a module identifier, a function/method identifier
  (readable or otherwise), severity, and a readable string stating what
  happened.** Levels for severity: `error / warn / info / debug / trace`. The
  record is machine-readable (so an integrator can emit JSONL and post-process
  it); the readable string and the identifiers are carried alongside the
  structured fields, not instead of them.
- **The timestamp is BOOTTIME, not a wall-clock string** (ADR-0003). A record
  carries `ts_ns` (monotonic, nanoseconds since boot); human-readable wall time
  is *derived* by the consumer via the monitor's clock anchor
  (`wall = wall0 + (mono − mono0)`), exactly as the event stream does — never
  stored in the record, and never a REALTIME value in the hot path. Storing an
  ISO-8601 wall string per record would reintroduce the NTP-step reordering
  ADR-0003 rules out.
- **A bounded in-memory ring buffer holds the tail** (fixed capacity, e.g.
  256–1024 records), exposed via `diagnostics()` so a crash or a support request
  can recover the last trace even when no external sink was attached. Fixed
  size — no growth (ADR-0006).
- **Explicit enable, not always-on.** `MonitorConfig.diagnostics_enabled`
  (default `false`) gates the ring buffer and the sink: off, a trace point
  collapses to one branch on a cached bool and nothing is recorded or
  delivered — effectively free. The ring buffer records on every trace point when
  enabled (so a later crash can be reconstructed), which is exactly why it is
  opt-in and not a cost an integrator who never reads traces must pay.
  Three independent levers, the integrator pays only for what it uses:
  (1) compile-time — `debug`/`trace` levels compile out in release builds;
  (2) runtime — `diagnostics_enabled` gates the ring + sink; (3) `min_level` —
  a severity threshold drops records below the level. The library default is
  off; the CLI (`synsight-cli`, the diagnostic front end) turns diagnostics on
  by default with a flag to disable it for bench measurement — the library is
  the observed component, the CLI is the observer.
- **`debug`/`trace` levels compile out in release builds** (a macro), so the
  expensive levels cost nothing unless enabled.
- **What is traced** (events, not line-level debugging): lifecycle
  (`start`/`stop`/`attach`/`detach`), boundary errors (`BtfNotAvailable`,
  `InsufficientPrivileges`, `PartialCapability`), loss events (the two drop
  counters with their deltas), thread start/join, and the debug-assert failures.
- **The mechanism is a PoC-adjacent addition:** the decision is recorded now;
  the `DiagnosticsSink` API, the ring buffer and the wiring into `src/core/`
  land as an iteration on top of the committed slices, before the next backend
  slice, so the test baseline stays green.

## Consequences

- No dependency, no stderr spam, no overhead by default; observability is
  opt-in and integrator-controlled, which is what a library integration needs.
- The ring buffer is a bounded tail (when diagnostics are enabled) — the
  incident artifact that survives a crash, distinct from the counters (which
  tell "what was lost", not "what the threads were doing").
- The levers compose rather than stack: a `min_level` below the level a release
  build has compiled out is a no-op, so the runtime threshold never re-pays for
  what the compile step removed.
- Rejected alternatives: **bundling a logging framework (spdlog/glog)** — a
  dependency and a decision about the user's logging policy a library must not
  make; **unconditional text to stderr** — library spam, and it violates the
  CLI's stdout/stderr contract (SS-12) for anything that shares the process;
  **counters only** — already exists, insufficient for post-mortem of a crash;
  **writing to a file the library chooses** — the library must not choose a
  filesystem policy.
