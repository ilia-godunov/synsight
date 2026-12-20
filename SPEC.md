# SynSight — product specification

- **Status:** agreed (scope v1.0, PoC)
- **Version:** 1.0
- **Owner / decision maker:** Ilia Godunov
- **Agreed on:** 2026-12-14
- **Source documents:** `docs/history/2026-12-14-inception.md` §1
- **Implementation source of truth:** `openspec/specs/` (this file is the agreement,
  not the task list)

This is the customer-facing statement of what SynSight must do. It is written to be
read by someone who will never read the code. Every requirement here has an ID
(`SS-n`) and is mapped to a capability spec in the table at the end; a requirement
without a mapped capability is a gap, not a detail.

## 1. Why

Processes on a host open network connections that the operator cannot attribute
back to a binary. `ss`/`netstat` show sockets, not owners on every path; EDR products
show owners but are closed and unaffordable for a lab. SynSight answers two
questions with one library:

1. *Right now, which processes have connections open, and to where?* (`snapshot`)
2. *From now on, tell me every time a process opens or closes one.* (`monitor`)

The delivery form is a static C++20 library embedded in a privileged host process
or a broker service, plus a small CLI used to diagnose and measure it.

## 2. Scope of version 1.0

In scope:

- Point-in-time snapshot of TCP connections and connected UDP sockets.
- Live notifications for TCP connect/close and for outbound UDP flows.
- IPv4 and IPv6, including IPv4-mapped IPv6 addresses.
- Process attribution: PID, an instance identifier that survives PID reuse,
  executable path, short name.
- A CLI that exposes every subsystem separately and emits machine-readable output.

Discovery and notification have deliberately different privilege models: the snapshot
works without elevated rights (with incomplete marks where paths are unreadable), the
event stream requires kernel capabilities. Both work without a kernel module or a
device driver: the snapshot uses standard kernel interfaces, and the stream uses eBPF,
which the kernel provides precisely so that no separately built or signed module is
needed.

Out of scope (deliberate, not deferred):

- Blocking, dropping or modifying traffic. SynSight observes only.
- Payload inspection of any kind: no DPI, no TLS SNI, no HTTP headers, no packet
  capture. The library never sees payload bytes.
- Privilege escalation. The library runs inside a host process and inherits its
  rights; it never asks for more.
- Command lines and environment variables of processes. Path and short name only.

## 3. Requirements

### Functional

- **SS-1 Snapshot.** A single call returns the current set of TCP connections and
  connected UDP sockets, each with local and remote endpoint, protocol, TCP state,
  and the owning process. It works without a monitoring session running.
- **SS-2 Completeness.** When the caller lacks the rights to resolve a process
  path, the record is still returned, marked incomplete, and the reason is
  distinguishable (access denied / process exited / partial metadata). No record is
  dropped because enrichment failed.
- **SS-3 TCP events.** A running monitor reports an outbound connection attempt, a
  successful establishment, and a close, in that order, for each TCP connection it
  observes.
- **SS-4 UDP flows.** UDP has no connection state, so outbound datagrams are
  aggregated into flows keyed by process instance and the four-tuple. A flow is
  announced once, refreshed silently while active, and reported expired after an
  idle timeout that the caller configures.
- **SS-5 Process attribution.** Every event carries a process instance identifier
  that distinguishes two processes that reused the same PID, plus the executable
  path where it can be resolved. Short-lived processes must be attributed through
  path resolution that does not depend on them still being alive when the event is
  delivered.
- **SS-6 Initial synchronisation.** A caller can start monitoring and receive a
  snapshot plus events with neither duplicates at the boundary nor missed
  transitions that occurred while the snapshot was being taken.
- **SS-7 External classification.** The caller decides what counts as an external
  destination. Defaults exclude loopback, unspecified, link-local, broadcast,
  multicast, RFC 1918 and ULA ranges; the caller can force ranges in or out.
- **SS-8 Isolation of caller code.** An exception thrown by caller callbacks does
  not terminate a library thread or lose the session; it is reported and counted.
  A slow callback never blocks collection from the OS.
- **SS-9 Backpressure visibility.** When events are lost and the system observes
  the loss — at the kernel buffer or in the library queue — the loss is counted and
  reported per cause, exactly once. Loss the kernel never reports (the final dropped
  samples of a burst) is exposed by the measurement harness's reconciliation as a
  residual rather than a counter. Silent loss is a defect.
- **SS-10 Clock.** Every event carries a monotonic timestamp, and the caller can
  convert it to wall-clock time without the event stream itself being sensitive to
  system clock steps.
- **SS-11 Lifecycle.** Starting, stopping and destroying a monitor are
  well-defined from any thread, including from inside a callback, and a stop either
  completes or reports that it did not.
- **SS-12 CLI.** `synsight-cli` exposes `check`, `snapshot`, `monitor` and `sync`,
  writes data to stdout and diagnostics to stderr, supports human-readable and JSONL
  output, and returns documented exit codes usable from scripts.
- **SS-13 Diagnostics.** The CLI can report whether the host and the caller's
  privileges can support each subsystem, without starting a monitoring session.

### Platform and quality

- **SS-14 Platform support.** Ubuntu 24.04+ / kernel 6.8+ is the support target;
  the implementation must not depend on distribution-specific patches. A Windows
  backend exists — snapshot via the IP Helper API (windows-v1) and an elevated
  ETW stream (windows-v2); Linux remains the primary target.
  "Build once, run on any kernel that exposes BTF": the delivered artefact is not
  compiled against the target kernel. Kernels without `/sys/kernel/btf/vmlinux` are
  outside the support range and are reported as `BtfNotAvailable` — there is no
  on-target rebuild path.
- **SS-15 No root requirement for the engine's tests.** All platform-independent
  logic is testable without privileges, through an injectable platform interface.
- **SS-16 Static library.** The deliverable is a static library with no platform
  headers in its public interface, plus the CLI. Consumers link `libsynsight`
  and its system dependencies (`libbpf`, pthread); the installed headers expose
  no platform or BPF headers, and the library carries no runtime object or
  on-target compiler requirement.
- **SS-17 Baselines, not gates, for the PoC.** Throughput, latency, CPU, memory and
  snapshot duration are measured and recorded on the target host; target numbers
  become acceptance gates only after the first measurements exist. See
  `docs/adr/0006-nfr-as-baseline.md`.

### Licensing

- **SS-18** User-space code is Apache-2.0; BPF programs are GPL-2.0-only. The split
  is documented in `NOTICE` and in `docs/adr/0002-licensing.md`.

### Observability

- **SS-19 Diagnostics trace.** The library exposes an opt-in structured diagnostics
  trace through an injected sink, carrying at least the process id, thread id, a
  BOOTTIME event timestamp, a module identifier, a function/method identifier, a
  severity level, and a readable description of what happened. The default is no
  trace and no overhead; a bounded in-memory ring buffer holds the recent tail when
  enabled, and the human-readable wall-clock time of an event is derived from the
  clock anchor, never stored in the record. See `docs/adr/0015-observability.md`.

## 4. Capability map

Each requirement must be covered by at least one capability spec. `openspec` change
`poc-v1` is the change that introduces them.

| Requirement | Capability spec (openspec) |
| --- | --- |
| SS-1, SS-2 | `snapshot` |
| SS-3 | `tcp-events` |
| SS-4 | `udp-flows` |
| SS-5 | `process-attribution` |
| SS-6 | `initial-sync` |
| SS-7 | `address-classification` |
| SS-8, SS-9, SS-10, SS-11 | `core-engine` |
| SS-12, SS-13 | `cli` |
| SS-14, SS-15, SS-16 | `core-engine`, `snapshot` (platform boundary) |
| SS-17 | measured by `bench/`, recorded in `docs/economics/` |
| SS-18 | repository metadata, no capability |
| SS-19 | `core-engine` |

## 5. Explicitly not promised

- Attribution through a local SOCKS/HTTP proxy. Without protocol inspection at L3/L4
  the library sees the proxy's connection, not the browser's.
- Container network namespaces in the PoC. The data model carries the fields
  (`netns_inode`, `netns_cookie`, `cgroup_id`); collection across namespaces is a
  separate change with its own privilege matrix.
- Exact equality between a snapshot's process start time and a stream event's. The
  snapshot source has tick granularity; the two are normalised to a common quantum
  by design (see `docs/adr/0003-clock-model.md`).
- Exact Windows/Linux stream parity — the Windows stream has no attempt phase
  (windows-v2 design.md Decision 2, Variant A).

## 7. Privilege model

Measured on the target host, not assumed: the `unprivileged_bpf_disabled` sysctl is
`2` and `perf_event_paranoid` is `4`, so there is no unprivileged eBPF path at all.
The kernel is not in lockdown, BTF is present, and the required tracepoints and
helpers exist. Consequently exactly two states exist, and nothing in between:

| State | Snapshot | Event stream |
| --- | --- | --- |
| No capabilities | works, marks paths it cannot read | unavailable: `InsufficientPrivileges` |
| `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` | complete | available; UDP may degrade to `PartialCapability` |

Capabilities are granted per binary in the build tree by `scripts/apply-caps.sh`
(ADR-0005), never by running the whole suite as root.

## 8. Open decisions

None blocking the PoC. NFR target values are open by design (SS-17) and are settled
after the first measurement round.
