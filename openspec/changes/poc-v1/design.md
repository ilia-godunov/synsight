# Design: PoC v1 — snapshot, event stream, and the CLI that proves them

## Context

The zero iteration delivered the scaffold, the agreement (`SPEC.md` SS-1..SS-18)
and the decision records (`docs/adr/0001..0014`); this change is the first code
that realises them. `openspec/specs/` is empty, so all eight capability specs are
new (proposal.md §Capabilities) and every choice below shapes the behaviour layer
for the first time — there is no legacy API to carry.

Current tree state: `include/synsight/` holds only `version.hpp`, `src/core/` a
placeholder TU, `src/linux/` and `bpf/` are empty, and CMake builds a placeholder
static library, CLI and test. Everything described here is greenfield within those
directories. Why this change exists is proposal.md's job; this document records
only how it is built.

Constraints that shape the approach (established in the ADRs, referenced
throughout and not re-argued here):

- One host, Ubuntu 24.04 / kernel 6.8, Linux-only target (ADR-0007); the platform
  seam must earn its keep through the fake backend, not a second OS
  (ADR-0007, ADR-0012).
- Two privilege states and nothing in between: unprivileged snapshot,
  capability-gated stream (ADR-0005, SPEC §7). Discovery must not depend on the
  stream (ADR-0010).
- BTF is the delivery contract; CO-RE with a pinned `vmlinux.h` and graded attach
  (ADR-0013).
- One clock domain, BOOTTIME, with a 10 ms start-time quantum and a wall anchor
  (ADR-0003).
- The stop contract is asynchronous primitives plus a synchronous helper
  (ADR-0004).
- The PoC is accepted on functional invariants, not on the paper NFR numbers
  (ADR-0006, SS-17).
- C++ style per ADR-0014: PascalCase types, snake_case methods/members,
  `.hpp` + `#pragma once`, `ErrorCode` at the boundary, no platform headers in
  public headers (AGENTS.md).

## Goals / Non-Goals

Design-level goals:

- One engine, two consumers: the core is provable without privileges through the
  fake backend (SS-15), and the Linux backend is a client of the seam, not its
  definition.
- The snapshot and the stream are mechanically comparable — the `sync` command's
  agreement check is a first-class design outcome, not a test add-on
  (ADR-0009 exists to make this comparison possible).
- Loss is never silent (SS-9), and snapshot records are structurally incapable of
  being lost (SS-2).
- The privilege split is preserved end to end: `take_snapshot()` works identically
  with and without a session, and the stream degrades the way ADR-0013 grades it.
- Every functional invariant of ADR-0006 is testable either hermetically (fake
  backend) or in the capability-tagged e2e suite (ADR-0005).

Non-goals:

- Container network-namespace collection. The data model reserves the fields
  (`netns_inode`, `netns_cookie` per ADR-0009; `cgroup_id` per SPEC §5),
  zero-filled in the PoC; collection across namespaces is a separate change
  (SPEC §5).
- Any Windows backend: no code, no build targets, no stubs (ADR-0007,
  ADR-0012); the seam is exercised by the fake backend instead.
- Payload inspection of any kind, and traffic blocking — observation only
  (SPEC §2).
- Fuzzing: the `SYNSIGHT_FUZZ` build option is deferred by the proposal and does
  not shape this design.

## Decisions

### 1. Layering: a `src/core/` engine over a `PlatformBackend` seam, Linux behind it

Per ADR-0007: the core (`src/core/`) owns the tracker (TCP lifecycle and UDP flow
state), the bounded queue, the dispatcher, the classifier and the initial-sync
merge. The Linux backend (`src/linux/`) owns everything that touches the OS:
netlink `SOCK_DIAG`, `/proc`, and the libbpf consumer for the stream. The seam is
`PlatformBackend` with the three capability groups named in ADR-0007 — snapshot
enumeration, event-source lifecycle, process-metadata lookup.

What the design adds to the ADR:

- The seam's value types are internal library types in a header beside
  `src/core/` (not under `include/`), so the fake backend, the Linux backend and
  the hermetic tests share them without polluting the installed surface;
  `include/synsight/` stays platform-free (SS-16). The backend returns normalised
  intermediate records; the public `NetworkEvent` family is a core-side projection,
  which is where values are normalised at the boundary (ADR-0007 consequence).
- Three narrow groups, not one wide interface: the fake backend can implement
  snapshot-only or stream-only fakes, so tests for `take_snapshot()` without a
  session need no stream fake at all.
- Two attribution paths coexist by necessity — netlink + `/proc` for the snapshot,
  BPF event context for the stream (ADR-0010 consequence) — and both live behind
  the seam, so the duplication is invisible to the core.

Rejected: no seam, Linux types throughout (ADR-0007 rejects it — un-testable
core); a monolithic single-entry-point backend (a wide interface makes the fake
backend as big as the real one, and the seam dies under its own weight).

### 2. Public API shape

The surface is locked by the ADRs and `SPEC.md` naming: `Monitor`,
`MonitorConfig`, `ProcessInstanceId` (pid + `start_time_ns` quantised per
ADR-0003), `ErrorCode` (`Ok`, `InvalidContext`, `Timeout` per ADR-0004;
`BtfNotAvailable` per ADR-0013; `InsufficientPrivileges`, `PartialCapability` per
SPEC §7), and the `NetworkEvent` variant family — `TcpConnectAttempt`,
`TcpEstablished`, `TcpClose`, `UdpFlowAnnounced`, `UdpFlowExpired`. The stop
contract is exactly ADR-0004: `request_stop()` / `is_running()` as primitives,
`stop(timeout)` and `stop()` built on them, `InvalidContext` meaning only
"called from the dispatcher thread", destructor requests stop and joins.

Design decisions within that surface:

- `take_snapshot()` reports `ErrorCode` and fills a caller-provided snapshot
  container; it is valid at any point in the lifecycle — before start, during a
  session, after stop — because it consults only the backend's enumeration path,
  never session state (ADR-0010).
- Two start variants: `start()` streams only; `start_sync()` performs the
  initial-synchronisation handshake (Decision 5) and returns the snapshot
  synchronously. ADR-0004's "`start*()`" wording already anticipated more than one
  entry point. The split exists because snapshot records must not travel through
  the lossy queue (Decision 5).
- Errors versus completeness: `ErrorCode` is for session operations only.
  Per-record incompleteness is a completeness enum on the record (`AccessDenied`,
  `ProcessExited`, `PartialMetadata` — SS-2's reasons, plus a zero-value netns
  mark per ADR-0009), because SS-2 requires the record returned, not an error
  reported.
- One delivery callback receives every stream event kind; it is invoked only on
  the dispatcher thread (documented), which is what makes "stop from inside a
  callback" and the destroy precondition well-defined (ADR-0004, SS-11). Callback
  exceptions are contained and counted (Decision 3).
- A common connection-identity shape (endpoints, protocol, state, process
  instance, netns fields, classification) is shared by snapshot records and every
  event kind, so `sync` can compare the two views field-for-field (ADR-0009).
- `MonitorConfig`: `udp_idle_timeout` (60 s default per ADR-0008), queue capacity,
  classification rules, and the callback.
- `Monitor` exposes the wall-clock anchor `{mono_ns, wall_ns}` per ADR-0003; the
  CLI refreshes the anchor on each statistics tick to bound drift.
- `stats()` exposes monotonic counters: `dropped_os_buffer`,
  `dropped_internal_queue` (names fixed by ADR-0006), per-kind delivered counts,
  and a callback-exception count (SS-8 requires the exception "reported and
  counted").
- Naming and headers per ADR-0014 overrides: PascalCase types, snake_case
  methods/members, `.hpp` + `#pragma once`, enforced by the root `.clang-tidy`.

Rejected: delivering snapshot records through the callback channel (Decision 5);
per-record `ErrorCode` values (mixes session errors with record marks; SS-2 wants
records, not errors); per-kind callbacks (more surface for no benefit — one
variant type serves all kinds).

### 3. Threads, the bounded queue, and per-cause loss (SS-9)

Three threads per session: collector (backend event pump), dispatcher
(queue → user callbacks), timer (UDP expiry, ADR-0008). All are owned by the
monitor's lifecycle and covered by the stop contract (ADR-0004).

The queue: a single bounded FIFO; producers are the collector and the timer
thread, the consumer is the dispatcher. Bounded because ADR-0006's "no unbounded
RSS growth" invariant forbids an unbounded one; capacity is caller-configurable.

Loss is counted at the ownership-transfer point, and only there:

- Kernel-side loss: the backend consumes the perf buffer's per-record
  `PERF_RECORD_LOST` notifications through libbpf's lost callback and adds
  each record's count to `dropped_os_buffer` — one record per lost-sample
  notification, each carrying its own count rather than a cumulative total,
  so a dropped event the kernel reports is counted exactly once (SS-9's
  "counted exactly once") by construction. There is no cumulative counter to
  subtract: the `perf_event_mmap_page` of the 6.8 target has no lost field,
  so the LOST records are the exposed loss mechanism on the whole support
  range. That mechanism has one blind spot at the boundary tail: the kernel
  materialises a `PERF_RECORD_LOST` only on the next successful write, so
  the final dropped samples of a burst can go unreported. Those events are
  not counted by a counter — no counter ever learns of them — and they are
  not silent: the bench's reconciliation invariant (generated reconciles
  with delivered + dropped; ADR-0006, as amended by ADR-0016) exposes them
  as a residual, and the protocol and exit-code gate that make the residual
  visible are Decision 11's.
- Library-side loss: when an enqueue fails, `dropped_internal_queue` increments at
  the discard.

Exactly one counter advances at the moment an event the system observes is
discarded, so for every counted drop "counted exactly once, never twice"
holds by construction; drops the kernel never reports are outside the
counters and are covered by the reconciliation instead.

The stop-time kernel-ring drain is the user-space analogue of that tail and
is recorded with it: `BpfStreamSource::next()` drains `pending_` and then
returns false once `closed_` is set, without a final `perf_buffer__consume`,
so events already written into the kernel ring at stop are neither
delivered nor counted — a reconciliation that ran to such a stop would show
them as the same kind of residual. No clause is violated: the stop contract
holds because the seam's "closed and drained" predicate (documented at
`src/core/platform_backend.hpp:60`, implemented in
`src/linux/bpf_stream.cpp`) is what the collector's exit waits on, so
ADR-0004's collector-exited predicate is met — "drained" names the
user-space `pending_` queue, not the kernel ring.

The queue is also the SS-8 mechanism: the collector never blocks on the caller —
a slow callback fills the queue and the collector drops (and counts) rather than
stalling kernel consumption, so collection continues regardless of the callback's
speed. The dispatcher is the only thread that touches user code; it catches
callback exceptions, counts them, and continues the session.

Ordering note: expiries are enqueued by the timer thread at (approximately) their
deadline timestamp, and stream events at their occurrence, so FIFO order
approximates event-time order without a priority queue or a reordering pass —
this is the mechanism behind ADR-0008's ordering consequence.

Rejected: unbounded queue (RSS invariant fails); blocking backpressure from
collector to dispatcher (stalls kernel consumption — violates SS-8); per-producer
queues (breaks cross-source ordering and adds machinery); dropping without
counting (the SS-9 defect itself); a ring buffer at the kernel boundary (Decision 7).

### 4. Snapshot walk: SOCK_DIAG first, /proc second, completeness per record

Locked by ADR-0010: netlink `SOCK_DIAG` for the socket table, `/proc` for the
`inode → PID` mapping and paths, no eBPF, no reading of stream state. The design
shape:

- Order: the `SOCK_DIAG` dump runs first and gives the connection set a common
  cut; `/proc` resolution follows. TCP states come from the inet_diag reply;
  connected UDP is selected by a non-zero remote endpoint (an unconnected socket
  is the only kind without one).
- The `inode → PID` mapping is built by one walk of `/proc/[pid]/fd/*`
  symlink targets. A socket whose owning process exits mid-walk yields a record
  with no owner — still returned, completeness `process_exited` (SS-2).
- Path resolution is `readlink` on `/proc/[pid]/exe`, short name from the
  basename; `EACCES` → `AccessDenied`; field-level failure → `partial_metadata`.
  No record is dropped because enrichment failed (SS-2).
- The walk is `O(PIDs × FDs)` (ADR-0010 consequence) and the cut is documented as
  best-effort, not a precise instant; mitigations are in Risks.
- Identical output with or without a running session: the snapshot never consults
  the stream's attribution cache or any session state (ADR-0010), which is what
  makes its output reproducible.

Rejected: `/proc/net/tcp` parsing (ADR-0010: no IPv6 parity, text parsing, no
state information); `bpf_iter` (ADR-0010); serving the snapshot from stream state
(unreproducible — ADR-0010).

### 5. Initial synchronisation: attach → walk → stage → merge (SS-6)

The handshake has four phases:

1. **Register buffers, then attach.** The perf buffer is registered before the
   BPF programs attach, so no event can be lost between attach and polling.
2. **Walk.** The snapshot walk of Decision 4 runs. Stream events arriving during
   the walk are staged in a grow-only sync buffer owned by the handshake; the
   dispatcher's delivery gate stays closed.
3. **Merge.** When the walk returns, the snapshot is installed as the
   authoritative initial state; staged events pass through the suppression pass
   and the survivors are enqueued into the bounded queue in timestamp order; the
   gate opens. The timestamp order covers the staged batch only: a late
   walk-window record that arrives after the merge — at most one, because the
   collector reads one record at a time — is routed through the same suppression
   pass and, if it survives, appended at the tail, after the surviving batch;
   SS-6 guarantees its suppression, not a position in the sorted batch, and the
   append is FIFO, approximating event-time order (Decision 3). The merged
   delivery is therefore not a global timestamp sort.

The merge key is the connection's instance identity: the netns pair under
ADR-0009's equivalence rule (both fields zero in the PoC — collection is a
non-goal — so the pair matches trivially for now and the rule is in place for
when collection lands), the protocol, the four-tuple, and the
`ProcessInstanceId`. The snapshot and the stream agree on the instance identifier
by construction: both paths quantise the process start time to the same 10 ms
quantum (ADR-0003), which is what prevents one process from being split into two
records at the boundary (SS-6). Attribution strings are deliberately excluded
from the key — identity is pid + start time; the executable path is enrichment.

The suppression rule is state-based, not time-based: an event is suppressed iff
the snapshot already reflects the state that event transitions into; otherwise it
is delivered. Concretely: `TcpConnectAttempt` is suppressed when the tuple is in
the snapshot in any state; `TcpEstablished` when the snapshot shows it
established; `TcpClose` is always delivered (the snapshot cannot show closed);
`UdpFlowAnnounced` when the snapshot contains the flow; `UdpFlowExpired` always.
A connection that opened and closed entirely inside the walk window is absent
from the snapshot, so its attempt, established and close all survive — delivered
exactly once, in order, with no gap. That gap cannot exist in the other direction
either: attach precedes the walk, so every transition during the walk is captured
in the staging buffer.

Why state-based over time-based: the snapshot cut is a best-effort window, not an
instant (ADR-0010), so there is no single cut timestamp to compare against; and
tolerance-based comparison was already rejected in ADR-0003 as non-deterministic.
A timestamp-window rule would inherit both defects.

`start_sync()` returns the snapshot synchronously and stream events flow through
the callback afterwards — two channels. Why: routing snapshot records through the
bounded queue would make SS-2's "no record dropped" hostage to queue capacity
(it must be structural, not a sizing exercise), and staging through a bounded
queue during the walk would make ADR-0006's "no missed transitions" gate
load-dependent. The grow-only staging buffer makes both guarantees structural;
it is bounded by (walk duration × event rate), finite because the walk is finite,
and it is torn down when the gate opens. The cost is a consumer-facing asymmetry
(snapshot as a return value, events as a callback) — accepted, because `snapshot`
and `monitor` want exactly those two shapes.

The merge logic lives in core, so the fake backend can script boundary races
(open/close during the walk, PID reuse at the boundary) deterministically in the
hermetic suite.

Rejected: single-channel delivery with snapshot records through the queue (SS-2
becomes a sizing exercise); snapshot-first-then-attach (the walk-to-attach gap is
exactly the missed-transition window SS-6 forbids); timestamp-window dedup
(non-deterministic, and no precise cut exists).

### 6. Stream-side attribution: identity in the event, path from the exec-tracepoint cache

Every BPF event carries `(pid, start_boottime)` from the event context via
`bpf_get_current_task_btf` (ADR-0002, ADR-0003) — the instance identity is
self-contained in the event. Path and short name are what needs resolution
without the process being alive (SS-5):

- The `sched:sched_process_exec` tracepoint (named in ADR-0013) populates a
  per-process cache keyed by `ProcessInstanceId` at exec time — the path is
  captured while the process demonstrably exists.
- `sched:sched_process_exit` marks entries for reaping with a grace window, so
  in-flight events of a just-exited process still resolve their path (SS-5's
  short-lived-process scenario).
- Keying by `(pid, start_boottime)` rather than pid is what makes PID reuse
  harmless: a new exec on a reused PID is a new entry, and the old entry keeps
  serving the dead process's in-flight events.
- Processes that predate the session (no exec event observed) fall back to
  `/proc`; if that fails too, the event carries a completeness mark and is
  delivered anyway — enrichment failure never drops a record on the stream path
  either.

Rejected: resolving paths from `/proc` at delivery time (fails for exited
processes — the exact failure SS-5 forbids); carrying path strings in every BPF
event (fixed-size copies into the ring buffer, wasted bandwidth for data captured
once at exec).

### 7. CO-RE BPF pipeline: one artefact, graded attach

Locked by ADR-0013: CO-RE delivery, `bpftool gen skeleton` embedded in
`libsynsight.a`, pinned `vmlinux.h` (kernel 6.8.0-155-generic recorded beside
it), `bpf_core_field_exists()` probes for optional fields, graded attach
(fentry on `udp_sendmsg` — the IPv6 path reaches it through the kernel's
`udpv6_sendmsg` wrapper, so one attach point covers both families — falling
back to kprobe by symbol; tracepoints `sock:inet_sock_set_state`,
`sched:sched_process_exec`, `sched:sched_process_exit`), explicit
`BtfNotAvailable`. Design shape:

- Build pipeline: clang-18 compiles `bpf/*.c` for the BPF target; `bpftool gen
  skeleton` emits the C skeleton header into the build tree; a `src/linux/` TU
  includes it, so the object bytes and the loader live inside the static library
  — no runtime `.o`, no on-target compiler (ADR-0013, SS-14). `bpf/` is
  GPL-2.0-only with SPDX lines on every file (ADR-0002, AGENTS.md).
- Kernel buffer: **perf buffer, not ring buffer** — the perf buffer's
  per-record lost-sample notifications are the `dropped_os_buffer` source
  (SS-9). A ring buffer would be faster but overwrites silently, which SS-9
  defines as a defect.
- Outbound filter: a tuple is reported only if the BPF side observed it pass
  through `SYN_SENT` (a state only `connect()` produces); inbound sockets
  transition `SYN_RECV → ESTABLISHED` and are never marked, so only outbound
  connections are reported (tcp-events spec). The TCP lifecycle events derive
  from `inet_sock_set_state` transitions: the attempt is marked at `SYN_SENT`
  (recording the attempt timestamp) and emitted at the socket's first later
  transition — established, or the teardown of a failed attempt — when the
  local port exists, because the kernel stores `SYN_SENT` before assigning
  it; established at `ESTABLISHED`; close at the first teardown transition,
  not `TCP_CLOSE` specifically — the graceful close path reaches `FIN_WAIT1`
  and never `TCP_CLOSE`, so the first of
  `FIN_WAIT1`/`CLOSING`/`CLOSE_WAIT`/`LAST_ACK`/`TCP_CLOSE` is the close. UDP
  events derive from the `udp_sendmsg` fentry — outbound by construction,
  since only sends fire it.
- The UDP event carries `(pid, start_boottime, four-tuple, ts_ns)` per datagram;
  aggregation into flows happens in user space (Decision 8), not in the kernel.

Rejected: ring buffer (silent overwrite — SS-9); compiling against the target
kernel (no distribution model — ADR-0013); in-kernel UDP flow aggregation
(Decision 8).

### 8. UDP flow model: aggregation in the tracker, expiry on the timer thread

ADR-0008 is authoritative for the flow semantics and the timer thread and is not
re-argued: flow key `(ProcessInstanceId, family, local, remote)`, announced once,
silent refresh, expiry at `last_seen + timeout` timestamped with the deadline,
min-heap of deadlines on the dedicated timer thread, no flush on stop, BOOTTIME
deadlines.

What the design adds: the flow table lives in the core tracker. The BPF side
emits per-datagram events and the tracker aggregates them into flows — the flow
table in core is testable with the fake backend (SS-15), the timer thread needs
user-space state anyway (ADR-0008), and keeping policy (timeout, announce
semantics) out of the kernel matches ADR-0008's rejection of kernel timers.
Expiry events enter the same bounded queue as kernel events, so under
backpressure they are dropped and counted like any event (SS-9), and they
interleave with stream events in FIFO ≈ event-time order (Decision 3). The flow
key includes the `ProcessInstanceId`, so PID reuse creates a new flow rather than
corrupting an old one.

Rejected: an in-kernel flow map with announce events (policy in the kernel, flow
state split across the kernel/user boundary, and the timer thread could not own
deadlines without duplicating state).

### 9. Classification in core (SS-7)

A pure core component: an ordered rule list of `(prefix, force_in | force_out)`
over the documented default categories (loopback, unspecified, link-local,
broadcast, multicast, RFC 1918, ULA, public). Defaults apply when no forced rule
matches; a forced rule overrides the default for its range regardless of the
category — matching the address-classification spec's scenarios. IPv4-mapped
IPv6 addresses are classified as their IPv4 equivalent. `is_external` is computed
once per record by core and carried on both snapshot records and events, so the
two views classify identically.

Rejected: classification in the backend (the logic would be duplicated on both
attribution paths and untestable without a kernel); classification in the BPF
program (policy in the kernel, hard to update, and the snapshot path could not
use it — two implementations of one rule).

### 10. CLI: thin adapter over the public API

`check`, `snapshot`, `monitor` and `sync` are each a thin adapter: the CLI calls
only the public API, never backend internals. That is what keeps `check`'s
"no session started" scenario honest, and it means the CLI exercises the same
surface a consumer gets — a CLI that reached past the API would hide API gaps.
Design points:

- Output: machine data on stdout, diagnostics on stderr; human-readable and JSONL
  modes. JSONL mirrors the record structs field-for-field and carries `ts_ns`,
  the derived `wall_ts_ns` and the clock anchor per ADR-0003, so an offline
  report can be rebuilt.
- Exit codes: 0 success; 1 operational failure; 2 usage error; 3 unsupported
  host/privileges. A `PartialCapability` start exits 0 with a stderr diagnostic —
  the session runs, degraded, per ADR-0013.
- `check` performs read-only probes only — BTF presence, the effective capability
  set, the `unprivileged_bpf_disabled` / `perf_event_paranoid` sysctls,
  tracepoint availability — and never loads or attaches a program (cli spec).
- `sync` is `start_sync()` plus a short observation window and an agreement
  report: every delivered event is checked against the snapshot under the
  Decision 5 suppression rule, and identity agreement is verified per-record
  (ADR-0009).

Rejected: `check` implemented as a trial start (violates the no-side-effect
scenario); a bespoke JSONL schema diverging from the record structs (two formats
to maintain, guaranteed drift).

### 11. Bench: measurement protocol first, numbers second

`bench/` holds a load generator that produces synthetic outbound TCP/UDP activity
with known counts, and a harness that samples the six NFR metrics over defined
windows. The generator's own record count must reconcile with
delivered + dropped — ADR-0006's invariant, which doubles as the generator's
correctness check and as the detector of the boundary tail Decision 3
names: an unbalanced run is reported as such in the protocol (`balanced:
false`, with `residual_note` naming the cause), and the harness exit code
gates on explainability — 0 when the reconciliation balances or the only
residual is the documented kernel LOST-record tail under burst overflow,
1 when the residual is unexplained. Every run writes its protocol alongside
the numbers (the instant each metric starts and stops, filters, load
generator, host state, sample size) into `docs/economics/` (ADR-0006). No target values are set by this
change (SS-17); the harness only establishes the baseline and the protocol that
makes a later number meaningful.

### 12. Observability: injected sink, structured records, bounded tail (SS-19)

The why — the post-mortem gap, the rejected alternatives (bundled logger, stderr
spam, a file the library chooses), the three-lever payment model — is ADR-0015 and
SS-19, not this section. This section fixes the API shape and the wiring onto the
seams that already exist. The facility lands as an iteration on top of the
committed slices, before the next backend slice, so the test baseline stays green
(ADR-0015).

**Public types: a new `include/synsight/diagnostics.hpp`.** One domain per header
as today — `connection.hpp` owns the data model, `error_code.hpp` the boundary
results, so diagnostics owns its own (ADR-0014: `.hpp` + `#pragma once`, PascalCase
types, snake_case members, no platform headers — SS-16); the umbrella
`synsight.hpp` picks it up. It holds:

- `DiagnosticsSeverity` — `enum class` over `std::uint8_t` (like the other public
  enums), values ordered `Error < Warn < Info < Debug < Trace`; the ordering *is*
  the threshold semantics for `min_level`.
- `DiagnosticsRecord` — a plain aggregate in the field order SS-19 names: `pid`
  (`std::int32_t`, matching `ProcessInstanceId::pid`), `tid` (`std::uint64_t`, the
  OS thread id), `ts_ns` (`std::uint64_t`, BOOTTIME), `module_id` (`std::string`),
  `function_id` (`std::string`), `severity` (`DiagnosticsSeverity`), `message`
  (`std::string`). Every field is structured and machine-readable; the readable
  message is carried *alongside* the structured fields, never instead of them
  (ADR-0015). The strings are owned copies — a record in the ring never references
  the call site's storage.
- `DiagnosticsSink` — a class with a virtual destructor and
  `receive(const DiagnosticsRecord&)`; the integrator implements it, the monitor
  never owns it. `MonitorConfig` holds a non-owning `DiagnosticsSink*` that must
  outlive the monitor; `nullptr` is the default and the literal no-op — nothing is
  called, behaviour identical to today (ADR-0015).
- `constexpr std::size_t default_diagnostics_ring_capacity = 512;` beside the
  types, the same pattern as `default_queue_capacity` in `monitor_config.hpp` (512
  sits inside ADR-0015's 256–1024 band, named now so the tests can assert the
  tail's bounds).

**The sink contract.** `receive()` may be invoked from any of the three session
threads and from the caller's thread (lifecycle records fire on `start()`/`stop()`'s
thread) — that is why the thread id is a record field — so the sink must be
thread-safe. It is invoked inline at the trace point and must not block: a slow
sink stalls the thread that traces, and for the collector that is the SS-8 failure.
Exceptions are contained and swallowed, never propagated into a library thread —
the same caller-code isolation the dispatcher applies to callbacks. The ring lock
is never held across a sink call (append under the lock, sink after it), so the
record is in the ring before the sink sees it — a hanging or throwing sink cannot
cost the post-mortem artifact, and a sink that calls back into the monitor cannot
deadlock. The sink is invoked only for records that pass all three gates.

**Three levers, composed (ADR-0015).** `MonitorConfig` gains exactly three fields
— `diagnostics_enabled` (`bool`, default `false`), `diagnostics_sink`
(`DiagnosticsSink*`, default `nullptr`), `min_level` (`DiagnosticsSeverity`,
default `Info`) — and the config is captured by value at construction, so the
runtime gate is one branch on a cached bool:

1. Compile-time: the `debug`/`trace` arms of the internal trace macro compile out
   under `NDEBUG` (release) — those levels cost nothing, not even a branch.
   `error`/`warn`/`info` are always compiled in.
2. Runtime: `diagnostics_enabled`. Off, a trace point collapses to one branch on
   the cached bool — no clock read, no ring append, no sink call (SS-19's "no
   trace by default"). A sink configured but disabled is never called.
3. `min_level`: records less severe than `min_level` (i.e. `severity > min_level`
   under the Error < Warn < Info < Debug < Trace order) are dropped at the trace
   point. A `min_level` below a compiled-out level is a no-op, per the ADR's
   consequence: `min_level = Trace` in a release build drops nothing extra
   because the debug/trace call sites do not exist — the runtime threshold never
   re-pays for what the compile step removed.

What the design adds to the ADR: the default `min_level = Info` keeps the tail
useful — the ring is the post-mortem artifact, and admitting debug/trace by
default would rotate the incident-relevant records out of it. The trace point
evaluates in the order compiled-in → enabled → level passes, and only then reads
the clock and builds the record, so a gated-out record costs nothing at all.

**The ring and `diagnostics()`.** A fixed ring of
`default_diagnostics_ring_capacity` records, allocated once when enabled,
overwrite-oldest — bounded by construction (ADR-0006), and the overwrite is the
defined tail semantics, not stream-event loss: it is deliberately *not* counted in
`Stats`, whose counters belong to the event stream (SS-8/SS-9). Capacity is a
fixed constant, not a config field — the three levers are the ADR's payment model.
One mutex guards the ring, held only for the append and for a snapshot copy; a
record is roughly a hundred bytes plus three short strings, so 512 records is tens
of KiB. Every record that passes the gates is appended — with or without a sink —
because the ring is the crash artifact (ADR-0015). The ring lives in core beside
the monitor implementation; the public surface is the record types plus:

`Monitor::diagnostics()` returns the tail as a `std::vector<DiagnosticsRecord>`
snapshot, chronological order, empty when diagnostics are disabled; safe from any
thread and consistent under the ring lock — the same snapshot discipline as
`stats()`. Rejected: iterating the ring in place through an iterator view — user
code would run while the ring mutex is held, stalling trace points and inviting
re-entrancy deadlocks; the copy-once snapshot releases the lock before the caller
sees a byte.

**Clock.** `ts_ns` is `detail::boottime_now_ns()` — the existing CLOCK_BOOTTIME
helper that is the stream's single clock domain (ADR-0003) — read at the trace
point, after the gates pass. No REALTIME and no wall-time string in the record: a
stored wall time reintroduces the NTP-step reordering ADR-0003 rules out.
Consumers derive wall time from `clock_anchor()` exactly as the event stream does
(`wall = wall_ns + (ts_ns − mono_ns)`). `pid`/`tid` come from `getpid()`/`gettid()`
beside the clock helper — the target is Linux-only (ADR-0007), and core already
reads the OS clock directly there, so the platform seam gains nothing for them.

**Trace points: ADR-0015's list, mapped onto the existing seams — no more.** The
module id says which side of the seam traced:

- `"core"` — lifecycle: `start()`/`start_sync()` begin and outcome, `request_stop()`,
  stop completion after the joins (info); thread start and join for the collector,
  dispatcher and timer (info); debug-assert failures (error, traced before the
  assert aborts — e.g. the destroy-from-inside-callback precondition of ADR-0004;
  in release the asserts and their trace sites compile out with `NDEBUG`);
  `dropped_internal_queue` at the discard where the counter increments (Decision
  3's ownership-transfer point), one record per discard carrying the delta — the
  trace fires where the counter increments, so the two can never disagree. Under
  sustained loss that is one record per dropped event, accepted deliberately: loss
  is exactly what an investigation needs at full fidelity, the ring is a bounded
  tail, and `min_level` plus the non-blocking sink contract bound the cost.
- `"linux"` — the graded attach result and the detach at session teardown (info);
  the boundary errors at the point of determination, which are the start
  outcomes: `BtfNotAvailable` (BTF probe) and `InsufficientPrivileges` (capability
  check) as error, `PartialCapability` (degraded attach — the session runs,
  Decision 10 exits 0) as warn; `dropped_os_buffer` when the backend reports a
  non-zero lost-sample delta (Decision 3's delta semantics) — one record per read
  with a non-zero delta, carrying the delta, never one record per lost event.

`debug`/`trace` carry no assigned trace points in this slice; they exist for the
level contract and compile out in release regardless. Rejected:
`std::source_location` to auto-fill the function id — the call-site literal names
the seam the record means (`"Monitor::start"`, `"attach"` at the grading point),
and source_location's default-argument machinery through the trace macro buys only
file:line noise the record contract does not want; a dedicated sink-delivery
thread — a fourth thread beyond ADR-0004's model, plus a hand-off buffer whose
policy is either unbounded (ADR-0006) or lossy for records the inline call
delivers losslessly; `const char*` fields inside the record — the record is a
self-contained value that lives in the ring, is copied into snapshots and is
serialized by integrators, so it owns its strings.

**The humanize tool.** `scripts/trace-humanize.py` converts a JSONL trace dump to
human-readable wall time: one header record carrying the clock anchor, then records
carrying `ts_ns`, mapped via `wall = wall0 + (ts_ns − mono0)` (ADR-0003). It is a
repository script, not a library responsibility — the library never writes a file
(ADR-0015's rejected alternative). The CLI's JSONL dump format — header record with
anchor plus product/version/os/arch — is a slice-5 concern; this decision fixes
only the input contract both sides share.

## Risks / Trade-offs

- [Risk] The `/proc` walk dominates snapshot cost — `O(PIDs × FDs)` means
  hundreds of milliseconds and a wide best-effort window on a busy host.
  → Mitigation: socket-first ordering gives the connection set a common cut;
  parallel directory traversal and cached listings (ADR-0010's named
  mitigations); the cut is documented as best-effort; snapshot duration is one
  of the six measured metrics, so the cost is visible rather than assumed.
- [Risk] The kprobe fallback is fragile where tracepoints are not — a symbol can
  be inlined, renamed, or rejected by LSM policy, breaking UDP attribution on
  some kernels (ADR-0013 consequence).
  → Mitigation: graded degradation — attach failure yields `PartialCapability`,
  TCP monitoring still runs, and `check` reports which path was taken; kprobe is
  the fallback, fentry the primary.
- [Risk] A third thread (UDP expiry) adds state, one more join path, and a leak
  vector.
  → Mitigation: it never calls user code (ADR-0008), it joins under the same
  stop contract as the other threads (ADR-0004), and its wake rate is bounded by
  `flows / timeout`, not by flow count.
- [Risk] The shared-VPS measurement host skews the NFR numbers — a latency or
  CPU figure measured here partly measures the neighbour.
  → Mitigation: baselines, not gates (ADR-0006); the written protocol records
  host state so a later reader can tell a code regression from a noisy
  neighbour; acceptance rests on the functional invariants, which hold
  independent of the host.
- [Risk] Two attribution code paths (netlink + `/proc` versus BPF event context)
  can drift apart.
  → Mitigation: identity is pid + quantised start time on both paths by
  construction (ADR-0003), so a divergent path implementation still agrees on
  the key; the `sync` e2e compares the views mechanically; completeness marks
  cover the cases where one path can resolve what the other cannot.
- [Risk] Pinned `vmlinux.h` staleness: a field the pinned header lacks becomes a
  silent zero at runtime.
  → Mitigation: the source kernel is recorded next to the file and regeneration
  is a visible diff (ADR-0013); `bpf_core_field_exists()` probes make optional
  fields degrade explicitly.
- [Risk] Queue sizing: too small → loss under burst; too large → memory.
  → Mitigation: capacity is caller-configurable; every drop the system observes
  is counted per cause, and drops the kernel never reports surface as the
  bench's reconciliation residual (Decision 3), so a misconfiguration is
  visible, not silent (SS-9); the bench measures loss against capacity.
- [Risk] The sync staging buffer grows with (walk duration × event rate).
  → Mitigation: finite because the walk is finite, torn down at gate-open; a
  slow walk shows up in the snapshot-duration metric and is a walk problem, not
  a sync problem.

## Migration Plan

Not applicable — this change builds greenfield code on an empty `src/linux/` and
`bpf/` and a placeholder-only `src/core/`; there is no existing behaviour to
migrate.

## Open Questions

- Default bounded-queue capacity. Any capacity satisfies the invariants (loss is
  counted, so no capacity is silent); the default constant is best set after the
  first bench round rather than guessed now. This changes a constant, not the
  specs, the approach, or the task breakdown.
- Human-readable output layout of the CLI (column order, truncation). JSONL is
  the contract; the human format is cosmetic and can be settled during
  implementation.
