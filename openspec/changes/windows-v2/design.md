# Design: Windows v2 — the ETW event stream backend

## Context

ADR-0018 gated the Windows event stream on an attribution spike; the spike
(`windows-attribution-spike`, archived 2026-12-17) returned **GO — outcome 1,
achievable with caveats**, and its findings record
(`../windows-attribution-spike/reference/findings.md`) is the ground truth this
design builds on: one provider (`Microsoft-Windows-Kernel-Network`) covers the
whole TCP lifecycle with an owner PID on every opcode, the temporal join works,
and `(PID, CreateTime)` converges bit-identically with the snapshot. The scope
is locked in proposal.md (Decisions 1–5, owner-confirmed); this document
records **how** the stream is built and lands the six design questions the
spike deliberately deferred. It does not re-argue scope.

Constraints that shape the design (established in the ADRs, referenced
throughout and not re-argued here):

- The seam (`src/core/platform_backend.hpp`) is the only entry point: the
  Windows stream produces the **same** `BackendRecord` values the Linux backend
  produces (`TcpTransition{Attempt,Established,Close}` | `UdpDatagram`), so the
  core is untouched by construction (ADR-0007).
- One clock domain in events, suspend-survival, wall time derived from an
  anchor and never stored, `CLOCK_REALTIME` never reaching `NetworkEvent`
  (ADR-0003). On Windows the stored monotonic base is `QueryInterruptTime` —
  100 ns since boot, documented to advance through sleep — and QPC was
  **rejected as that base** (ADR-0019). The ETW session's capture clock,
  however, is QPC; Decision 2 resolves exactly how one becomes the other, so
  no "design says QPC, ADR says no" contradiction survives (the windows-v1
  lesson, and the spike's Reconciliation 1, which explicitly handed this
  question to this change).
- `tcp-events`: outbound only, attempt → establishment → close in order,
  failed attempts reported with no establishment, repeated establishment not
  re-reported, close always reported. `udp-flows`: outbound datagrams
  aggregated by the core; the backend emits one `UdpDatagram` per send.
- Enrichment failure marks a record, never drops it (SS-2); kernel-side loss
  is never silent (SS-9) — the seam's `dropped_os_buffer()` carries it.
- Elevated execution is the accepted posture (owner, 2026-12-16); the library
  never self-elevates and is a passive consumer of the ambient token
  (ADR-0018/0020).
- C++ style per ADR-0014/0017; `include/synsight/` stays platform-free
  (ADR-0007); the parser/transport split that made the windows-v1 IP Helper
  parsers verifiable on Linux CI is the model for the ETW decoders.

The spike's five corrections to the reference doc (findings.md) are adopted
as facts: the events are `KERNEL_NETWORK_TASK_TCPIP` / `KERNEL_NETWORK_TASK_UDPIP`
(data-plane, per-segment — the distinction is the `Opcode` field, not the task
name); failed attempts ARE visible in `Kernel-Network`; `Disconnect issued`
carries a non-zero PID for the normal case; `ProcessSequenceNumber` is present
on both `ProcessStart` and `ProcessStop`; `CreateTime` is already the raw
100 ns FILETIME, which falsifies the windows-v1 Decision 4 rationale
parenthetical (the 10 ms `ProcessInstanceId` quantisation is unaffected — it
is a downstream normalisation, not a convergence requirement).

## Goals / Non-Goals

Design-level goals:

- A real ETW stream behind the seam with **no public API change**: the core,
  the data model, the JSONL schema and the Linux path are untouched.
- Everything decidable without a Windows host is a pure function tested on
  Linux CI against byte fixtures: the payload decoders, the QPC→ns clock
  conversion, the connection state machine and the process cache (with
  injected clocks). Everything that can only be wrong on Windows (live API
  behaviour) sits behind a thin transport exercised through the human bridge
  (the windows-v1 task-4.3 pattern) — which is also where the spike's
  residuals are measured (Decision 6).
- Loss is never silent and attribution never fabricates: `EventsLost` reaches
  `dropped_os_buffer()`; an unresolvable owner is a marked record or a
  documented drop-by-rule (Decisions 3–5), never a guessed process.
- The stream's `ts_ns` lands in the `QueryInterruptTime` domain, so the
  core's wall anchor and the `wall = wall0 + (mono − mono0)` formula are
  unchanged (ADR-0003/0019).

Non-goals:

- No new ADR. Privilege was settled by the owner in the spike and the clock
  base stays ADR-0019; the QPC→`QueryInterruptTime` translation is a
  change-internal decision and lives here (the proposal's "ADR-0021 if it
  warrants" branch is not taken — nothing new is cross-cutting).
- No self-elevation, no client+service split, no kernel driver, no
  `Microsoft-Windows-TCPIP` provider (the spike showed `Kernel-Network` alone
  carries the full lifecycle including failed attempts — proposal Decision 1).
- No Win7/WinXP surfaces (ADR-0018); no changes to the snapshot path beyond
  sharing one pure function (Decision 5).

## The pipeline

One real-time ETW session (QPC session clock, `ClientContext = 1`), two
providers (`Kernel-Network`, `Kernel-Process`), one consumer:

```
  session (QPC) ──EVENT_RECORD──► pure payload decoders ──► state machine ──┐
        │                             (opcode → kind,     (Decision 3/4)    ├─► BackendRecord
        │                              PID/addr/port)                        │      (seam)
        └────────────────────────► process cache ───────────────────────────┘
                                   (temporal join, tombstone; Decision 5)
```

The collector thread blocks in `ProcessTrace` (the real-time consumer's
delivery model); the `EventRecordCallback` decodes each record and appends to
the pending deque the seam's `next()` drains. `close()` issues
`ControlTrace(TRACE_CONTROL_STOP)`, which unblocks `ProcessTrace` promptly;
`next()` then drains and returns false (the seam contract, the same shape as
`BpfStreamSource`). Housekeeping — tombstone reaping and the periodic
clock re-anchor — runs at a 1 s cadence (the Linux consumer's
`reap_interval_ms` precedent) from a companion timer, since `ProcessTrace`
itself has no idle wake.

All decoding, the state machine and the cache are pure, platform-free
components with injected time; the only Windows-only code is the session
lifecycle (create, enable, open, control) and the two seeds (`NtQuerySystemInformation`,
`QueryPerformanceCounter`/`QueryInterruptTime`).

## Decisions

### 1. Clock translation: QPC session timestamps → the `QueryInterruptTime` product domain

**The problem.** The ETW session stamps every `EVENT_HEADER.TimeStamp` in the
session clock, chosen at `StartTrace`. The spike ran QPC (`ClientContext = 1`)
because one monotonic domain shared by both providers is what makes the
temporal join well-defined (spike design, Reconciliation 1). The product,
however, stores `ts_ns` in the `QueryInterruptTime` domain (ADR-0019), and the
seam's `ts_ns` fields are the product domain — the core must never see QPC.

**Options weighed.**

- **(a) A QPC↔`QueryInterruptTime` anchor, read at session start, with
  `QueryPerformanceFrequency`** — a linear map `interrupt_ns(t) = IT0 +
  (t − QPC0) · 1e9 / qpf`, applied per event at decode. Both reads are cheap
  user-mode reads; QPC is the most accurate counter Windows exposes
  (invariant-TSC backed, ~0.1–1 µs on the support target); the frequency is
  fixed at boot (Win7+) and equals the session's `LogfileHeader.PerfFreq`.
- **(b) The record's system-time field** — `EVENT_HEADER.SystemTime` is only
  meaningful when the session clock is system time; in QPC mode it is not
  usable. Even if it were: wall time in events is exactly what ADR-0003
  rejected (NTP steps corrupt ordering and dedup). Rejected.
- **(c) Set the session clock to system time (`ClientContext = 2`) and
  translate at the edge** — wall time becomes the capture clock: NTP steps
  break within-stream ordering and the temporal join, and wall-stamped events
  contradict "wall time is derived, not stored" by construction. Rejected.
- **(d) Emit raw QPC into `ts_ns`** (no translation) — QPC becomes the stored
  base, directly contradicting ADR-0019's rejection of QPC for that role
  (not specified to advance across suspend). This is precisely the
  contradiction class Reconciliation 1 quarantined. Rejected.
- **(e) Translate at the core edge, outside the backend** — the seam's
  contract (`ts_ns` in the product domain) is what keeps the core
  platform-free; moving the translation past the seam would put QPC into
  `NetworkEvent` and platform knowledge into the core. Rejected (ADR-0007).

**Chosen: (a), with three refinements that make the map honest.**

1. **Anchor read.** Immediately before the providers are enabled (events can
   only be stamped after enable, so the anchor precedes the first possible
   event): read the pair twice — `(QPC0, IT0)` and `(QPC1, IT1)` — verify the
   two pairs agree linearly within a small bound (|(IT1−IT0) −
   floor((QPC1−QPC0)·1e9/qpf)| ≤ 1 ms), and take the first pair. The double read
   bounds the read skew to microseconds and detects an anchor straddling a
   suspend episode. `qpf` comes from `QueryPerformanceFrequency()`, and the
   live verification cross-checks it against the session's `PerfFreq`.
2. **Suspend.** QPC is not specified to advance across suspend (ADR-0019's
   reason for rejecting it as the base). During suspend a real-time session
   delivers nothing, so no event is mistranslated while asleep; the hazard is
   the window after resume, where the stale linear model is short by the
   suspend duration. Two mitigations, plus an invariant: (i) re-anchor on
   resume via `PowerSettingRegisterNotification` (no window needed); (ii)
   re-anchor periodically on the 1 s housekeeping cadence, which also bounds
   slow QPC↔interrupt-time drift (both counters are typically TSC-derived on
   22H2; in the pathological HPET-backed-QPC case the cadence bounds the
   error to sub-ms); (iii) the invariant backstop — a decoded `ts_ns` is
   clamped to be non-decreasing (`max(translated, last_emitted)`), so the
   stream can never run backwards regardless of anchors. Re-anchoring only
   affects subsequent events; the map is applied per event at decode.
3. **Arithmetic.** `delta · 1e9 / qpf` overflows 64 bits for sessions of
   minutes (10 MHz · 30 min · 1e9 ≈ 1.8e19 > 2^63). The conversion is a pure
   function using a 128-bit intermediate (`_umul128`/`_udiv128` under MSVC),
   fixture-tested on Linux including the boundary.

**Where the join happens.** The process cache's interval containment compares
**QPC to QPC** (both providers share one session clock domain); translation to
the product domain is applied once, at `BackendRecord` emission. This keeps
the join exact (no round-trip through a translated domain) and is what makes
the spike's unmeasured "QPC interval containment" real — the native consumer
reads `EVENT_HEADER.TimeStamp` directly (Decision 6).

**Reconciliation with ADR-0019.** ADR-0019 rejects QPC *as the stored
monotonic base*; the stored base here remains `QueryInterruptTime`, unchanged.
QPC's role in this design is a **session-local capture clock** — selected at
`StartTrace`, stamped by the kernel, translated at decode before anything
crosses the seam. ADR-0019 is untouched; ADR-0003's model (one domain,
suspend survival, wall derived not stored) is satisfied in the product
domain. The spike's Reconciliation 1 recorded exactly this layering; this
decision lands the translation it deferred.

**Accuracy/precision consequence (stated, not assumed).** Within-stream
ordering and inter-event deltas: QPC precision (~0.1–1 µs on invariant-TSC
hardware). Absolute placement in the `QueryInterruptTime` domain: anchor read
skew (µs, bounded by the double read) plus QPC↔interrupt-time drift
(sub-ppm when both are TSC-derived; bounded by the 1 s re-anchor cadence in
the worst case). Across suspend: correct after the resume re-anchor, with
monotonicity guaranteed by the clamp. Event ordering across CPU buffers is
arrival order — the same class as the Linux perf-buffer consumer; the core
tracker remains the ordering/dedup authority, as on Linux.

### 2. Direction determination: attempt-annotated outbound

`tcp-events` requires "only outbound observed". Of the
`KERNEL_NETWORK_TASK_TCPIP` opcodes the spike verified, `Connection attempted`
(SYN_SENT) is outbound by definition; `Connection accepted` fires for both
inbound (a listener completing a handshake) and outbound (the client's
handshake completing). The spike verified the payload carries `PID`, `saddr`,
`daddr` and the opcode — and that `connid` was **0 in every captured event**.

**Options weighed.**

- **(a) Attempt-annotated: an accept is outbound iff a prior
  `Connection attempted` with the same four-tuple and payload PID is recorded
  in the state machine's table.** Deterministic,
  uses only spike-verified payload facts, and matches the Linux semantics:
  the Linux backend reports only transitions it observes from the attempt
  onward (the BPF state-change hook), so an established connection whose
  attempt predates the session is not reported there either. An
  un-attempted accept is dropped.
- **(b) No direction filter (report every accept)** — emits inbound
  connections, a direct violation of the scenario. Rejected.
- **(c) Port/endpoint heuristics** (ephemeral ranges, listener-port
  knowledge) — unverified on the spike's captures, fragile against
  multi-homed hosts and non-default ranges. Rejected on principle: this
  design consumes only spike-verified payload facts.
- **(d) `connid` as the discriminator** — refuted by evidence (`connid == 0`
  in every event). Excluded from any role, including the state-machine key
  (Decision 4).

**Chosen: (a).** The rule, stated precisely: an accept is outbound iff the
attempt table holds an entry with the same key `(local addr, local port,
remote addr, remote port, PID)` whose most recent `Attempt` precedes it and
whose lifecycle is still open. The rule names no `Reconnect attempted`
opcode: the live captures showed a reconnect re-emits `Connection attempted`,
and `Reconnect attempted` was never observed on this platform (Decision 3
records it as unverified surface). Inbound connections therefore produce no
record at all: their accepts find no attempt and are dropped, which is the
spec's own outcome ("outside the scope … not reported as an outbound
event").

**The failure mode is deliberately conservative.** An outbound accept whose
attempt predates the session, or was lost in an ETW buffer overflow, is
classified inbound and dropped. Dropping is the correct side of the
asymmetry: reporting an inbound connection as outbound violates the spec,
while an under-reported outbound accept is a scope consequence shared with
the Linux backend (a connection that established before the session has no
observed attempt, and `tcp-events` requires the attempt to precede the
establishment anyway). On `EventsLost` the attempt table is flushed, because
a lost attempt makes annotation unreliable in exactly this direction
(Decision 4).

### 3. The connection state machine

**Opcode → `BackendRecord` map.** The task and opcode numbers are
live-verified (the slice-4 capture, Win10 22H2 build 19045: the
Kernel-Network manifest plus `logman`/`tracerpt` named and `-lr` renders over
the HTTPS, explicit connect+close, RST+reconnect and UDP captures, matched
by payload signature and event counts). `KERNEL_NETWORK_TASK_TCPIP` is task
10, `KERNEL_NETWORK_TASK_UDPIP` is task 11; the TCP rows below are task 10
and the UDP rows task 11.

| Opcode | Record | Notes |
| --- | --- | --- |
| `Connection attempted` (12) | `TcpTransition{Attempt}` | Every occurrence — a failed attempt is reported as the attempt and nothing more (`tcp-events` "Failed attempt": no establishment follows). Projected `TcpState::SynSent`. |
| `Connection accepted` (15) | `TcpTransition{Established}` | Only when attempt-annotated (Decision 2) and not yet reported in the current lifecycle. Projected `Established`. |
| `Disconnect issued` (13) | `TcpTransition{Close}` | Always reported, even after a prior close (no dedup flag). Projected `Closed`. |
| `Data sent` (10) / `Data received` (11) / `Protocol copied data on behalf of user` (18) | — | Consumed; no lifecycle transition. `Protocol copied data on behalf of user` is a data-path event this design did not previously name; it is classified consumed on the same basis as the other data events. |
| UDP `Data sent over UDP` (42) | `UdpDatagram` | One record per event; the core aggregates flows (udp-flows). Projected `TcpState::Unknown` (the Linux projection). |
| UDP `Data received over UDP` (43) | — | Consumed; see the brief-vs-spec note in the report: `udp-flows` is outbound-only and the Linux backend emits only the send path. |

**`Reconnect attempted` — unverified surface, deliberately outside the map.**
Not observed in any live capture (normal HTTPS, explicit connect+close,
RST+reconnect cycles, UDP): its numeric value and even its existence on this
platform are unconfirmed. The state machine does not depend on it — a
reconnect re-emits `Connection attempted` (12), and a fresh attempt already
resets `established_reported = false` (below), so the lifecycle reset needs
no Reconnect opcode. No numeric value is assigned and nothing consumes it;
it is carried as unverified surface (Decision 6) rather than assumed to
exist.

The fixed `TcpState` projections are a documented fidelity note: the Linux
close carries the state the kernel entered (`FIN_WAIT1` etc.); ETW's opcode
does not expose it, so `Closed` is the fixed projection and the field's
purpose (snapshot/stream comparability of identities) is unaffected.

**The per-connection key.** `(local addr, local port, remote addr, remote
port, PID)`, with the address family implicit in the addresses (a
v4-mapped-v6 address is its own key — Decision 6). `connid` is deliberately
absent (spike: 0 in every event). Direction is not an explicit key
component: every entry is outbound by construction, because only attempted
connections enter the table. The payload's `PID` is authoritative for the
key — the spike refuted the reference doc's "PID=0 on close" hypothesis for
the normal case, and `EVENT_HEADER.ProcessId` is never consulted (the spike
declared it moot for the same reason).

**Dedup and always-close.** Each entry carries one flag, `established_reported`.

- An `Attempt` sets `established_reported = false`: a fresh lifecycle begins.
  Initial attempt and retry alike — the reset does not run through a
  `Reconnect attempted` opcode (unobserved and unconfirmed on this platform;
  a retry is a fresh `Connection attempted` (12), see the map note above).
- An accept reports `Established` only when the flag is false, then sets it.
  A second accept with no intervening attempt — the spec's "repeated
  establishment" — is swallowed.
- A `Disconnect` reports `Close` unconditionally: the spec's "close is
  always reported, even after a prior close" is held by having **no**
  close-dedup flag. A close does not evict the entry, so a later duplicate
  close on the same tuple still finds it.

**Bounded state and eviction.** The table is capacity-bound (16 384
entries — ~1–2 MB; orders of magnitude beyond realistic concurrent outbound
connection counts, and the spike's 500-curl load is trivial against it).
Eviction order under pressure: (1) closed entries — oldest first; (2)
never-established (failed-attempt) entries — safe to evict because a late
accept always has a recent attempt: a retry after RST or failure re-emits
`Connection attempted` (12), which opens a fresh lifecycle before the accept
(no `Reconnect attempted` opcode was observed on this platform — the map
above);
(3) oldest active entries, last. The always-close guarantee holds for every
connection the table holds; eviction of a closed entry under pathological
pressure can drop a later duplicate close, and that trade-off is recorded in
Risks — bounded memory is a hard requirement, the guarantee is bounded by
the capacity, and the capacity makes the loss pathological.

**`EventsLost`.** A session loss makes the attempt table unreliable (a
missed attempt misclassifies its accept as inbound — the over-drop side,
never the violation side). On a non-zero loss: accumulate the delta into the
backend's dropped counter (`dropped_os_buffer()`, SS-9 — one trace record per
non-zero delta, the Linux `PERF_RECORD_LOST` shape) and **flush the attempt
table**: accepts after a loss must be re-annotated by post-loss attempts.
Tracked attribution is never fabricated (Decision 5).

### 4. The process cache and attribution

**Seed (the reference-doc §4 caveat the spike hit).** `Kernel-Process` sees
only processes started **after** session start — exp4's first failed hand-run
missed the long-lived process for exactly this reason. The cache is therefore
seeded at session start via `NtQuerySystemInformation(SystemProcessInformation)`:
`(PID, CreateTime, ImageName)` for every live process, the same
`EPROCESS.CreateTime` source both sides read (findings, correction 5). The
public `winternl.h` `SYSTEM_PROCESS_INFORMATION` is a reserved-bytes stub
with no `CreateTime` member — the real layout is written by the kernel but
not declared publicly — so the seed declares a private
`SystemProcessInfoHead` with the real x64 head layout (`CreateTime` at byte
32, `ImageName` at 56, `UniqueProcessId` at 80) pinned by `static_assert`: a
layout surprise fails the build instead of reading the wrong bytes.
Ordering: providers are enabled **before** the seed; a process born in the
gap appears twice (its `ProcessStart` event and the seed row) and the
`(PID, ProcessSequenceNumber, CreateTime)` key dedups it; a process that died
in the gap is covered by the cache-on-stop rule below. Seeded entries have no
`ProcessStart` event, so their lifetime's lower bound is the session start;
the upper bound is their `ProcessStop`, if one arrives.

**Maintenance.** `Kernel-Process` EventID 1 (`ProcessStart`) and EventID 2
(`ProcessStop`), fields `ProcessID`, `ProcessSequenceNumber`, `CreateTime`,
`ImageName` — spike-verified present on every event (500/500 start+stop
pairs, `EventsLost == 0`). The key is the triple `(PID,
ProcessSequenceNumber, CreateTime)` (findings, correction 4): PID keys the
lookup, the sequence number and creation time disambiguate reuse. PID reuse:
a new `ProcessStart` replaces the live instance; the old instance is retained
only while its tombstone is active, so a PID maps to a small candidate list
(usually one entry). A `ProcessStop` for an unknown PID still inserts a
tombstone entry — `ProcessStop` carries `CreateTime` and `ImageName`, so
late-arriving network events of that process can still join and attribute.

**The temporal join.** A network event `(PID p, QPC t)` looks up the
candidates for p and selects the instance whose lifetime contains t:
`Start.QPC ≤ t ≤ Stop.QPC` — compared in the **session's native QPC domain**
(both providers share one session clock; Decision 1 translates only at
emission). Seeded entries use session start as their lower bound. A payload
PID of 0 never resolves through the cache: the PID-0 System-Idle seed row
would otherwise swallow the socket-outlives-process fallback below, so such
events go straight to the fallback or the un-attributed mark. This is the
full containment check the spike could only approximate
(`tracerpt` exposes wall `TimeCreated`); the native consumer reads
`EVENT_HEADER.TimeStamp` and the live verification measures it (Decision 6).

**Tombstone.** `ProcessStop` does not evict; an entry is held until the
stream's event horizon passes `Stop.QPC + W`. The horizon is the maximum QPC
observed so far, or the current `QueryPerformanceCounter` value when the
stream is idle (same domain). The tombstone exists for two reasons: per-CPU
buffer flush skew (network events stamped before the stop arrive after it),
and inter-provider stamp fuzz within the session — `W` absorbs both. `W` is
provisionally **15 s in QPC ticks** (the conservative end of the spike's
5–15 s window) and is replaced by the measured skew in the live verification
(Decision 6). Reaping rides the 1 s housekeeping cadence (the Linux
`reap_exec_cache` pattern).

**Attribution output.** `PID` → `ProcessInfo{instance{pid,
quantise_creation_time(CreateTime)}, exe_path = ImageName, short_name =
basename(ImageName)}`. The 10 ms quantum is windows-v1's
`quantise_creation_time` rule (FILETIME → Unix ns, quantised down); exp4
proved the raw `CreateTime` values converge bit-identically, so the
quantised `ProcessInstanceId` converges by construction — the product
identity keeps ADR-0003's quantum, unchanged. The function moves from
windows-v1's anonymous namespace into a shared pure TU so the snapshot
backend and the stream use one rule (a mechanical edit of
`windows10_backend.cpp`, the snapshot's only touch).

**Socket outlives its process (the spike's unexercised edge).** A
`Disconnect issued` whose payload PID does not resolve (no live instance, no
active tombstone — the case where the reference doc predicted PID 0/system):
- **Tuple-correlation first.** The state machine's table is keyed by the
  five-tuple (Decision 3); the fallback lookup matches the endpoints only,
  ignoring the PID — a four-tuple lookup — and attributes the close with the
  attempt-time attribution stored on the entry it finds. Never dropped. The
  key split's consequence: a close whose payload PID is 0 does not mark the
  matching attempt entry (keyed with a non-zero PID) closed.
- **Mark-un-attributed second.** If the tuple is untracked too, the close is
  emitted with pid 0 and `Completeness::ProcessExited` — the same mark the
  snapshot uses for its pid-0 rows (windows-v1 Decision 2) — never dropped.
  The tension with "only outbound" is real (a fully-unknown disconnect may be
  inbound) and is recorded in Risks: the never-drop instruction wins, and the
  mark makes the uncertainty visible instead of silent.

**Loss.** `EventsLost` (i) accumulates into `dropped_os_buffer()`; (ii)
flushes the attempt table (Decision 3); (iii) never fabricates: an
unresolvable event carries the un-attributed mark, never a guessed process —
the reference doc's "explicit degradation flag, never a silent substitution"
(§3.4), surfaced through the existing SS-9 counter.

### 5. Privilege posture

- **Elevated required; unelevated `start_stream()` → `InsufficientPrivileges`.**
  The spike's experiment 1 is the evidence: unelevated provider-enable fails
  with access-denied, and the failure shape is a **hollow session** — a
  session that reports running with no providers attached and no events, the
  "silent event-less success" the Pass criterion names. The native consumer
  therefore never has this failure mode: `EnableTraceEx2` per provider is an
  explicit call whose return code is the discriminator. `ERROR_ACCESS_DENIED`
  on any start/enable step stops the session (no hollow session is left
  running) and returns `ErrorCode::InsufficientPrivileges` — the existing
  convention, the same code the windows-v1 stub returned; its meaning
  narrows from "no stream path on this host" to "the stream needs an
  elevated token". Any other start/enable failure takes the same boundary
  path (the frozen `ErrorCode` set has no operational-failure value; the
  windows-v1 `take_snapshot` precedent).
- **Never self-elevates** (ADR-0018/0020, unchanged): no
  `AdjustTokenPrivileges`, no UAC prompt, no elevation manifest in the
  library; the ambient token is consumed as-is. The CLI's `monitor`/`sync`
  run the stream when the ambient token is elevated and otherwise keep the
  documented exit-3 + stderr diagnostic (the `cli` delta; the existing
  refusal path in `src/cli.cpp` becomes elevation-conditional instead of
  unconditional), without starting a session. `check` reports
  `stream_supported` as the probe's measured elevation (the
  `windows10_probe` field stops being the compile-time `false` it is today),
  while `snapshot_supported` stays true (ADR-0020).
- **Granularity vs Linux — documented, not accidental.** Linux grants the
  stream per-binary minimal file capabilities (`cap_bpf, cap_perfmon, …`,
  ADR-0005, `scripts/apply-caps.sh`); Windows elevation grants a coarse
  Administrator token to the **whole process** — there is no per-subject
  equivalent, and every thread of the elevated CLI runs elevated, not just
  the stream. This is a consequence of the owner-accepted posture
  (2026-12-16), recorded here exactly so it reads as a decision's
  consequence, not an oversight (the windows-v1 lesson).

### 6. Spike residuals — carried, with how windows-v2 resolves each

- **QPC interval containment — now real, and load-bearing.** `tracerpt` could
  not expose `EVENT_HEADER.TimeStamp`; the native consumer reads it directly.
  The live verification re-runs the exp3 shape (a rapid short-lived-process
  corpus) with the native consumer and measures, per network event,
  `NetEvent.QPC ∈ [Start.QPC, Stop.QPC]`, the maximum out-of-interval skew,
  and `EventsLost == 0`. The gate restates the spike's placeholder Pass
  criteria as the concrete acceptance threshold (proposal Open Questions):
  ≥ 99.5% containment-join success with zero false attribution, and the
  measured skew recorded in `tasks.md`. The measurement **sizes W**
  (Decision 4's tombstone): `W = max(measured skew, stamp fuzz)` capped at
  the spike's 15 s window, replacing the provisional value.
- **Unpinned payload layouts — the v4 network layout is now live-pinned; the
  still-unpinned set is v6, the Kernel-Process tail, and the Reconnect
  opcode.** The design is family-agnostic by construction: decoders project
  both families losslessly into `IpAddress` (v4 in `bytes[0..3]`, v6 in all
  16, v4-mapped-v6 kept canonical `::ffff:a.b.c.d` — the `connection.hpp`
  convention the windows-v1 IP Helper parsers already implement), the
  state-machine key includes the family, and the direction rule is
  family-independent. The slice-4 live capture (the human-bridge task, Win10
  22H2 build 19045) pinned the **v4 network-event layout per opcode** — the
  field sets recorded in Decision 3: the base
  `PID, size, daddr, saddr, dport, sport, seqnum, connid` shape (data
  received, disconnect, protocol-copied-data, and both UDP opcodes),
  `Data sent` adding
  `startime, endtime`, and `Connection attempted`/`accepted` carrying the
  extended `mss, sackopt, tsopt, wsopt, rcvwin, rcvwinscale, sndwinscale`
  tail before `seqnum`/`connid` — together with the **task and opcode
  numbers** (TCPIP task 10, UDPIP task 11; opcodes per the Decision 3 map).
  The captured bytes become the fixtures the Linux-run decoder tests consume.
  Still specified-but-unpinned — not observed in any live capture,
  manifest-specified and semantically corroborated only: the **v6
  network-event layout**, the **Kernel-Process tail** (the UnicodeString
  length-prefix encoding, the SID blob shape, the `ProcessSequenceNumber`
  position/type), and the **`Reconnect attempted` opcode value** (never
  observed; unconfirmed on this platform — Decision 3). Those three are
  pinned by a further live-fixture capture the next time the human bridge is
  available; until then they are treated as specified-but-unpinned.
- **Tombstone sizing — measured, not assumed** (above).
- **`Performance Log Users` and Windows 11 — carried as residuals.** Untested
  in the spike; the verified floor is Administrator on Win10 22H2. The
  verdict says they do not block the GO; they stay recorded here so they are
  not silently dropped, and the live-verification task notes them as
  unverified surface.
- **`connid == 0`** — adopted as the key-exclusion caveat (Decisions 2, 3).
- **The seed caveat** — adopted as the `SystemProcessInformation` seed
  (Decision 4).

## Risks / Trade-offs

- **[Risk] QPC↔interrupt-time drift, and the suspend window.** The two
  counters are independent sources; the anchor corrects the offset at
  session start, drift accumulates until the next refresh.
  → Mitigation: 1 s re-anchor cadence + resume notification + the
  non-decreasing clamp (Decision 1). The clamp guarantees the stream never
  runs backwards; post-resume events before the first re-anchor are the
  residual inaccuracy window (ms-scale with the notification).
- **[Risk] Attempt-annotation over-drops** outbound accepts whose attempt
  predates the session or was lost.
  → Accepted consequence of "only outbound" (Decision 2); the `EventsLost`
  flush keeps the over-drop from ever becoming an under-classification in
  the violating direction.
- **[Risk] `W` too small** loses joins for short-lived processes; **too
  large** holds stale entries (and PID-reuse candidates) longer.
  → `W` is measured, not assumed (Decisions 4, 6), and the tombstone reaps on
  a fixed cadence.
- **[Risk] PID reuse inside the candidate window** could attribute a late
  network event to the wrong instance.
  → The containment test plus the `(PID, ProcessSequenceNumber, CreateTime)`
  key is the discrimination the spike verified in reduced form; the full
  form is the containment measurement itself.
- **[Risk] Bounded-table eviction vs always-close.** Evicting a closed entry
  under pressure can drop a later duplicate close.
  → Recorded trade-off (Decision 3): the guarantee holds for every entry the
  table holds, the capacity makes pressure pathological, and the loss is
  visible in the eviction counters, not silent.
- **[Risk] Fully-unknown disconnects** (tuple untracked, PID unresolvable)
  are emitted marked un-attributed per the never-drop instruction, which
  may include an inbound close.
  → The `ProcessExited` mark carries the uncertainty; the alternative (drop)
  would silently lose an outbound close, which the instruction forbids.
- **[Risk] Image-path format divergence.** The stream's `ImageName` is the NT
  Device Path (`\Device\HarddiskVolumeN\…`); the windows-v1 snapshot emits
  Win32 paths (`C:\…`) from `QueryFullProcessImageNameW`. The spike verified
  `(PID, CreateTime)` convergence, not path convergence; the reference doc's
  remedy (`PROCESS_NAME_NATIVE` in the snapshot, or normalisation) touches
  windows-v1, which this proposal does not. Identity is unaffected
  (`ProcessInstanceId` is CreateTime-based and bit-convergent); `exe_path`
  is enrichment and may differ in format between the two views.
  → The stream emits the NT path as-is (no invented conversion); the
  divergence is reported to the orchestrator (see the report), not silently
  left.
- **[Risk] The human-bridge loop is slow.**
  → Everything decidable off-host — decoders, clock conversion, state
  machine, cache with injected time — is fixture-tested on Linux CI and the
  Windows job; the live step is deliberately small (Decision 6's captures
  plus the containment run).

## Open Questions

- **Acceptance thresholds.** The spike's Pass criteria were placeholders
  (owner-confirmed at findings review). This design names the gate
  (Decision 6: ≥ 99.5% containment-join success, zero false attribution,
  `EventsLost == 0`); the live-verification task re-states it with the
  measured values as the concrete acceptance record in `tasks.md`.
- **`W`'s final value** — set by the containment measurement; provisional
  15 s until then.
- **Payload layouts** — the v4 network-event layout (per-opcode field sets,
  Decision 3) and the task/opcode numbers are pinned by the slice-4 live
  fixture capture (Decision 6). Still specified-but-unpinned until a further
  live capture: the v6 network-event layout, the Kernel-Process tail
  (UnicodeString length prefix, SID blob shape, `ProcessSequenceNumber`
  position/type) and the `Reconnect attempted` opcode value.
