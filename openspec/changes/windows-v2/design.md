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
  produces (`TcpTransition{Attempt,Established,Close}` | `UdpDatagram`) — on
  Windows a strict subset: `Attempt` is never projected (Decision 2's Variant A
  limitations) — so the core is untouched by construction (ADR-0007).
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
  parsers verifiable on Linux CI is the model for the ETW pipeline, extended
  with one Windows-only schema compiler whose output — an OS-independent
  `EventLayoutPlan` — is what the Linux-testable parser executes
  (Decision 3).

The spike's five corrections to the reference doc (findings.md) are adopted
as facts: the events are `KERNEL_NETWORK_TASK_TCPIP` / `KERNEL_NETWORK_TASK_UDPIP`
(data-plane, per-segment — the distinction is the `Opcode` field, not the task
name); failed attempts ARE visible in `Kernel-Network` (the failure
event, opcode 17, fires — but its template carries only
`Proto(UInt16), FailureCode(UInt16)`, so it is not attributable; Decision 2's
Variant A limitations record the consequence); `Disconnect issued`
carries a non-zero PID for the normal case; `ProcessSequenceNumber` is present
on both `ProcessStart` and `ProcessStop` on Win10 22H2 — the runtime TDH dump
shows presence is version-dependent, and this platform emits the PSN-bearing
versions (Start Ver 3, Stop Ver 2): a runtime fact, not a manifest guarantee
(Decision 4); `CreateTime` is already the raw
100 ns FILETIME, which falsifies the windows-v1 Decision 4 rationale
parenthetical (the 10 ms `ProcessInstanceId` quantisation is unaffected — it
is a downstream normalisation, not a convergence requirement).

## Goals / Non-Goals

Design-level goals:

- A real ETW stream behind the seam with **no public API change**: the core,
  the data model, the JSONL schema and the Linux path are untouched.
- Everything decidable without a Windows host is a pure function tested on
  Linux CI against byte fixtures: the payload parser (executing TDH-compiled
  plans over `(plan, raw UserData)` fixtures), the QPC→ns clock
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
  `Microsoft-Windows-TCPIP` provider — Variant A keeps `Kernel-Network` alone
  (proposal Decision 1), and Decision 2's limitations record what that costs
  (no SYN_SENT phase, failed attempts not attributable); the
  `Microsoft-Windows-TCPIP` hybrid (Variant B) that would recover both is
  deferred by the owner.
- No Win7/WinXP surfaces (ADR-0018); no changes to the snapshot path beyond
  sharing one pure function (Decision 5).

## The pipeline

One real-time ETW session (QPC session clock, `ClientContext = 1`), two
providers (`Kernel-Network`, `Kernel-Process`), one consumer:

```
  session (QPC) ──EVENT_RECORD──► payload parser ──► state machine ──┐
        │                         (executes the EventLayoutPlan,  (Decision 3/4) ├─► BackendRecord
        │                          PID/addr/port extraction)                    │      (seam)
        └────────────────────────► process cache ──────────────────────────────┘
                                   (temporal join, tombstone; Decision 5)

  TDH schema compiler (Windows-only, Decision 3):
  TdhGetManifestEventInformation / TdhGetEventInformation →
  EventLayoutPlan, keyed (ProviderGuid, EventId, Version, Is64Bit);
  compiled lazily per key, cached.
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

The payload parser, the state machine and the cache are pure, platform-free
components with injected time; the only Windows-only code is the TDH schema
compiler (plan compilation, Decision 3), the session lifecycle (create,
enable, open, control) and the two seeds (`NtQuerySystemInformation`,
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

### 2. Direction determination: established-outbound (Variant A)

`tcp-events` requires "only outbound observed". The mechanism this section
previously recorded — attempt-annotated outbound, where a `Connection
accepted` (15) was outbound iff a prior `Connection attempted` (12) with the
same tuple was on record — is falsified. The live `logman` capture of
`Microsoft-Windows-Kernel-Network` (Win10 22H2, 2 656 events of real
traffic) plus the independent expert review established the corrected
semantics, which the owner accepted as **Variant A**:

- **Opcode 12 (`Connection attempted`, EventId 12 IPv4 / 28 IPv6) is the
  client-side ESTABLISHED signal, not SYN_SENT.** It fires **after** the
  3-way handshake completes: its TDH template carries `sndwinscale`, which
  the client cannot know before receiving SYN-ACK, and a connect that fails
  (timeout/RST) emits no opcode 12 at all. It is the first observable
  outbound lifecycle event.
- **Opcode 15 (`Connection accepted`, EventId 15/31) fires only on the
  accepting side.** All 91 "accepted" events in the capture were loopback
  (127.0.0.1↔127.0.0.1); zero for external outbound connections despite 112
  attempts and 607/732 data events. It is inbound-only, outside the outbound
  scope.
- **Opcode 16 (`Reconnect attempted`) is SYN retransmission** — emitted when
  no SYN-ACK arrives within InitialRto — and common, not an edge: 87 events
  in ~40 s of loopback churn in the capture, a series of 2–4 per failed
  connect (the map note in Decision 3).
- **The failure events (opcode 17 TCP / 49 UDP) carry only
  `Proto(UInt16), FailureCode(UInt16)`** — no PID, no addresses — so a
  failed attempt cannot be attributed to any connection.

**The rule.** Direction is settled by definition, not by annotation. Opcode
12 is outbound by construction (client-side handshake completion): it opens
the lifecycle and projects `TcpTransition{Established}`. Opcode 15 is the
accept side and is excluded — consumed with no record; a deliberate inbound
path would be separate work, but the outbound state machine must not treat
an accept as established. The data-path opcodes (10/11/14/18) and
`Reconnect attempted` (16) are consumed with no transition; the failure
events (17/49) are consumed with no record. The per-opcode dispositions are
the map in Decision 3. There is no attempt-before-establish in this
provider, so the attempt-annotation logic is gone entirely.

**Options weighed.**

- **(a) Variant A — `Kernel-Network` only (chosen).** The rule above, from
  the one provider already enabled: no filtering changes, no new provider.
  Its cost is the limitations subsection below.
- **(b) Variant B — hybrid with `Microsoft-Windows-TCPIP` under
  `EVENT_FILTER_TYPE_EVENT_ID`.** Would recover a true SYN_SENT phase and
  failed attempts, at the cost of a second provider and event-id filtering.
  **Deferred by the owner** (the limitations subsection states what it
  would buy).
- **(c) No direction filter (report every accept)** — emits inbound
  connections, a direct violation of the scenario. Rejected.
- **(d) Port/endpoint heuristics** (ephemeral ranges, listener-port
  knowledge) — unverified on the spike's captures, fragile against
  multi-homed hosts and non-default ranges. Rejected on principle:
  direction comes from opcode semantics, not inference.
- **(e) `connid` as the discriminator** — refuted by evidence (`connid == 0`
  in every captured event). Excluded from any role, including the
  state-machine key (Decision 3).

**The failure mode is deliberately conservative — and now purely
under-reporting.** A connection whose 12 precedes the session, or was lost
in an ETW buffer overflow, is never opened: its later `Disconnect issued`
(13) falls back to 4-tuple correlation (Decision 4's
socket-outlives-process path) or the un-attributed mark. Reporting an
inbound connection as outbound is impossible by construction — only opcode
12 opens an entry, and 12 is the client-side completion signal. On
`EventsLost` the connection table is flushed (Decision 3), since a lost
12/13 makes the per-entry flag state unreliable.

**Variant A — limitations (owner-accepted).**

- **No `SYN_SENT` phase.** The provider's first outbound event is the
  post-handshake established signal (12); a connection is observable only
  once its handshake completes.
- **Failed connection attempts are not visible/attributable.** 17 carries
  no PID/4-tuple and 12 does not fire on failure, so failed outbound
  attempts cannot be reported — unlike Linux eBPF `inet_sock_set_state`,
  which sees SYN_SENT and failures.
- **Partial Linux symmetry.** Windows reports Established→Close only; no
  attempt phase. The core's `TcpTransition{Attempt}` value is never
  projected by the Windows stream.
- **Inherent to Variant A** (staying on Microsoft-Windows-Kernel-Network
  only); Variant B (hybrid with `Microsoft-Windows-TCPIP` under
  `EVENT_FILTER_TYPE_EVENT_ID`) would recover SYN_SENT + failed attempts
  and is deferred by the owner.

### 3. Payload decoding (TDH-schema-compiled plans) and the connection state machine

**Payload decoding: TDH-schema-compiled layout plans.** The hand-coded
fixed-offset decoder was falsified by the slice-4 live verification (the
withdrawn 1.1 tick in tasks.md): its opcode map, its task constants and its
fixed-length assumptions did not match real wire data. Wire types recalled
from memory diverged from the real manifest — the `connid`-as-pointer error
is the recorded instance (the manifest declares `win:UInt32`) — which is
exactly why recalled offsets are never the schema source again. The sole
source of schema is TDH at runtime. Mechanics: a Windows-only **schema
compiler** (`tdh_schema_compiler`) turns `TRACE_EVENT_INFO` (via
`TdhGetManifestEventInformation` / `TdhGetEventInformation`) into an
OS-independent **`EventLayoutPlan`** keyed by
`(ProviderGuid, EventId, Version, Is64Bit)`; a pure C++20 **parser**
(`payload_parser`) executes the plan over `std::span<const std::byte>`. Plans
are compiled lazily on first sight of a key and cached; the parser is
platform-free and fixture-tested on Linux CI against `(plan, raw UserData)`
pairs, while the compiler is thin Windows glue exercised through the human
bridge. No hand-transcribed offset reaches the parser.

**Plan model and the two-provider split.** A plan is a sequence of fields,
each carrying a `WireKind`: fixed-width integer (`UInt8/16/32/64`,
little-endian), network-order word (addresses and ports), `Pointer` (width 4
on x86 / 8 on x64, taken from `EVENT_HEADER_FLAG_64_BIT_HEADER`), and the
variable-length kinds (`UnicodeString`, `AnsiString`, `SID`, length-prefixed
`Binary`) consumed by a cursor walker.

- **Kernel-Network** — fixed-width only, and independent of
  `EVENT_HEADER_FLAG_64_BIT_HEADER`: no pointer or variable-length field in
  any template (reference manifest `reference/kernel-network-manifest.xml`).
  Three TCP shapes: the base `PID, size, daddr, saddr, dport, sport, seqnum,
  connid` (`Datareceived.Args` — also the template of disconnect,
  retransmit, reconnect and both UDP data events), `Datasent.Args` adding
  `startime, endtime`, and `Connectionattempted.Args` (also the accepted
  template) adding `mss, sackopt, tsopt, wsopt, rcvwin, rcvwinscale,
  sndwinscale` before `seqnum`/`connid`. Field order is `PID@0, size@4,
  daddr, saddr, dport, sport, <tail>, seqnum, connid` — the falsified code
  read `size@0, PID@4`, an inversion the implementer's rewrite corrects.
  Byte order: everything little-endian except `saddr`, `daddr`, `sport`,
  `dport`, which are network order. `connid` is `win:UInt32`, not a pointer.
  The connection-failure events (TCP 17, UDP 49) share a distinct template:
  `Proto(UInt16), FailureCode(UInt16)` — no PID, no addresses.
- **Kernel-Process** — its templates contain `win:Pointer` fields
  (TDH_INTYPE_POINTER; width from `Is64Bit`) plus variable-length fields
  (`UnicodeString`/`AnsiString`/`SID`); the `Pointer` kind and the
  variable-length walker exist for this provider.

**Events are keyed by EventId, not by (task, opcode).** The EventId carries
the address family: TCPv4 10–18, TCPv6 26–32 and 34 (the manifest declares no
EventId 33), UDPv4 42/43/49, UDPv6 58/59 (the manifest declares no v6 analog
of the failure event; the v4→v6 offset pattern would suggest 65, which is
absent and therefore not consumed). IPv4 `daddr`/`saddr` are `win:UInt32`;
IPv6 are `win:Binary` (16 bytes). The family is read from the EventId, never
inferred from payload length — the falsified decoder's fixed 28/52-byte gate
rejected the extended shapes outright (Data sent is 36 v4 / 60 v6 bytes;
attempt and accepted are 44 v4 / 68 v6, per the templates above) and is gone.
The transport routes by provider GUID as today, then looks up the plan by the
record's `(EventId, Version, Is64Bit)`; the per-opcode semantics below are
the map's classification layer on top of that plan.

**Opcode → `BackendRecord` map.** The task and opcode numbers are
manifest-pinned: the committed reference manifest
(`reference/kernel-network-manifest.xml`, the ground truth for payload
schema) declares `KERNEL_NETWORK_TASK_TCPIP` as task 10 and
`KERNEL_NETWORK_TASK_UDPIP` as task 11 and the opcode tables below; the
slice-4 live capture corroborates the subset it observed and falsified the
**code's** constants — the transport's placeholder task constants (1000/1001)
and the decoder's opcode map (10–15, UDP 10/11 — the falsified code's
map; the corrected map is the table below), both corrected by the
implementer's rewrite. The TCP rows below are task 10 and the UDP rows task
11; the map covers every opcode the manifest declares for the two tasks, and
the TCP rows carry Decision 2's Variant A semantics — 12 is the
post-handshake established signal and the lifecycle opener, 15 is
accept-side only, 16 is SYN retransmission.

| Opcode | Record | Notes |
| --- | --- | --- |
| `Connection attempted` (12) | `TcpTransition{Established}` | The client-side established signal, emitted after the 3-way handshake completes — the first observable outbound lifecycle event; a failed connect emits none (Decision 2, Variant A). Opens the lifecycle. Projected `Established`. |
| `Connection accepted` (15) | — | Accept-side only (inbound); outside the outbound scope. Consumed with no record — never treated as established for outbound (Decision 2). |
| `Disconnect issued` (13) | `TcpTransition{Close}` | Always reported, even after a prior close (no dedup flag). Correlated by 4-tuple when the payload PID does not resolve (no live instance, no active tombstone — canonically PID 0); PID 4 resolves via the seeded System entry and does not fall back (Decision 4's fallback). Projected `Closed`. |
| `Data sent` (10) / `Data received` (11) / `Data retransmitted` (14) / `Protocol copied data on behalf of user` (18) | — | Consumed; no lifecycle transition. `Data retransmitted` and `Protocol copied data on behalf of user` are data-path events, classified consumed on the same basis as `Data sent`/`Data received`. |
| `Reconnect attempted` (16) | — | SYN retransmission when no SYN-ACK arrives within InitialRto — common (87 events in ~40 s of loopback churn in the live capture; a failed connect emits a series of 2–4). Not a lifecycle opcode: consumed with no record; opcode 12 re-opens the lifecycle once a retried handshake completes. |
| `TCP connection attempt failed` (17) | — | Consumed; no transition. Its distinct template carries only `Proto(UInt16), FailureCode(UInt16)` — no PID, no addresses — so a failed outbound attempt is not attributable and cannot be reported (Decision 2, Variant A limitations). |
| UDP `Data sent over UDP` (42) | `UdpDatagram` | One record per event; the core aggregates flows (udp-flows). Projected `TcpState::Unknown` (the Linux projection). |
| UDP `Data received over UDP` (43) | — | Consumed; `udp-flows` is outbound-only and the Linux backend emits only the send path. |
| UDP `UDP connection attempt failed` (49) | — | Consumed; no transition. The same `Proto, FailureCode` template as TCP 17 — no PID, no addresses. |

**`Reconnect attempted` (16) — in the map as consumed, not a lifecycle
opcode.** The earlier "observed exactly once, deliberately outside the map"
framing is falsified by the live capture: 16 is SYN retransmission, emitted
when no SYN-ACK arrives within InitialRto — common, not an edge (87 events
in ~40 s of loopback churn; a failed connect emits a series of 2–4). In
every capture that stressed reconnect the retry chain is these 16s; when a
retried handshake finally completes, `Connection attempted` (12) fires and
re-opens the lifecycle — so the state machine needs no
`ReconnectAttempted` branch: EventIds 16/32 classify consumed with no
record, and no test asserts lifecycle semantics for opcode 16 (its
consumption classification is the map row).

The fixed `TcpState` projections are a documented fidelity note: the Linux
close carries the state the kernel entered (`FIN_WAIT1` etc.); ETW's opcode
does not expose it, so `Closed` is the fixed projection and the field's
purpose (snapshot/stream comparability of identities) is unaffected.

**The per-connection key.** `(local addr, local port, remote addr, remote
port, PID)`, with the address family implicit in the addresses (a
v4-mapped-v6 address is its own key — Decision 6). `connid` is deliberately
absent (spike: 0 in every event). Direction is not an explicit key
component: every entry is outbound by construction, because only
connections that completed the client-side handshake (opcode 12) enter the
table. The payload's `PID` is authoritative for the
key — the spike refuted the reference doc's "PID=0 on close" hypothesis for
the normal case, and `EVENT_HEADER.ProcessId` is never consulted (the spike
declared it moot for the same reason).

**Dedup and always-close.** Each entry carries one flag, `established_reported`.

- An `Established` (12) reports `TcpTransition{Established}` when the flag
  is false, then sets it: the event itself opens the lifecycle — it is the
  first observable outbound event, so there is no attempt-before-establish
  to wait for (Variant A, Decision 2). A second 12 with no intervening
  close — the spec's "repeated establishment" — is swallowed.
- A `Disconnect` (13) reports `Close` unconditionally: the spec's "close is
  always reported, even after a prior close" is held by having **no**
  close-dedup flag — and resets `established_reported = false`, so a later
  12 on the same tuple (a fresh connection after the old one closed)
  re-reports `Established`. A close does not evict the entry, so a later
  duplicate close on the same tuple still finds it.

**Bounded state and eviction.** The table is capacity-bound (16 384
entries — ~1–2 MB; orders of magnitude beyond realistic concurrent outbound
connection counts, and the spike's 500-curl load is trivial against it).
Eviction order under pressure: (1) closed entries — oldest first; (2)
oldest active entries, last. There is no never-established tier: a failed
connect emits no opcode 12, so it never creates an entry. Evicting an
active entry costs a later close its 5-tuple match — the close falls back
to the 4-tuple correlation or the un-attributed mark (Decision 4),
under-reporting never fabrication. The always-close guarantee holds for
every connection the table holds; eviction of a closed entry under
pathological pressure can drop a later duplicate close, and that trade-off
is recorded in Risks — bounded memory is a hard requirement, the guarantee
is bounded by the capacity, and the capacity makes the loss pathological.

**`EventsLost`.** A session loss makes the connection table's per-entry
flag state unreliable: a lost `Disconnect issued` leaves
`established_reported` set, so a later re-establish on the tuple would be
swallowed — the under-report side; a lost 12 simply under-reports that
connection's established, and a lost close falls back to 4-tuple
correlation or the un-attributed mark (Decision 4). On a non-zero loss:
accumulate the delta into the backend's dropped counter
(`dropped_os_buffer()`, SS-9 — one trace record per non-zero delta, the
Linux `PERF_RECORD_LOST` shape) and **flush the connection table**:
post-loss lifecycle signals (12/13) rebuild entries from the events that
follow. Tracked attribution is never fabricated (Decision 5).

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
gap appears twice (its `ProcessStart` event and the seed row) and the key
below — `(PID, CreateTime)`, plus the sequence number when the event's
version carries one — dedups it; a process that died
in the gap is covered by the cache-on-stop rule below. Seeded entries have no
`ProcessStart` event, so their lifetime's lower bound is the session start;
the upper bound is their `ProcessStop`, if one arrives.

**Maintenance and the process decoder.** `Kernel-Process` EventID 1
(`ProcessStart`) and EventID 2 (`ProcessStop`) are decoded by the same
TDH-schema-compiled `EventLayoutPlan` mechanism as the network events
(Decision 3), keyed `(ProviderGuid, EventId, Version, Is64Bit)`. The
hand-coded fixed-offset process decoder is falsified by the runtime dump
exactly as the network decoder was — the same class of error: it reads
`ProcessSequenceNumber` from a trailing tail after
`ImageName → UserSID → CommandLine`, but the dump places PSN at **index 1
(offset 4, `UInt64`)** on the versions that carry it, and no `UserSID` or
`CommandLine` field exists in any enumerated template; it assumes a UTF-16LE
`ImageName` on both events, but `ProcessStop` is `InType=2` (`AnsiString`)
on every version; it has no notion of versions, and its fixed offsets drift
the same way (`ProcessStop`'s `ReadOperationCount` is `UInt32` on the wire,
not the 8-byte field the hand-coded layout assumed). The plan executes the
dump's per-`(EventId, Version)` layouts
(`reference/kernel-network-process-tdh-schema.txt`, the runtime TDH ground
truth for both providers) instead:

- `ProcessStart` (Id 1, Task 1, Opcode 1): Ver 0 — `ProcessID, CreateTime,
  ParentProcessID, SessionID, ImageName`; Ver 1 — `+ Flags`; Ver 2 — `+
  ImageChecksum, TimeDateStamp, PackageFullName, PackageRelativeAppId`;
  Ver 3 — `ProcessID, ProcessSequenceNumber(UInt64), CreateTime,
  ParentProcessID, ParentProcessSequenceNumber(UInt64), SessionID, Flags,
  ProcessTokenElevationType, ProcessTokenIsElevated, MandatoryLabel(SID),
  ImageName, ImageChecksum, TimeDateStamp, PackageFullName,
  PackageRelativeAppId`. PSN is present **only** in Ver 3.
- `ProcessStop` (Id 2, Task 2, Opcode 2): Ver 0 — `ProcessID, CreateTime,
  ExitTime, ExitCode, TokenElevationType, HandleCount, CommitCharge,
  CommitPeak, ImageName`; Ver 1 — `+ CPUCycleCount, Read/WriteOperationCount,
  Read/WriteTransferKiloBytes, HardFaultCount`; Ver 2 — `ProcessID,
  ProcessSequenceNumber(UInt64), CreateTime, …`. PSN is present **only** in
  Ver 2.
- `ImageName` is read per its runtime type — `InType=1` (`UnicodeString`,
  UTF-16LE) on `ProcessStart`, `InType=2` (`AnsiString`) on `ProcessStop` —
  never a fixed UTF-16 assumption. `MandatoryLabel` (`InType=19`, the `SID`
  kind, variable length) exists only in the PSN-bearing Start version
  (Ver 3).

The spike's "present on every event" (500/500 start+stop pairs,
`EventsLost == 0`) is a Win10 22H2 runtime fact: that platform emits the
PSN-bearing versions (Start Ver 3, Stop Ver 2). The plan compiler reads PSN
presence from the runtime schema, never assumes it; the cache treats an
absent PSN as unknown (0).

**The key.** `(PID, ProcessSequenceNumber, CreateTime)` when the event's
version carries a PSN (findings, correction 4): PID keys the lookup into the
candidate list, the sequence number and creation time disambiguate reuse. On
versions without PSN (Start Ver 0/1/2, Stop Ver 0/1) the cache falls back to
`(PID, CreateTime)`, with the caveat that PID reuse within the tombstone
window is then indistinguishable — `CreateTime` alone must disambiguate.
Network events carry no PSN on any version, so the join below is containment
alone in both cases; PSN only discriminates cache candidates. PID reuse: a
new `ProcessStart` replaces the live instance; the old instance is retained
only while its tombstone is active, so a PID maps to a small candidate list
(usually one entry). A `ProcessStop` for an unknown PID still inserts a
tombstone entry — `ProcessStop` carries `CreateTime` and `ImageName` on every
version, so late-arriving network events of that process can still join and
attribute.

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
5–15 s window) and is retained: the Decision 6 live measurement confirmed its
sufficiency (100% containment-join, zero false attribution), and no point-skew
measurement is performed — it stays provisional because no finer value is
measured, not because one is pending. Reaping rides the 1 s housekeeping
cadence (the Linux `reap_exec_cache` pattern).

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
  attribution stored on the entry it finds (the established-time
  attribution, Decision 3). Never dropped. The
  key split's consequence: a close whose payload PID is 0 does not mark the
  matching 5-tuple entry (keyed with a non-zero PID) closed.
- **Mark-un-attributed second.** If the tuple is untracked too, the close is
  emitted with pid 0 and `Completeness::ProcessExited` — the same mark the
  snapshot uses for its pid-0 rows (windows-v1 Decision 2) — never dropped.
  The tension with "only outbound" is real (a fully-unknown disconnect may be
  inbound) and is recorded in Risks: the never-drop instruction wins, and the
  mark makes the uncertainty visible instead of silent.

**Loss.** `EventsLost` (i) accumulates into `dropped_os_buffer()`; (ii)
flushes the connection table (Decision 3); (iii) never fabricates: an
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
  `NetEvent.QPC ∈ [Start.QPC, Stop.QPC]` and `EventsLost == 0`. The gate
  restates the spike's placeholder Pass criteria as the concrete acceptance
  threshold (proposal Open Questions): ≥ 99.5% containment-join success with
  zero false attribution, with the containment-join result recorded in
  `tasks.md`. The gate was met at 100% containment-join with zero false
  attribution (200 short-lived processes, 400/400 events) at W = 15 s, the
  conservative end of the spike's 5–15 s window — retained as Decision 4's
  tombstone window. A point skew is not separately instrumented: no
  requirement depends on it, and the containment measurement is the
  sufficiency evidence.
- **Unpinned payload layouts — replaced by the plan architecture; the
  unverified surface shrinks to the Kernel-Process templates.** Under Decision 3's TDH-compiled plans no payload layout is
  hand-pinned at all: the schema source is TDH at runtime, and the committed
  reference manifest (`reference/kernel-network-manifest.xml`) is the ground
  truth this document reasons from. The slice-4 capture's role changes with
  it: the live bytes cross-check the manifest — and falsified the earlier
  hand-coded decoder (the withdrawn 1.1 tick) — but the Linux-run fixtures
  are now `(EventLayoutPlan, raw UserData)` pairs, not captured bytes alone.
  The Kernel-Network **v4 and v6** field sets are manifest-pinned: the v6
  templates (`Datasent.26Args` / `Datareceived.27Args` /
  `Connectionattempted.28Args`) use `win:Binary` 16-byte addresses with the
  family carried by the EventId (26–32 and 34) — the earlier plan to pin v6
  by a further capture is obsolete. The design stays family-agnostic by
  construction: the parser projects both families losslessly into
  `IpAddress` (v4 in `bytes[0..3]`, v6 in all 16, v4-mapped-v6 kept
  canonical `::ffff:a.b.c.d` — the `connection.hpp` convention the
  windows-v1 IP Helper parsers already implement), the state-machine key
  includes the family, and the direction rule is family-independent.
  `Reconnect attempted` (manifest 16) is no longer unverified surface: the
  live `logman` capture and the expert review established its trigger and
  frequency — SYN retransmission when no SYN-ACK arrives within InitialRto,
  87 events in ~40 s of loopback churn, a series of 2–4 per failed connect
  — and its disposition is consumed with no record (Decision 3's map; when
  a retried handshake completes, opcode 12 re-opens the lifecycle). What
  remains unverified on this platform: the Kernel-Process templates'
  **runtime** behaviour: the layouts themselves
  are now pinned by the committed runtime TDH dump
  (`reference/kernel-network-process-tdh-schema.txt` — Decision 4 records the
  Start/Stop per-version field sets), so the residual is which
  `(EventId, Version)` pairs a host actually emits (PSN presence in practice
  — 22H2 emits the PSN-bearing Start Ver 3 / Stop Ver 2) and what the parser
  reads from the `Pointer`/variable-length fields; the live verification
  measures those. That stays a live-bridge item (4.4), not a design
  blocker.
- **Tombstone sizing — retained at 15 s; sufficiency measured, not assumed** (above).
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
- **[Risk] No attempt phase — Established→Close only.** A connection whose
  12 predates the session or is lost to a buffer overflow is never opened;
  its later close falls back to the 4-tuple correlation or the un-attributed
  mark (Decision 4). Failed attempts are never attributable (17 carries no
  PID/4-tuple; 12 does not fire on failure) and so are never reported.
  → Accepted consequence of Variant A (Decision 2, limitations): the loss is
  purely under-reporting — reporting inbound as outbound is impossible by
  construction — and the `EventsLost` flush of the connection table keeps
  it there.
- **[Risk] `W` too small** loses joins for short-lived processes; **too
  large** holds stale entries (and PID-reuse candidates) longer.
  → `W` = 15 s is retained (sufficiency measured via the containment gate,
  Decision 6), and the tombstone reaps on a fixed cadence.
- **[Risk] PID reuse inside the candidate window** could attribute a late
  network event to the wrong instance.
  → On PSN-bearing versions the containment test plus the
  `(PID, ProcessSequenceNumber, CreateTime)` key is the discrimination the
  spike verified in reduced form; on versions without PSN the key degrades to
  `(PID, CreateTime)` and reuse within the tombstone window is
  indistinguishable (`CreateTime` alone discriminates). The full form is the
  containment measurement itself.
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
  → Everything decidable off-host — the plan-executing parser, clock
  conversion, state machine, cache with injected time — is fixture-tested on
  Linux CI and the Windows job; the live step is deliberately small
  (Decision 6's captures plus the containment run).
- **[Risk] Plan compilation is Windows-only and lazy.** Plans compile on the
  consumer thread at first sight of an unknown
  `(ProviderGuid, EventId, Version, Is64Bit)`; a TDH failure (manifest not
  loaded, buffer sizing) leaves those events undecodable.
  → The Kernel-Network manifest's ~20 events make the steady state one
  compilation per EventId, cached thereafter; the key includes
  `ProviderGuid` and `Version` so a provider version change re-compiles
  instead of mis-decoding; a failed compilation is not cached, so a
  transient TDH failure retries with the next event of that key. A TDH
  failure is never silent and never a decode-guess (the "never fabricate"
  rule, Decision 4): an undecodable event cannot take the un-attributed
  mark — that mark is for decoded events whose owner does not resolve, and
  here the tuple never left the payload — so the transport reports the
  failure to the sink (`EtwRecordSink::on_decode_failure(key)`), and the
  stream source accumulates one per event into the backend's
  `dropped_os_buffer()` (SS-9) and traces the failing `(ProviderGuid,
  EventId, Version, Is64Bit)` key at Warn, first failure per key. The event
  is dropped with no record — the same documented drop as a truncated
  payload, but counted, so a persistent TDH failure is a visible counter
  ramp with one Warn trace per key, never a silent empty stream.

## Open Questions

- **Acceptance thresholds.** The spike's Pass criteria were placeholders
  (owner-confirmed at findings review). This design names the gate
  (Decision 6: ≥ 99.5% containment-join success, zero false attribution,
  `EventsLost == 0`); the live-verification task re-states it with the
  measured values as the concrete acceptance record in `tasks.md`.
- **`W`'s final value** — set by the containment measurement; provisional
  15 s until then.
- **Payload layouts** — settled by the plan architecture (Decision 3): the
  task values (10/11), the opcode map, the per-EventId templates, the field
  order (`PID@0, size@4`) and the EventId/family sets (TCPv4 10–18, TCPv6
  26–32 and 34, UDPv4 42/43/49, UDPv6 58/59) are manifest-pinned from the
  committed reference manifest, with `TdhGetManifestEventInformation` /
  `TdhGetEventInformation` as the runtime source. `Reconnect attempted`
  (16) emission is settled by the live `logman` capture and the expert
  review (SYN retransmission under InitialRto; common — Decision 3's map).
  The remaining live-bridge item: the Kernel-Process emitted-version
  behaviour plus the pointer/variable-length field values (the layouts
  themselves are dump-pinned — Decisions 4 and 6).
