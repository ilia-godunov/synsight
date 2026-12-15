# Design: Windows attribution spike — the ETW method under test, reconciled with the ADRs

## Context

ADR-0018 gated the Windows event stream on evidence, not assumption: "The ETW
event stream is a separate change, `windows-v2`, gated on an attribution spike
before any stream code is written." This change is that spike. It is a research
gate, not a product change: `skip_specs: true`, no `src/` / `include/` /
public-API edits, at most a throwaway diagnostic ETW consumer (~150–200 lines)
that is not merged, and a findings record as the only output (proposal Impact).
The decision to run the spike is accepted; this document records **how the spike
is run** — the method under test — and the reasoning that reconciles that method
with the existing ADRs. It does not re-argue the spike and does not design the
windows-v2 backend.

The spike's source material and experiment specification is the owner-authored
`reference/etw-poc-review.md`: four live experiments on Windows 10 and Windows
11, run through the human bridge (the pattern live-verified in windows-v1 task
4.3), each with a Pass criterion, feeding the §6 decision matrix whose three
outcomes remain open. This design points at that document for experiment detail
and does not re-type it.

A spike has no implementation to structure; the sections below record the
method, the clock and identity reconciliations, the privilege posture, and the
epistemic status of the mechanism claims.

## The method under test

One real-time ETW session correlates the network flow with the process
lifecycle (reference §5):

- **One real-time ETW session** with the session-wide clock set to
  `ClientContext = 1` (QPC): every event the session carries is stamped in a
  single clock domain chosen per-session, which is what makes cross-provider
  timestamp comparison well-defined at all.
- **Two providers**: `Microsoft-Windows-Kernel-Network` (TCP connects,
  disconnects, outgoing UDP) and `Microsoft-Windows-Kernel-Process`
  (`ProcessStart` / `ProcessStop`). The reference doc lists
  `Microsoft-Windows-TCPIP` as an *optional* third provider (connection
  attempts at `SYN_SENT`; higher noise, weaker cross-build schema guarantees);
  the required set is two, and the optionality is recorded here so it is not
  silently dropped.
- **Ordering clock: QPC, session-wide.** `EVENT_HEADER.TimeStamp` in QPC mode
  is the join clock (reference §3.2). What this use is and is not is fixed by
  Reconciliation 1 below.
- **The temporal join**: a network event carrying payload `PID` p at session
  time t joins the process record with `PID == p` and
  `StartEvent.QPC <= t <= StopEvent.QPC` — the process-lifetime interval —
  with `CreateTime` as the instance disambiguator `(PID, CreateTime)`
  (reference §3.2). Whether the join lands cleanly — and the maximum
  desynchronisation delta if it does not — is itself what Experiment 3
  measures.
- **Tombstone window (5–15 s)**: `ProcessStop` does not evict the cache
  entry; entries are held in an archive window so late-arriving network
  events of short-lived processes can still join (reference §3.3 — ETW flushes
  per-CPU buffers asynchronously).
- **Explicit degradation on loss**: a buffer overflow that loses
  `ProcessStart` / `ProcessStop` makes the temporal join for that PID
  unreliable; the consumer receives an explicit degradation flag when the
  session reports loss (`EventsLost`), never a silent substitution of another
  process (reference §3.4; Experiment 3 checks `EventsLost == 0`).

The four experiments — privilege floor; payload-`PID` presence vs
`EVENT_HEADER.ProcessId`; 500 rapid short-lived processes and the join;
snapshot/ETW `(PID, CreateTime)` convergence — are specified with their Pass
criteria in reference §5 and are the change's task list; the detail lives
there.

## Reconciliation 1 — QPC as the session's ordering clock is a different layer from ADR-0019's stored monotonic base

The reference doc uses QPC as the join clock; ADR-0019 rejected QPC. Left side
by side without naming the layer each one occupies, those two statements
reproduce exactly the contradiction class the windows-v1 session had to clean
up after: ADR-0003's consequence once said "Windows … uses QPC as the monotonic
base" before any Windows backend existed, windows-v1 Decision 5 recorded the
correction, and ADR-0019 superseded that wording. The two QPC uses are
different layers, and this design states them as such:

- **The session clock (this spike).** QPC here is selected per-session and
  stamped by the kernel into every `EVENT_HEADER.TimeStamp`. Its only role in
  the method is to order events within one capture and to compare two
  timestamps — the network event's and the process-lifetime interval's —
  assigned by one clock domain in one live session. Its defining property for
  that role is monotonicity across the capture; suspend-survival is irrelevant
  to ordering events already captured in one buffer, and the spike's
  experiments are short live captures.
- **The stored monotonic base (the product, unchanged).** ADR-0019 chose
  `QueryInterruptTime` — 100 ns since boot, documented to advance through
  sleep and hibernation — as the Windows monotonic base, and rejected QPC for
  that role because it is not specified to advance across suspend, which would
  silently lose the property ADR-0003 chose BOOTTIME for. Nothing in this
  spike touches that layer: the product's event clock remains
  `QueryInterruptTime` per ADR-0019, and ADR-0003's clock model (one domain,
  suspend survival, wall time derived from an anchor and never stored,
  `CLOCK_REALTIME` never reaching `NetworkEvent`) is unchanged and still
  authoritative.

Consequences:

- The spike consumes QPC session timestamps only as join keys; it stores
  nothing into any product clock domain.
- If windows-v2 proceeds, translating an ETW session timestamp into the
  product clock domain is a windows-v2 design question, and the base there
  remains `QueryInterruptTime`; the spike does not pre-decide it. The findings
  record carries the evidence (join deltas, desynchronisation) that informs
  it.
- This spike's QPC use is not an exception to ADR-0019's rejection and does
  not resurrect ADR-0003's superseded QPC wording: ADR-0019 rejects QPC as the
  *stored base*; the session clock is a different layer.

## Reconciliation 2 — `CreateTime` as instance identity: the NTP caveat is confined to cross-source wall comparison

The reference doc calls `ProcessStart.CreateTime` (FILETIME, 100 ns since
1601-01-01 UTC) "the immutable instance identifier" and, nearby, notes that
wall time can shift under NTP (§3.2). Both statements are true, and the
boundary between them is precise:

- `CreateTime` is a value **recorded at process start**
  (`EPROCESS.CreateTime`), not re-derived from current wall time at query
  time. An NTP step changes the current wall clock; it does not rewrite a
  creation time already recorded in the kernel. The value is therefore stable
  per process instance — which is precisely the property that lets it serve as
  the instance disambiguator.
- The NTP caveat is **confined to cross-source wall-time comparison**:
  comparing wall-domain values captured at different times (or on different
  hosts) is subject to any step that occurred between the captures. The
  temporal join sidesteps that comparison by construction: it joins on `PID` +
  the QPC interval `[StartEvent.QPC, StopEvent.QPC]`, both endpoints stamped in
  the same session clock domain, with `CreateTime` consulted only to
  disambiguate a reused PID — never to order or compare across sources.
- **Consistency with windows-v1 Decision 4.** Decision 4 keeps creation time
  in its native FILETIME wall domain precisely because both Windows paths read
  the same source; converting to a boot-relative epoch would subtract two
  independent clock reads, and an NTP step between them would corrupt the
  identity value — the exact failure "wall time is derived, not stored" exists
  to prevent. The spike's `CreateTime` is the same principle: one value, read
  from one source (`EPROCESS.CreateTime` via ETW `ProcessStart` on the stream
  side and via `GetProcessTimes` / `NtQuerySystemInformation` on the snapshot
  side), used as a wall-domain identity, never derived through a wall↔mono
  conversion. Experiment 4 tests the bit-identical convergence the principle
  predicts.
- **Product-layer note.** The product's `ProcessInstanceId` quantisation
  (10 ms, Decision 4) is a downstream normalisation of this same value and is
  not altered by the spike. The spike tests convergence at the source's native
  100 ns precision (Experiment 4) — strictly stronger than what the product
  consumes. Whatever Experiment 4 shows, the findings record must state it
  against Decision 4's rationale wording; this design does not pre-judge that
  reconciliation.

## The elevated-CLI decision

Owner decision, recorded in the proposal (2026-12-16): elevated execution is
acceptable for the stream, and no unprivileged-client + privileged-service
split is required for a first Windows stream. The reference doc's
"client + LocalSystem service" architectural consequence (§1) is therefore
**not** a required architecture for windows-v2 v1. The Linux stream already
requires privileges (SPEC §7, measured on the host, not assumed); the elevated
CLI is the Windows analogue of that posture, not a new one. The spike itself
runs its PoC tooling under Administrator for the mechanism experiments
(reference §5); Experiment 1 measures the actual privilege floor. Until
windows-v2 exists, the product surface is unchanged (`start_stream()` on
Windows reports `InsufficientPrivileges`, ADR-0018).

Two consequences, stated now so the difference is documented and not accidental
(the windows-v1 lesson):

- **Ambient-token passivity is preserved.** The library never self-elevates
  and operates under whatever token the integrating process already holds
  (ADR-0018; unchanged in ADR-0020). The elevated CLI is the integrating
  process; the library remains a passive consumer inside it.
- **The privilege granularity differs from Linux, and that difference is a
  windows-v2 concern, not a spike concern.** On Linux, privilege is granted
  per binary as a minimal file-capability set (`cap_bpf, cap_perfmon,
  cap_net_admin, cap_dac_read_search, cap_sys_ptrace` via
  `scripts/apply-caps.sh`, ADR-0005), and the unprivileged snapshot path runs
  with none at all. Windows elevation grants a coarse Administrator token to
  the whole process — there is no per-subject or per-binary equivalent, and
  every thread in the process runs with that token. The passivity property is
  the same in kind; the granularity is not. What follows from that granularity
  (what else runs elevated in the CLI, whether restricted environments need a
  split later) is for the windows-v2 design; the spike consumes the elevated
  context only to answer the mechanism questions.

## Hypotheses — the honesty marker

This design records a method and a reconciliation. It promotes no mechanism
claim to fact before the experiments run. Every claim the reference doc makes
about the Windows mechanisms is a hypothesis with an experiment that confirms
or refutes it:

| Hypothesis (reference doc) | Arbitrated by |
| --- | --- |
| Payload `PID` present and meaningful in `TcpIpConnect` / `UdpIpSend` (possibly zero on `TcpIpDisconnect` and timeouts) | Experiment 2 (Pass: ≥ 99% non-zero and correct) |
| `EVENT_HEADER.ProcessId` unreliable (DPC-context generation: `0`, `4`, garbage) | Experiment 2 |
| `Performance Log Users` insufficient for the kernel providers; `ERROR_ACCESS_DENIED` without elevation | Experiment 1 |
| Bit-identical `(PID, CreateTime)` convergence between snapshot and ETW stream (both read `EPROCESS.CreateTime`) | Experiment 4 (Pass: 100%) |
| The join method itself: `NetEvent.QPC` strictly inside `[StartEvent.QPC, StopEvent.QPC]` for short-lived processes | Experiment 3 (Pass: ≥ 99.5%, max desync delta recorded if any) |

The same standing applies to the reference doc's other mechanism claims not
tabulated above (for example, that `TcpIpConnect` arrives only after the
3-way handshake, and that the 5–15 s tombstone window suffices); each is
arbitrated by its experiment in reference §5. The Pass criteria are
placeholders pending the findings review (proposal Open Questions). The
findings record — the spike's only output — carries each experiment's result
against these criteria plus the §6 decision-matrix outcome. If a hypothesis
fails, the reconciliation recorded here is not silently adjusted: the
correction is stated in the findings record and in the windows-v2 proposal
against this design, exactly as windows-v1's task-4.3 evidence was stated
against ADR-0018's falsified wording.

## Non-goals

- No product code, no public-API change, no spec change (`skip_specs: true`).
- No ADR is written or edited by this change: the spike is not a decision, and
  any windows-v2 ADR (clock-domain translation, the elevated-CLI privilege
  model) comes from the findings review, not from here.
- No windows-v2 backend design: whether windows-v2 proceeds, is re-scoped, or
  is stopped is the decision matrix's job (reference §6), and this design
  takes no position.
