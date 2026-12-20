# Findings — windows-attribution-spike

The spike's output. It resolves the four uncertainties in
`reference/etw-poc-review.md` against the live Windows 10 (22H2, build 19045)
evidence captured 2026-12-16/17 through the human bridge, states the
honesty-marker hypotheses as confirmed / refuted / corrective, and gives the
§6 decision-matrix verdict for `windows-v2`.

## Verdict — outcome 1 (achievable with caveats)

`windows-v2` is **GO**: the ETW stream backend is buildable, on the accepted
posture (elevated execution, owner 2026-12-16), with one provider covering the
whole connection lifecycle and an owner PID on every event, a working temporal
join for short-lived processes, and bit-identical `(PID, CreateTime)`
convergence with the snapshot.

The caveats are **smaller than the reference doc predicted**, and are listed
under "Residuals" below. In particular the temporal-join complexity is lower
than feared, because `Disconnect` carries its PID (no tuple-correlation needed
for the normal case), and `Connection attempted` (SYN_SENT) *is* visible in
`Kernel-Network` (the "narrow to established-only" trigger never fires).

## Experiment results against the Pass criteria

| Exp | Question | Result | Status |
| --- | --- | --- | --- |
| 1 | Privilege floor | Unelevated `create` fails with access-denied BUT leaves a "hollow" session (`Состояние: Работает`, no `Поставщик` block, no events). Administrator attaches both providers cleanly. Minimum = Administrator. | Confirmed on Win10; `Performance Log Users` group + Win11 untested |
| 2 | Owner in the network event | Payload `PID` present, non-zero, correct on **every** opcode of `KERNEL_NETWORK_TASK_TCPIP` (`Connection attempted`/`accepted`, `Data sent`/`received`, `Disconnect issued`, `Reconnect attempted`) and `KERNEL_NETWORK_TASK_UDPIP`. Failed TCP attempt (`192.0.2.1:81`) captured with correct PID. | Confirmed; IPv6 untested |
| 3 | Short-lived processes + temporal join | 500/500 curl runs emitted `ProcessStart`+`ProcessStop` with `CreateTime`+`ImageName`; `EventsLost == 0`; 449 distinct curl PIDs joined to 13 138 of 19 914 network events by payload-PID alone, zero `OpenProcess`, no PID-reuse false match. | Confirmed; QPC interval containment unmeasurable via tracerpt |
| 4 | Snapshot/ETW convergence | `(PID, CreateTime)` bit-identical: `GetProcessTimes` FILETIME `134419407443151548` == `Kernel-Process` `ProcessStart.CreateTime` `2026-12-17T00:25:44.315154800Z` (same instant to the sub-microsecond). | Confirmed |

## Honesty-marker resolution (design.md table)

| Hypothesis | Resolution |
| --- | --- |
| Payload `PID` present, possibly zero on disconnect/timeout | **Corrective**: PID present on every opcode *including* disconnect; the "PID=0 on disconnect" half is refuted for the normal case. The socket-outlives-process edge remains unexercised. |
| `EVENT_HEADER.ProcessId` unreliable | **Not directly tested** (we read payload `PID`, not the header field). Moot for the design: the owner lives in payload `PID`, and it is correct. |
| `Performance Log Users` insufficient | **Not tested** (Standard User + Administrator only). |
| Bit-identical `(PID, CreateTime)` convergence | **Confirmed**, and it falsifies windows-v1 Decision 4's rationale parenthetical (see below). |
| Temporal join (`NetEvent.QPC ∈ [Start.QPC, Stop.QPC]`) | **Confirmed in the reduced form** (PID-keyed lookup, no false match); the full QPC-interval containment is unmeasurable from `tracerpt` (wall-clock `TimeCreated` only) and needs a native consumer. |

## Corrections to the reference doc (etw-poc-review.md)

These are recorded so the doc is read against its corrections, not as the
predictive truth it was written as:

1. **Event names.** The events are `KERNEL_NETWORK_TASK_TCPIP` /
   `KERNEL_NETWORK_TASK_UDPIP` (data-plane per-segment/per-packet), not
   `TcpIpConnect` / `TcpIpDisconnect` / `UdpIpSend`. The
   connect/send/disconnect distinction lives in the `Opcode` field.
2. **Failed TCP attempts ARE visible in `Kernel-Network`.** The
   `Connection attempted` opcode carries the SYN (size=0) with the correct
   PID, so the doc's "failed attempts need `Microsoft-Windows-TCPIP`" claim is
   refuted — the SYN_SENT scope concern (matrix outcome 2) does not arise.
3. **`Disconnect` carries a non-zero PID.** The doc's "PID=0 on close, correlate
   by tuple" is refuted for the normal process-initiated case; tuple-correlation
   is needed only for the (unexercised) socket-outlives-process edge.
4. **`ProcessSequenceNumber` is available** in both `ProcessStart` and
   `ProcessStop` — a stronger PID-reuse discriminator than `CreateTime`. The
   identity can be the triple `(PID, ProcessSequenceNumber, CreateTime)`.
5. **`CreateTime` is already the raw 100 ns FILETIME.** Both snapshot and
   stream read `EPROCESS.CreateTime`; the value converges bit-for-bit, which
   **falsifies the windows-v1 Decision 4 rationale parenthetical** "a raw 100 ns
   value cannot agree with the stream's value". The 10 ms `ProcessInstanceId`
   quantisation decision is unaffected — it is a downstream normalisation, not a
   convergence requirement. (Recorded against the archived design, not edited —
   AGENTS.md.)

## Residuals carried to windows-v2

These do not block the GO; they are the honest open items the stream design
must address (a native ETW consumer resolves several of them by construction):

- **QPC interval containment** and the **tombstone window** (5–15 s): unproven
  because `tracerpt` exposes only wall-clock `TimeCreated`. The native consumer
  reads `EVENT_HEADER.TimeStamp` (QPC) directly, which is where these are
  verified.
- **IPv6**: the entire capture was IPv4; the v6 table classes and payload
  fields are untested.
- **`Performance Log Users` group** and **Windows 11** host coverage: untested.
- **Socket-outlives-process edge** (PID=0/system on a close after process
  exit): not exercised; the tuple-correlation fallback stays as a windows-v2
  design item, not a spike result.

## Evidence trail

- Capture artifacts and exact commands are in the task evidence notes in
  `tasks.md` (tasks 0.1, 1.1, 2.1, 3.1, 4.1) and, for the decisive exp-4 run,
  `reference/exp4_complete.ps1` (the one-shot script that produced the
  bit-identical match; run elevated, PowerShell 5.1, ASCII-only).
