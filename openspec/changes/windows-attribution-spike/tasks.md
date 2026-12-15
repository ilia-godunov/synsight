# Tasks: Windows attribution spike

Research queue for the `windows-attribution-spike` change. This is a gate, not
an implementation: no product code, no spec changes (`skip_specs: true`). The
four experiments and the decision matrix are specified in
`reference/etw-poc-review.md` §5–§6 (owner-authored source material); the
method under test and the ADR reconciliations are in `design.md`. Tasks here
name the verification for each step; the experiment detail lives in the
reference doc, not here.

## Execution context

The experiments run live on the owner's Windows machines through the human
bridge (the pattern of windows-v1 task 4.3): the orchestrator gives commands,
the owner pastes output, the orchestrator records the result. The PoC capture
tooling (task 0) is throwaway diagnostic tooling — `logman` / `wpr` where
sufficient, plus at most a ~150–200-line C++ ETW consumer built on the Windows
host if payload `PID` parsing and the temporal join cannot be read from a
`tracerpt` dump. It is never merged into the library.

These are human-confirmation items: each is ticked by the orchestrator at
acceptance, with the owner's pasted output as the evidence (windows-v1 task 4.3
precedent). Nothing here is ticked until its experiment has actually run.

## 0. Stand and capture tooling

- [ ] 0.1 Two clean test hosts (or VMs): Windows 10 (21H2/22H2) and
  Windows 11 (23H2/24H2), three launch contexts each (Standard User,
  `Performance Log Users`, Administrator).
- [ ] 0.2 A capture path that can read, per network event: the
  `EVENT_HEADER.ProcessId`, the payload `PID` field, and the
  `EVENT_HEADER.TimeStamp` in the session QPC domain; and per process event:
  `ProcessStart` (`ProcessID`, `CreateTime`, `ImageName`) and `ProcessStop`.
  Verify: the tooling reproduces one known event on one host before the
  experiments run. If `logman`+`tracerpt` cannot expose the payload `PID`,
  build the throwaway C++ consumer (Windows host, MSVC, not merged).

## 1. Experiment 1 — privilege floor (uncertainty #1)

- [ ] 1.1 Under all three contexts, attempt a real-time ETW session subscribing
  to `Kernel-Network` and `Kernel-Process`; record the exact Win32 codes from
  `StartTrace`, `EnableTraceEx2`, `OpenTrace`. Verify (Pass): the minimum
  working privilege level is recorded on both OSes, with no silent
  event-less "success" — and the exact failing step where a lower context
  stops.

## 2. Experiment 2 — owner in the network event (uncertainty #2)

- [ ] 2.1 Under Administrator, generate three traffic kinds: a successful TCP
  request (`curl.exe https://example.com`), a failed TCP attempt (closed
  port / unreachable IP), and outgoing UDP (`nslookup.exe …` + a browser QUIC
  request). Verify (Pass): in ≥ 99% of `TcpIpConnect` and `UdpIpSend` events
  (v4 and v6) the payload `PID` is non-zero and matches the initiating
  process, regardless of `EVENT_HEADER.ProcessId` garbage. Record whether a
  failed TCP attempt reaches `Kernel-Network` at all, and whether
  `Microsoft-Windows-TCPIP` carries it instead (this decides the SYN_SENT
  scope question, decision matrix outcome 2).

## 3. Experiment 3 — short-lived processes and the temporal join (uncertainty #3)

- [ ] 3.1 Run ~500 rapid short-lived `curl.exe` calls (process exits before
  user-space can poll it). Verify (Pass): ≥ 99.5% of their network events join
  a `(PID, CreateTime, ImageName)` record without `OpenProcess` and without
  false-matching a reused PID; every run has a `ProcessStart`+`ProcessStop`
  pair; `NetEvent.QPC` falls inside `[StartEvent.QPC, StopEvent.QPC]` (record
  the max desync delta if it does not); `EventsLost == 0`.

## 4. Experiment 4 — snapshot/ETW convergence (uncertainty #4)

- [ ] 4.1 Hold a long-lived TCP connection during the session and take a
  snapshot (`GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` +
  `GetProcessTimes` / `NtQuerySystemInformation`). Verify (Pass): the
  `(PID, CreateTime)` key and the normalised image path match 100% between
  snapshot and ETW `ProcessStart` for ordinary processes and services; the
  `(local_ip, local_port, remote_ip, remote_port)` tuple matches. Record the
  result against windows-v1 Decision 4's "a raw 100 ns value cannot agree with
  the stream's value" rationale (design.md Reconciliation 2 — a bit-identical
  pass falsifies that parenthetical while the 10 ms quantisation decision
  stands; the findings record must state which).

## 5. Findings record and decision

- [ ] 5.1 Write the findings record: each experiment's result against its Pass
  criterion (thresholds are placeholders pending owner confirmation — proposal
  Open Questions), the design.md honesty-marker table resolved per hypothesis
  (confirmed / refuted / corrective), and the §6 decision-matrix outcome
  (1 achievable-with-caveats / 2 re-scope / 3 not-achievable). This is the
  spike's only output and the input to the `windows-v2` proposal — or to the
  scope decision returned to the owner.
