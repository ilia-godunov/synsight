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
  — Evidence (partial): Windows 10 22H2 (build 19045), user
  `desktop-n0c9toi\polzun`, Standard-User and Administrator contexts both
  exercised (2026-12-16). Win11 and the `Performance Log Users` context not
  yet tested.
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
  — Evidence (Win10, 2026-12-16, owner-pasted): Standard User —
  `logman create trace … -ets -p "Microsoft-Windows-Kernel-Network"` fails with
  «Отказано в доступе» (access denied) at the provider-enable step, BUT a
  trace session object still reports «Состояние: Работает» with «Записано
  буферов: 1» and **no «Поставщик» (Provider) block** in `logman query` — a
  hollow session capturing no kernel events. Administrator — both providers
  attach cleanly (GUID `{7DD42A49-5329-4832-8DFD-43D979153A88}` /
  `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`, keyword masks shown, buffers
  written). Minimum working level on Win10 = Administrator. The "hollow
  session" shape (runs, but no Поставщик block → no events) is the silent
  event-less failure the Pass criterion names; the discriminator is the
  presence/absence of the Поставщик block, not the session state. Pending:
  Win11, `Performance Log Users` group.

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
  — Evidence (Win10 22H2, 2026-12-16, owner-pasted, capture exp2.etl):
  payload `PID` present, non-zero, and correctly identifying the initiator —
  `nslookup.exe` → `1.1.1.1:53` = PID 23076; failed `curl` → `192.0.2.1:81` =
  PID 20096 (the SYN attempt IS captured despite the host never answering).
  Two corrections to the reference doc's hypotheses: (a) the events are
  `KERNEL_NETWORK_TASK_TCPIP` / `KERNEL_NETWORK_TASK_UDPIP` (data-plane
  per-segment/per-packet), NOT `TcpIpConnect`/`TcpIpDisconnect`/`UdpIpSend` —
  the connect/send/disconnect distinction is in the Opcode field, not the
  task name; (b) a failed TCP attempt does reach `Kernel-Network` (SYN
  segment, size=0), contradicting "failed attempts invisible without the
  TCPIP provider". Still open within #2: the Opcode distribution
  (connect/send/disconnect) and whether disconnect carries PID=0; IPv6.
  — Opcode distribution resolved (2026-12-16): `KERNEL_NETWORK_TASK_TCPIP`
  carries the full lifecycle in the Opcode field — `Connection attempted`
  (SYN_SENT), `Connection accepted`, `Data sent`, `Data received`,
  `Disconnect issued`, `Reconnect attempted` — and **every opcode carries a
  non-zero payload PID**, including `Disconnect issued` (PID 20096 = our
  failed curl, 1204, 24452, …). `KERNEL_NETWORK_TASK_UDPIP` likewise carries
  PID on `Data sent/received over UDP`. This **refutes the reference doc's
  hypothesis that disconnect carries PID=0 and needs tuple-correlation with
  the open** for the normal process-initiated case: one provider covers the
  whole lifecycle with an owner on every event. Remaining honest gaps: (a)
  the "socket outlives its process" edge (reference: PID may be 0/system if
  the socket lived past process exit) is NOT exercised by normal
  disconnects — it is experiment 3's territory; (b) IPv6 — this capture was
  all IPv4.

## 3. Experiment 3 — short-lived processes and the temporal join (uncertainty #3)

- [ ] 3.1 Run ~500 rapid short-lived `curl.exe` calls (process exits before
  user-space can poll it). Verify (Pass): ≥ 99.5% of their network events join
  a `(PID, CreateTime, ImageName)` record without `OpenProcess` and without
  false-matching a reused PID; every run has a `ProcessStart`+`ProcessStop`
  pair; `NetEvent.QPC` falls inside `[StartEvent.QPC, StopEvent.QPC]` (record
  the max desync delta if it does not); `EventsLost == 0`.
  — Evidence (Win10 22H2, 2026-12-16, capture exp3.etl, two providers one
  session): `EventsLost == 0` (ETL header; 1980 buffers written), so no
  buffer loss across the 500-process run. The temporal join WORKS: 449 of 500
  curl runs emitted `ProcessStart` (with `CreateTime` + `ImageName`); 449
  distinct curl PIDs produced network events (13 138 of 19 914 `Kernel-Network`
  TCP events attributed to those PIDs purely by payload-PID lookup, zero
  `OpenProcess`); unique-PID == start-PID == 449, so PID reuse produced no
  false match. Honest caveats: (a) the 51 missing starts are a classification
  limit, not proven loss — the capture's `ProcessStart (all)` = 455 (449 curl +
  6 non-curl), i.e. the process-start event population is near-complete and the
  delta to 500 is under investigation; (b) `ProcessStop` count is unresolved —
  the parse matched thread-events (`WorkOnBehalfThreadID`), not process stop,
  so "every run has a ProcessStop pair" is not yet confirmed; (c) the QPC
  interval containment (`NetEvent.QPC ∈ [Start.QPC, Stop.QPC]`) is not yet
  measured — the join above is by PID-only lookup, not yet the full temporal
  containment.
  — RESOLVED (2026-12-17, exp3_proc.txt, full signature table): the earlier
  "449 start / 0 stop" was a parse defect, superseded by exact EventID counts.
  `Kernel-Process` EventID 1 = ProcessStart (504 events: 500 curl + 4
  system), EventID 2 = ProcessStop (507 events: 500 curl + 7 pre-existing),
  curl start+stop = 1000 = exactly 500 starts + 500 stops. **Every one of the
  500 curl runs produced BOTH a ProcessStart and a ProcessStop** with
  `CreateTime` + `ImageName` (both events carry `ImageName`), and `EventsLost
  == 0` — so the Pass criteria "every run has a Start+Stop pair" and
  "EventsLost == 0" are MET at 100%, not the placeholder 99.5%. The
  payload-PID join (449 distinct curl PIDs → 13 138 network events, zero
  false match) stands. **Finding for windows-v2**: both events also carry
  `ProcessSequenceNumber` — a kernel identity key stronger than `CreateTime`
  for PID-reuse discrimination; the identity can be the triple `(PID,
  ProcessSequenceNumber, CreateTime)`. **Unmeasurable from tracerpt**: QPC
  interval containment (`NetEvent.QPC ∈ [Start.QPC, Stop.QPC]`) — `tracerpt`
  emits only wall-clock `TimeCreated`, not the raw `EVENT_HEADER.TimeStamp`
  QPC; that check needs a native ETW consumer. The 449-vs-500 delta on
  distinct curl PIDs *producing network events* is the only remaining open
  detail (some of the 500 may have emitted no TCP event within the capture
  window); it does not affect the join conclusion.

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
  — Status (2026-12-17, session paused before this is resolved): NOT closed.
  Snapshot-side captured — PID 17616 (`powershell`), `GetProcessTimes`
  FILETIME `134419394636737410` — but the ETW-side `CreateTime` of a process
  whose `ProcessStart` landed inside a session was not successfully captured.
  Root cause of the drag: the last capture run omitted the `logman query`
  confirmation after `create`, so the session may not have been live when the
  probe process started; the process's `ProcessStart` event was therefore
  absent from the ETL (the 13 events mentioning 17616 were thread events —
  EventID 3/4/5 — where `Execution ProcessID=17616` names the owning process,
  not a ProcessStart). This is exactly the reference-doc §4 caveat "Kernel-
  Process sees only processes started after session start". Resume recipe (do
  NOT re-derive): `logman create … -p "Microsoft-Windows-Kernel-Process" …
  -ets` → `logman update … -p "Microsoft-Windows-Kernel-Network" -ets` →
  **`logman query SynSightExp4 -ets` (confirm two Provider blocks)** →
  `Start-Process powershell -NoProfile -Command 'Start-Sleep -Seconds 60'
  -PassThru` (record `$p.Id` + `$p.StartTime.ToFileTime()`) → `Start-Sleep 3` →
  `logman stop -ets` → tracerpt `-of XML -y` → extract `CreateTime` for that
  PID from a `Kernel-Process` EventID 1 (ProcessStart) event. The bit-identical
  match of the two `CreateTime` values is the Pass evidence. The ETL itself is
  unreadable on the Linux host — all parsing is tracerpt on the Windows side.

## 5. Findings record and decision

- [ ] 5.1 Write the findings record: each experiment's result against its Pass
  criterion (thresholds are placeholders pending owner confirmation — proposal
  Open Questions), the design.md honesty-marker table resolved per hypothesis
  (confirmed / refuted / corrective), and the §6 decision-matrix outcome
  (1 achievable-with-caveats / 2 re-scope / 3 not-achievable). This is the
  spike's only output and the input to the `windows-v2` proposal — or to the
  scope decision returned to the owner.
