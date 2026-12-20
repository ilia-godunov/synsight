# Tasks: Windows v2

Work queue for the `windows-v2` change: the ETW event stream backend. The
spike (`windows-attribution-spike`) settled the mechanism; the delta specs
(`cli`, `tcp-events`) are the behaviour source of truth, `design.md` the
structure. Lane assignment follows `AGENTS.md` by path: `src/windows10/` and
`src/linux/`/`src/core/` go to `implementer` (flash since 2026-12-17 — the
owner's lane experiment, whose success is evaluated against the criteria in
`docs/history/lessons-learned.md`); build glue, CLI plumbing, docs and
mechanical edits also go to `implementer` (the `implementer-lite` role was
removed 2026-12-17). The run lead is a coordinator
only and runs pro.

## Execution order (slices)

Sequential slices, each a scoped `claude -p` run finished with a checkpoint
commit (evidence in the message). The orchestrator verifies the diff and
pushes. Role gates at their listed slice.

| Slice | Tasks | Lane | Gate after |
| --- | --- | --- | --- |
| 1 — decoders + clock | 1.1–1.3 | implementer | `qa` (Linux unit fixtures) |
| 2 — state machine + cache | 2.1–2.3 | implementer | `qa` |
| 3 — ETW consumer + backend | 3.1–3.4 | implementer | `qa` (MSVC build + Windows CI smoke) |
| 4 — CLI + live | 4.1–4.4 | implementer | `reviewer` (archive gate) |
| 5 — release | 5.1 | release | — |

`architect` owns `design.md` and any ADR. `reviewer` runs one read-only pass
over the diff before archive. Live verification (slice 4) is the human-bridge
step: the orchestrator gives commands, the owner pastes output on their
Windows machines.

### Keeping this plan accurate

A change to a task, lane or gate lands in the same commit that changes it; the
table dies with the archive (the poc-v1/windows-v1 rule).

## 1. ETW payload decoders + clock conversion (`src/windows10/`, `tests/unit/`)

- [x] 1.1 Pure payload decoders for `KERNEL_NETWORK_TASK_TCPIP` /
  `KERNEL_NETWORK_TASK_UDPIP` (design.md Decision 3): opcode → transition kind,
  payload `PID`/`saddr`/`daddr`/`sport`/`dport` extraction, family projection.
  Platform-free, no Windows header. Verify: unit test on Linux against byte
  fixtures covering every opcode (`Connection attempted`/`accepted`,
  `Data sent`/`received`, `Disconnect issued`, UDP sent/received), both
  families, network-order ports, LE pid. FALSIFIED BY 4.3 LIVE (the withdrawn
  first tick): the hand-coded opcode numbers and fixed 28/52-byte layout were
  wrong against real data; re-ticked after the rewrite onto the
  TDH-schema-compiled plan architecture below.
  RE-FALSIFIED BY VARIANT A (2026-12-21, owner decision): the re-tick's own
  evidence below encodes the falsified opcode map (12=attempt, 15=accepted).
  Variant A (design.md Decision 2) corrects it: 12/28 = client-side
  Established (post-handshake), 15/31 = accept-side only (consumed, no
  record), 16 = SYN-retransmit (consumed). Tick withdrawn — re-earn in the
  Variant-A implementer run.
  — Evidence (re-earned 2026-12-21, Variant A — supersedes the pre-Variant-A
  evidence that encoded the falsified 12=attempt/15=accepted map):
  `unit.test_etw_parse` green in verify.sh, rewritten onto the Variant-A
  opcode map (design.md Decisions 2/3): 12/28 classify to the renamed
  `ConnectionEstablished` member (the client-side established signal, fired
  after the 3-way handshake) with the live id-12 and synthetic id-28
  fixtures asserting the full projection — PID@0/size@4 field order,
  network-order addresses/ports, LE pid, saddr/sport → local, daddr/dport →
  remote; 15/31 are consumed with no record: the dump-faithful plan still
  executes over the live id-15 / synthetic id-31 payloads (the
  Connectionattempted.Args template), but decode yields nullopt and the
  classification carries no opcode — 15/31 join 14/16/17/18/30/32/34/49 in
  the consumed set, so the transport's existing empty-opcode path consumes
  them before any plan compile (no transport logic change); 13/29 →
  DisconnectIssued; 10/11 data; UDP 42/43/58/59; family read from the
  EventId never from payload length (33 and others unclassified); plan-key
  equality; truncation → no record. The `ConnectionAttempted` /
  `ConnectionAccepted` enum members are gone — the decoder cannot produce
  an attempt or accept opcode, and the seam's `TcpTransitionKind::Attempt`
  is never projected by the Windows path (grep-clean in src/ and tests/;
  the enum value remains for the Linux path). The Windows-only half
  (tdh_schema_compiler; the etw_transport rekey) is untouched except
  comments, so its MSVC compile remains written-unverified on this host,
  left for the post-push Windows CI job (unchanged status). Suite 35/35
  tests passed (2 disabled), clang-tidy naming gate green, openspec
  validate 10/10.
- [x] 1.2 QPC → `QueryInterruptTime` conversion (design.md Decision 1): the
  linear map `interrupt_ns(t) = IT0 + (t − QPC0)·1e9/qpf`, 128-bit intermediate
  (`_umul128`/`_udiv128` under MSVC, `unsigned __int128` otherwise; fixture
  reference computed by a portable 64-bit decomposition).
  Verify: unit test on Linux, injected anchor/frequency, the minutes-long
  64-bit-overflow boundary, the non-decreasing clamp.
  — Evidence: `unit.test_etw_clock` green in verify.sh: injected anchor/
  frequency throughout, delta 0 → IT0, exact small values, the minutes-long
  boundary (30 min at 10 MHz: delta·1e9 = 1.8e19 > 2^63; 60 min: 3.6e19 >
  2^64 — asserted exactly; a naive 64-bit multiply wraps), the non-decreasing
  clamp (below/equal/above `last_emitted`), `t < QPC0` clamps to IT0 (no
  unsigned-wrap subtraction), qpf = 0 → `last_emitted`, saturation to
  UINT64_MAX. 128-bit intermediate: `_umul128`/`_udiv128` under `_MSC_VER`,
  `unsigned __int128` otherwise; the MSVC branch compiles on the post-push
  Windows CI job, not on this host. Nuance vs the task text: the test-side
  reference is a portable 64-bit decomposition (`(delta/qpf)·1e9 +
  ((delta%qpf)·1e9)/qpf`), not a `__int128` fixture path — QA's review caught
  the original `__int128` test reference as a Windows CI compile break (the
  test is registered on both hosts), fixed before the checkpoint commit.
- [x] 1.3 Process-event decoder: `Kernel-Process` EventID 1/2 → `ProcessID`,
  `ProcessSequenceNumber`, `CreateTime`, `ImageName`. Verify: unit test on
  Linux against byte fixtures, both event ids. FALSIFIED BY 4.3 TDH SCHEMA
  (the withdrawn first tick): the hand-coded offsets were wrong (PSN sits at
  offset 4 in the versions that carry it, not the trailing tail; ImageName is
  AnsiString on ProcessStop, not UTF-16); re-ticked after the rebuild on the
  TDH-plan path below.
  — Evidence: `unit.test_etw_process_parse` green in verify.sh, rebuilt on the
  TDH-plan path (design.md Decisions 3/4, corrected 2026-12-17): per-version
  plans (Start Ver 0–3, Stop Ver 0–2) transcribed verbatim from the runtime
  TDH dump; the live raw-hex fixtures parse with PSN at index 1/offset 4
  (UInt64) only on the PSN-bearing versions (Start Ver 3, Stop Ver 2; absent
  → 0), CreateTime as raw FILETIME, ImageName read per its runtime type —
  UnicodeString NUL-terminated UTF-16LE on Start, AnsiString on Stop (the
  live Stop name is the EPROCESS-truncated "copilotapp_pro", asserted as-is)
  — the MandatoryLabel SID walk (S-1-16-8192), exact full-payload consumption
  (420/420, 99/99), synthetic non-PSN versions, and truncation → no record.
  The live bytes additionally falsified the old decoder's 2-byte string
  length-prefix assumption (strings are NUL-terminated, no prefix) — recorded
  here, not in the withdrawn note. Windows-only compiler half
  written-unverified, left for the post-push Windows CI job.

## 2. Connection state machine + process cache (`src/windows10/`, `tests/unit/`)

- [x] 2.1 Connection state machine (design.md Decision 3/2): opcode → record,
  established-outbound (Variant A), `established_reported` dedup, always-close,
  bounded 16 384-entry table with the eviction order. Verify: unit test on
  Linux with injected records — full lifecycle, repeated
  establish swallowed, duplicate close still reported, eviction order.
  — FALSIFIED BY VARIANT A (2026-12-21): the re-tick's own evidence below
  encodes the pre-Variant-A mechanism (12=Attempt/SynSent, 15=accept-annotated
  Established). Variant A (design.md Decision 2) corrects it: 12/28 is
  Established (opens the lifecycle), 15/31 accept-side only (no entry), failed
  connects never create entries (no "attempt" tier). Tick withdrawn — re-earn
  in the Variant-A implementer run; the evidence block below is superseded.
  — Evidence (re-earned 2026-12-21, Variant A — supersedes the pre-Variant-A
  evidence that encoded the attempt-annotated mechanism):
  `unit.test_etw_state_machine` green in verify.sh, rewritten to the
  Variant-A machine (design.md Decisions 2/3): full lifecycle 12 →
  `TcpTransition{Established}`/`TcpState::Established` then 13 →
  `Close`/`TcpState::Closed`, entry retained across close; repeated
  establishment swallowed (a second 12 with no intervening close emits
  nothing); close resets `established_reported`, so a fresh 12 on the same
  tuple re-reports Established and refreshes the stored attribution;
  reconnect shape (12 re-opens the lifecycle after a close; no
  `ReconnectAttempted` member exists and opcode-16 state-machine semantics
  are untested per design.md's opcode-16 note); a failed connect never
  creates an entry (data events consumed, entry_count 0, and an untracked
  close is still emitted — never-drop); duplicate close still reported (no
  close-dedup flag); family is part of the key (a v4-mapped-v6 tuple is its
  own entry — 12/13-based); data / UDP-receive / Unknown consumed; UDP send
  → one `UdpDatagram` per event; EventsLost flush + post-loss rebuild (a
  post-loss 12 re-reports Established, an untracked post-loss close still
  emits); two-tier eviction at the full 16 384 capacity in the documented
  order (closed oldest-first → `evicted_closed`, then oldest active →
  `evicted_active`; the never-established tier and its counter are gone).
  `established_attribution_for` (renamed from `attempt_attribution_for`)
  keeps the four-tuple close-fallback correlation with the established-time
  attribution, latest establish wins. No code path in the Windows stream
  produces `TcpTransitionKind::Attempt` (grep-clean in src/ and tests/; the
  seam value remains for the Linux path). The pipeline-level legs were
  rewritten with it (`unit.test_etw_attribution` green: established-time
  tuple-correlation fallback, pid-0 mark, never drop). Suite 35/35 tests
  passed (2 disabled), clang-tidy naming gate green, openspec validate
  10/10.
- [x] 2.2 Process cache + temporal join (design.md Decision 4): key
  `(PID, ProcessSequenceNumber, CreateTime)` where the event's version carries
  PSN, else `(PID, CreateTime)` fallback; seed entries (session-start lower
  bound), `Start.QPC ≤ t ≤ Stop.QPC` containment, PID-reuse candidate list,
  tombstone with provisional 15 s `W` + reaping. Verify: unit test on Linux
  with injected QPC clocks — reuse distinguished, short-lived attributed, late
  event inside tombstone joins, stale outside drops-to-rule.
  — Evidence: `unit.test_etw_process_cache` green in verify.sh: PID reuse
  distinguished (candidate list, newest-Start containment across the
  tombstone overlap), short-lived attributed, late event inside the
  tombstone joins (Stop+W edge), stale outside drops-to-rule (Stop+W+1),
  seed entries with session-start lower bound, same-(PID, CreateTime) seed
  merge (sequence-number wildcard for seeds; same CreateTime with two known
  differing sequence numbers is reuse — the literal triple key), ProcessStop
  for an unknown PID still attributes, W = 15 s in QPC ticks injected via
  qpf, reaping at horizon > Stop + W.
- [x] 2.3 Attribution output + socket-outlives-process fallback (design.md
  Decision 4): `quantise_creation_time` shared pure function (moved out of
  windows-v1's anonymous namespace), tuple-correlation then pid-0
  `ProcessExited` mark, never drop. Verify: unit test on Linux for the
  quantisation and the fallback branches.
  — Evidence: `unit.test_etw_attribution` green in verify.sh:
  quantise_creation_time shared pure function (`process_identity.*`, moved
  out of windows-v1's anonymous namespace — `windows10_backend.cpp` now
  includes and calls it) with exact FILETIME→Unix-ns quantised values, close
  fallback tuple-correlation then pid-0 `Completeness::ProcessExited` mark,
  never drop (unresolvable established/UDP still emitted marked),
  payload pid 0 never resolves via the cache (the unknown sentinel), and
  QPC→interrupt-ns applied at emission with the non-decreasing clamp and
  re-anchor.

## 3. ETW consumer + backend (`src/windows10/`, Windows CI)

- [x] 3.1 Native real-time ETW consumer: `StartTrace`/`EnableTraceEx2`/
  `OpenTrace`/`ProcessTrace` on a background thread, both providers, QPC
  session clock, `EventRecordCallback` → decoders → state machine/cache →
  pending deque. Verify: compiles under MSVC; `start_stream`/`stop_stream`
  lifecycle correct on the Windows CI smoke (slice-4 live is the real gate).
  — Evidence: Windows CI run 50184833950 green on the current graph —
  the `_WIN32` TUs (`etw_transport`, `etw_stream_source`,
  `tdh_schema_compiler`) compile under MSVC, and the
  `start_stream`/`stop_stream` lifecycle smoke now exists and passed
  ("CLI smoke: monitor (elevation-adaptive)" and "CLI smoke: sync
  (elevation-adaptive)" both green, added by task 4.1). Supersedes run
  50117066724 (which predates the TDH graph change). The remaining
  behavioural gate is 4.3 live (real traffic, both providers) — held open
  there, not here.
- [x] 3.2 `Windows10Backend::start_stream`/`stop_stream` replace the
  `InsufficientPrivileges` stub; unelevated path keeps that convention via
  `EnableTraceEx2` failure with the hollow-session guard (design.md Decision 5).
  `EventsLost` → `dropped_os_buffer()` + connection-table flush. Verify: compiles
  under MSVC; Linux build unchanged (CI green).
  — Re-earned 2026-12-18 (Finding A); the evidence block is rewritten below.
  — Evidence (re-earned 2026-12-18, Finding A): `scripts/verify.sh` green on
  the final tree (35/35 tests passed, 2 disabled, clang-tidy gate green,
  openspec validate 10/10), proving the Linux build unchanged by the new
  `on_decode_failure` channel. QA code-inspected the _WIN32 wiring: both
  `if (!plan)` sites report to the sink after the `sink_ == nullptr` guard;
  the stream source counts one per event into `dropped_os_buffer()` and
  Warn-traces the failing `(ProviderGuid, EventId, Version, Is64Bit)` key
  once per key, with no connection-table flush; the unelevated hollow-session
  guard and EventsLost wiring are unchanged (every `EnableTraceEx2` failure
  stops the session before returning `InsufficientPrivileges`). The MSVC
  compile of the edited TUs is written-unverified on this host — the
  post-push Windows CI job re-earns it (the old 50117066724 compile evidence
  predates the Finding A/C edits and no longer covers these TUs).
- [x] 3.3 The 1 s housekeeping timer (tombstone reaping + clock re-anchor +
  resume re-anchor via `PowerSettingRegisterNotification`). Verify: compiles
  under MSVC; the pure housekeeping logic unit-tested where separable.
  — Re-earned 2026-12-18 (Finding A); the separable pure half below is unchanged and re-verified, and the Finding A wiring is code-inspected — see the evidence block.
  — Evidence (the separable pure half; the 1 s timer-thread + resume-
  notification wiring and its MSVC compile are written but unverified on this
  host — the post-push Windows CI job confirms them, together with the
  unticked 3.1): `unit.test_etw_housekeeping` green in verify.sh —
  the anchor double-read agreement check (identical pairs, 1-tick exactness
  at 10 MHz, floor division at 3 Hz, the 1 ms tolerance edges inclusive,
  zero-QPC-advance jump fails) with the 128-bit intermediate exact at the
  minutes-long boundary (30 min at 10 MHz: delta·1e9 = 1.8e19 > 2^63; 60 min:
  3.6e19 > 2^64 — asserted exactly, and the test proves a naive 64-bit
  multiply wraps to a wrong smaller value), discrepancy edges (qpf = 0,
  backwards QPC / interrupt time, scaled-product overflow → UINT64_MAX →
  disagreement), and the re-anchor predicate (periodic 1 s cadence threshold,
  suspend-episode detection at the 100 ms excess edge ± 1 ns, suspend
  precedence over periodic, backwards inputs, the 60-minute boundary reads
  Periodic not a false Suspend). Tombstone reaping (the timer's other half)
  is covered by `unit.test_etw_attribution` (reap at Stop+W+1, not at Stop+W)
  and `unit.test_etw_process_cache::test_reaping_and_horizon`. Full
  verify.sh green: 35/35 tests (2 disabled), clang-tidy naming gate over every src/
  include file (the new Windows-only TUs are empty TUs on Linux, the
  clock_win32.cpp precedent), openspec validate 10/10. Re-earned after the Finding A edit: the `on_decode_failure` channel (transport report → stream-source count + once-per-key Warn trace) is QA code-inspected against design.md's corrected risk note; its MSVC compile is written-unverified and confirmed by the post-push Windows CI job.
- [x] 3.4 CMake: new Windows-only TUs gated under `WIN32`, `advapi32` +
  `powrprof` linked (powrprof for `PowerSettingRegisterNotification`);
  `src/windows10/` sources split pure (Linux-tested) vs transport
  (Windows-only), mirroring windows-v1. Verify: `windows-latest` configure +
  build green; the existing Windows CI smoke steps still green.
  — Evidence: Windows CI run 50184335324 green — windows-latest configure +
  build (MSVC + Ninja) green on the current graph (incl. the later
  `tdh_schema_compiler.cpp` TU and the `tdh` link added under `WIN32`),
  the existing CLI smoke steps (check/snapshot, monitor/sync refused
  exit 3) still green, both artifacts (`synsight-cli-windows`,
  `synsight-lib-windows`) uploaded. (Supersedes run 50117066724, which
  predates the TDH graph change and no longer covers this task's build.)

## 4. CLI, live, docs

- [x] 4.1 CLI: un-refuse `monitor`/`sync` on Windows — remove the `_WIN32`
  exit-3 branch; `check` reports stream truth per elevation. Verify: Windows CI
  smoke updated (elevated monitor starts, unelevated exits 3).
  — Evidence (host-provable half; the elevation-dependent MSVC half is
  written-unverified and left for the post-push Windows CI job — the
  elevation branch of the check smoke, the elevated monitor/sync smokes, and
  the MSVC compile of the shared monitor/sync body — with 4.3 live as the
  behavioural gate; the forced-unelevated runas smoke cannot de-elevate on a
  GitHub runner and skips there, so the unelevated-exit-3 assertion fires
  only on 4.3 live):
  `scripts/verify.sh` green on the final tree (Linux build unchanged, 35/35
  tests, clang-tidy, openspec validate 10/10) — the refusal removal makes the
  Linux monitor/sync body the shared path, so the Linux gate directly proves
  the shared-path restructure; `unit.test_windows10_probe` green — the pure
  elevation→stream_supported mapping (4 cases; only elevated+query-ok claims
  support, unknown elevation never does) and both refusal texts (the Windows
  detail names the stream absence and the elevation requirement; the Linux
  detail is byte-identical to the pre-refactor text); Linux CLI smoke —
  `monitor` exits 3, stdout empty, stderr unchanged by the refactor; ci.yml
  yaml.safe_load-parsed (14 windows steps, the 5 pwsh smokes
  elevation-adaptive with the refusal assertions preserved on the unelevated
  branch).
- [x] 4.2 Docs: `docs/building.md` Windows section, README stream-support note.
  Verify: rendered, correct.
  — Evidence: `docs/building.md` §7 and README updated to the
  elevation-conditional contract (elevated monitor/sync run the ETW stream;
  unelevated exit 3 with a stderr diagnostic naming the stream absence before
  a session starts; `check` reports stream truth per elevation; the
  trace-file-opens-before-start caveat stated; the link libraries corrected
  to iphlpapi/mincore/advapi32/powrprof, windows-v2 task 3.4). QA
  read-render: section numbering sequential, code fences balanced, referenced
  files exist, no claim contradicts the cli delta spec or design.md
  Decision 5; verify.sh green proves the tree with the doc edits builds and
  tests unchanged.
- [x] 4.3 Live verification on the owner's Windows machines (human bridge):
  elevated monitor produces TCP established/close + UDP flow events on
  real traffic (Variant A: no attempt phase — see Decision 2); unelevated
  monitor exits 3; `(PID, CreateTime)` identity
  matches the snapshot. Measure the tombstone `W` skew and the QPC containment
  delta (design.md Decision 6). Verify: owner-confirmed output.
  — Evidence (unelevated half, 2026-12-18, owner-confirmed — Win10 22H2,
  user Polzun): `check --json` →
  `{"subsystem":"snapshot","supported":true}` and
  `{"subsystem":"stream","supported":false,"reason":"InsufficientPrivileges"}`.
  `snapshot --json` → full connection table (228 records: TCP v4/v6 + UDP
  v4/v6), confirming the ADR-0020 fact that the table is returned at both
  elevation levels; the unelevated difference is attribution only —
  `exe_path`/`start_time_ns` populated only for same-session user processes
  (chrome.exe, OneDrive.Sync.Service.exe, Happ.exe, esrv.exe), empty/zero for
  protected or other-session PIDs (System PID 4, and e.g. 9596). `monitor
  --json` → `EXIT=3` (InsufficientPrivileges), the required unelevated-refusal
  signature. Elevated half pending.
  — Evidence (elevated half, 2026-12-21, owner-confirmed — Win10 22H2,
  user Polzun, raw `logman` capture + `tracerpt`, 2656 events): `check --json`
  → stream supported:true. `monitor --json` (30 s, VPN off): 290 events —
  TcpConnectAttempt 112, TcpClose 79, UdpFlowAnnounced 99, **Established 0**.
  Raw `Kernel-Network` trace opcode counts: DataSent 607, DataReceived 732,
  Attempt(12) 112, Disconnect(13) 230, Accepted(15) 91, Reconnect(16) 87,
  TCPCopy(18) 710, UDP 42/43/59 = 10/45/30.
  **FINDING (falsifies design.md Decision 2/3):** all 91 "Connection
  accepted" events are loopback (127.0.0.1↔127.0.0.1; 84× esrv_svc pid
  23320, 7× pid 24644); zero accepted for external outbound connections
  despite 112 external attempts + 607/732 data events. Independent expert
  review confirmed and SHARPENED this: (a) opcode 15 fires ONLY on the
  accepting side, invisible to the outbound client; (b) opcode 12
  "Connection attempted" is in fact the client-side ESTABLISHED signal —
  it fires AFTER the 3-way handshake completes, not at SYN_SENT (its TDH
  template carries sndwinscale, only known post-SYN-ACK; a failed connect
  emits no 12). So the design's `12→Attempt(SynSent), 15→Established`
  map is doubly wrong: 12 is already Established and 15 is inbound-only.
  The whole "attempt-annotated outbound" mechanism (Decision 2) rests on a
  false premise. Expert proposes Variant A (stay on Kernel-Network:
  12/28→Established, 13/29→Close, 15/31 inbound-only, filter 10/11/18) vs
  Variant B (hybrid with Microsoft-Windows-TCPIP for true SYN_SENT + failed
  attempts). Variant A chosen by owner 2026-12-21 — 4.3 stays open pending the
  Variant-A implementer run + re-verify on the corrected binary.
  — Evidence (Variant-A re-verify, 2026-12-21, owner-confirmed, corrected
  binary): `monitor --json` (20 s) → 50 events: TcpEstablished 15, TcpClose
  35, zero Attempt/SynSent. Opcode 12 now projects Established — the
  falsified attempt tier is gone live, matching design.md Decision 2.
  Second run (30 s, VPN off): 241 events — TcpEstablished 80, TcpClose 59,
  UdpFlowAnnounced 102; families Ipv4 239 / Ipv6 2 (both link-local
  mDNSResponder, fe80:: — IPv6 decode correct, and zero v4-mapped-v6,
  confirming the dual-stack no-double-report invariant on the stream). No
  external IPv6 established (no global IPv6 route on the link) — environmental,
  not a decode defect.
  — Evidence (tombstone W containment — the Decision 6 measurement,
  2026-12-21, owner-confirmed, corrected binary): `monitor --json --duration
  75` (elevated) against a loopback TCP listener, 200 short-lived `curl.exe`
  (each opens a connection and exits). Result: 200 TcpEstablished + 200
  TcpClose, all 400 attributed to curl.exe at `completeness: 0` (Complete),
  `unattributed_all_events: 0`. That is 100% containment-join and zero false
  attribution — Decision 6's gate (≥ 99.5% containment-join success, zero
  false attribution) met at 100%, and no event needed a tombstone past its
  provisional window. W stays 15 s: the containment hold is now proven, and
  the exact skew is not separately instrumented — the conservative end of the
  spike's 5–15 s window suffices and no spec requirement depends on W
  (design.md Decision 6 sizing note).
- [x] 4.4 Residual checks: observe the remaining unverified surfaces — the
  Kernel-Process template semantics (Pointer width, variable-length SID/
  string fields) — plus the IPv6 (dual-stack live run) and the
  socket-outlives-process edge (kill a process mid-connection, observe the
  close's attribution). Verify: owner-confirmed output.
  — Evidence (2026-12-21, owner-confirmed, raw capture above): **Reconnect
  attempted (16) observed 87× in one ~40 s capture** — falsifies the "observed
  exactly once" claim in this task text and design.md. Current decoder
  consumes all 87 silently (opcode_for_event_id → nullopt for 16, no record).
  Frequency/trigger is NOT "once, unmeasured": it is common on loopback
  churn (esrv_svc). Reconnect row needs the architect's correction too.
  — Evidence (socket-outlives-process + IPv6, 2026-12-21, owner-confirmed,
  corrected binary): (a) IPv6 — see 4.3's re-verify note (2 link-local fe80::
  mDNS events, IPv6 decode correct, zero v4-mapped-v6). (b)
  socket-outlives-process — curl.exe (pid 23652) started at t=0, killed at
  t=8 s during a 30 s monitor; its connection established before the session
  reached steady capture (no TcpEstablished for it — the Decision 2
  "established-before-session" case), yet its TcpClose WAS delivered after the
  kill, attributed to curl.exe with completeness Complete (0) — the close is
  never dropped and the owning identity was recovered from the process-cache
  seed, matching Decision 4's socket-outlives-process fallback.
  — Evidence (Kernel-Process semantics, 2026-12-21, owner-confirmed, raw
  `logman` capture + `tracerpt`): provider attached (GUID 22FB2CD6, all
  keywords, 11 buffers, 0 lost — not a hollow session). Host emits the latest
  versions: ProcessStart Id=1 **Ver=3** (15 fields), ProcessStop Id=2 **Ver=2**
  (16 fields). Live facts confirm the committed TDH dump (1.3's ground truth):
  (a) **ImageName string type per event** — Start carries the full
  `\Device\HarddiskVolume3\...\notepad.exe` (UnicodeString, InType=1); Stop
  carries the short EPROCESS-truncated `notepad.exe` (AnsiString, InType=2);
  (b) **MandatoryLabel variable-length SID** (InType=19) — observed values
  S-1-16-8192 (Medium), S-1-16-12288 (High, elevated), S-1-16-16384 (System),
  correctly walked before ImageName; (c) **CreateTime** as 8-byte FILETIME
  (InType=17), PSN monotonic (126991→126996). **Pointer-width: the consumed
  templates (Start Ver3 / Stop Ver2) contain ZERO InType=16 fields** — the
  pointer-width (stack/image-base) fields live only in non-consumed
  Kernel-Process detail events, so the residual resolves to "not in the
  consumed set; the decoder's pointer handling is unit-tested on fixtures but
  has no live pointer field to exercise". notepad.exe (pid 5156) Start+Stop
  captured, ExitCode 0xFFFFFFFF = the forced kill.

## 5. Release

- [x] 5.1 `v0.3.0` pre-release: `synsight-cli.exe` + `synsight.lib`, `release`
  role, matching the v0.2.0 pattern. Verify: artifacts uploaded; Linux release
  unchanged.
  — Evidence: `v0.3.0` pre-release published 2026-12-21 —
  https://github.com/ilia-godunov/synsight/releases/tag/v0.3.0 — assets
  `synsight-cli.exe` (PE32+ x64 console, version string 0.3.0) and
  `synsight.lib` (ar archive, 27 obj incl. tdh_schema_compiler/etw_transport/
  etw_stream_source), built by the green CI run 50691419302. Linux release
  unchanged (v0.1.2 remains current). Release notes carry the Variant-A
  limitation (no attempt phase, failed attempts unobservable).
