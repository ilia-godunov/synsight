# Tasks: Windows v2

Work queue for the `windows-v2` change: the ETW event stream backend. The
spike (`windows-attribution-spike`) settled the mechanism; the delta specs
(`cli`, `tcp-events`) are the behaviour source of truth, `design.md` the
structure. Lane assignment follows `AGENTS.md` by path: `src/windows10/` and
`src/linux/`/`src/core/` go to `implementer` (flash since 2026-12-17 — the
owner's lane experiment, whose success is evaluated against the criteria in
`docs/history/lessons-learned.md`); build glue, CLI plumbing, docs and
mechanical edits to `implementer-lite` (flash). The run lead is a coordinator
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
| 4 — CLI + live | 4.1–4.4 | implementer-lite | `reviewer` (archive gate) |
| 5 — release | 5.1 | release | — |

`architect` owns `design.md` and any ADR. `reviewer` runs one read-only pass
over the diff before archive. Live verification (slice 4) is the human-bridge
step: the orchestrator gives commands, the owner pastes output on their
Windows machines.

### Keeping this plan accurate

A change to a task, lane or gate lands in the same commit that changes it; the
table dies with the archive (the poc-v1/windows-v1 rule).

## 1. ETW payload decoders + clock conversion (`src/windows10/`, `tests/unit/`)

- [ ] 1.1 Pure payload decoders for `KERNEL_NETWORK_TASK_TCPIP` /
  `KERNEL_NETWORK_TASK_UDPIP` (design.md Decision 3): opcode → transition kind,
  payload `PID`/`saddr`/`daddr`/`sport`/`dport` extraction, family projection.
  Platform-free, no Windows header. Verify: unit test on Linux against byte
  fixtures covering every opcode (`Connection attempted`/`accepted`,
  `Data sent`/`received`, `Disconnect issued`, `Reconnect attempted`, UDP
  sent/received), both families, network-order ports, LE pid.
- [ ] 1.2 QPC → `QueryInterruptTime` conversion (design.md Decision 1): the
  linear map `interrupt_ns(t) = IT0 + (t − QPC0)·1e9/qpf`, 128-bit intermediate
  (`_umul128`/`_udiv128` under MSVC, portable __int128 path for the fixture).
  Verify: unit test on Linux, injected anchor/frequency, the minutes-long
  64-bit-overflow boundary, the non-decreasing clamp.
- [ ] 1.3 Process-event decoder: `Kernel-Process` EventID 1/2 → `ProcessID`,
  `ProcessSequenceNumber`, `CreateTime`, `ImageName`. Verify: unit test on
  Linux against byte fixtures, both event ids.

## 2. Connection state machine + process cache (`src/windows10/`, `tests/unit/`)

- [ ] 2.1 Connection state machine (design.md Decision 3/2): opcode → record,
  attempt-annotated outbound, `established_reported` dedup, always-close,
  bounded 16 384-entry table with the eviction order. Verify: unit test on
  Linux with injected records — full lifecycle, failed attempt, repeated
  establish swallowed, duplicate close still reported, eviction order.
- [ ] 2.2 Process cache + temporal join (design.md Decision 4): key
  `(PID, ProcessSequenceNumber, CreateTime)`, seed entries (session-start lower
  bound), `Start.QPC ≤ t ≤ Stop.QPC` containment, PID-reuse candidate list,
  tombstone with provisional 15 s `W` + reaping. Verify: unit test on Linux
  with injected QPC clocks — reuse distinguished, short-lived attributed, late
  event inside tombstone joins, stale outside drops-to-rule.
- [ ] 2.3 Attribution output + socket-outlives-process fallback (design.md
  Decision 4): `quantise_creation_time` shared pure function (moved out of
  windows-v1's anonymous namespace), tuple-correlation then pid-0
  `ProcessExited` mark, never drop. Verify: unit test on Linux for the
  quantisation and the fallback branches.

## 3. ETW consumer + backend (`src/windows10/`, Windows CI)

- [ ] 3.1 Native real-time ETW consumer: `StartTrace`/`EnableTraceEx2`/
  `OpenTrace`/`ProcessTrace` on a background thread, both providers, QPC
  session clock, `EventRecordCallback` → decoders → state machine/cache →
  pending deque. Verify: compiles under MSVC; `start_stream`/`stop_stream`
  lifecycle correct on the Windows CI smoke (slice-4 live is the real gate).
- [ ] 3.2 `Windows10Backend::start_stream`/`stop_stream` replace the
  `InsufficientPrivileges` stub; unelevated path keeps that convention via
  `EnableTraceEx2` failure with the hollow-session guard (design.md Decision 5).
  `EventsLost` → `dropped_os_buffer()` + attempt-table flush. Verify: compiles
  under MSVC; Linux build unchanged (CI green).
- [ ] 3.3 The 1 s housekeeping timer (tombstone reaping + clock re-anchor +
  resume re-anchor via `PowerSettingRegisterNotification`). Verify: compiles
  under MSVC; the pure housekeeping logic unit-tested where separable.
- [ ] 3.4 CMake: new Windows-only TUs gated under `WIN32`, `advapi32` linked;
  `src/windows10/` sources split pure (Linux-tested) vs transport
  (Windows-only), mirroring windows-v1. Verify: `windows-latest` configure +
  build green; the existing Windows CI smoke steps still green.

## 4. CLI, live, docs

- [ ] 4.1 CLI: un-refuse `monitor`/`sync` on Windows — remove the `_WIN32`
  exit-3 branch; `check` reports stream truth per elevation. Verify: Windows CI
  smoke updated (elevated monitor starts, unelevated exits 3).
- [ ] 4.2 Docs: `docs/building.md` Windows section, README stream-support note.
  Verify: rendered, correct.
- [ ] 4.3 Live verification on the owner's Windows machines (human bridge):
  elevated monitor produces TCP attempt/establish/close + UDP flow events on
  real traffic; unelevated monitor exits 3; `(PID, CreateTime)` identity
  matches the snapshot. Measure the tombstone `W` skew and the QPC containment
  delta (design.md Decision 6/7). Verify: owner-confirmed output.
- [ ] 4.4 Residual checks: IPv6 (dual-stack live run), the socket-outlives-
  process edge (kill a process mid-connection, observe the close's attribution).
  Verify: owner-confirmed output.

## 5. Release

- [ ] 5.1 `v0.3.0` pre-release: `synsight-cli.exe` + `synsight.lib`, `release`
  role, matching the v0.2.0 pattern. Verify: artifacts uploaded; Linux release
  unchanged.
