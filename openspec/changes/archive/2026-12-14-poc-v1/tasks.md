# Tasks: PoC v1

Work queue for the `poc-v1` change. Each task names its verification. Lane
assignment follows `AGENTS.md` by path: `bpf/`, `src/linux/`, `src/core/` go to
the strong (`implementer`) lane; build glue, CLI plumbing, test scaffolding and
mechanical edits to `implementer-lite`. A task that mixes lanes is split at the
boundary, not handed whole to the higher lane. The `openspec` delta specs are the
source of truth for behaviour; `design.md` for structure.

## Execution order (slices)

Implementation proceeds in six sequential slices, each run by Claude Code as a
scoped `claude -p` session and finished with a checkpoint commit (evidence in the
message). The orchestrator verifies the diff and re-runs the load-bearing checks
before pushing. Role gates are run at their listed slice, not ad hoc — every role
in `AGENTS.md` fires at least once.

| Slice | Tasks | Lane | Gate after |
| --- | --- | --- | --- |
| 1 — build + API | 1.1–1.3, 2.1 | implementer | — |
| 2 — core engine | 2.2–2.8 | implementer | `qa` (mapping) |
| 3 — snapshot backend | 3.1–3.4 | implementer | — |
| 4 — stream + BPF | 4.1–4.4 | implementer | — |
| 5 — CLI | 5.1–5.5 | implementer-lite | — |
| 6 — tests + bench | 6.1–6.2, 7.1–7.2 | implementer-lite | `release` (packaging) |

`architect` owns `design.md` corrections and any ADR this change provokes
(`docs/adr/`); `reviewer` runs one read-only pass over the diff against the specs
before the change is archived. Task 1.4 (`SYNSIGHT_FUZZ`) is deliberately
deferred and stays unticked.

### Keeping this plan accurate

This table is a snapshot of the change's scope and is maintained only while the
change is active, by one rule: **a change to a task, lane or gate lands in the
same commit that changes it — never as a separate "plan update".** The slice
order and task numbering are fixed by dependencies, not preference, so they do
not drift; only the lane of a slice, a role gate, or a newly added task can move
the table, and each does so atomically with its task. When the change is
archived, the table is no longer authoritative: the specs live on in
`openspec/specs/`, the tasks in the archive, and how the work was orchestrated
in the commit history — nothing here is carried forward as a second live
document.

## 1. Build system and toolchain

- [x] 1.1 Add the BPF object pipeline to CMake: compile `bpf/*.c` with
  clang-18 for the BPF target, generate the C skeleton with
  `bpftool gen skeleton`, and link it into `libsynsight.a` (design.md Decision 7).
  Verify: `cmake -S . -B build` then `cmake --build build` completes and the
  generated skeleton header exists under the build tree. — Evidence: build
  green; `build/bpf/synsight_placeholder.skel.h` generated; `ar t libsynsight.a`
  lists the skeleton link-anchor object.
- [x] 1.2 Record the pinned `vmlinux.h` source kernel beside the file in `bpf/`
  and add `-target bpf` smoke-build coverage to `scripts/verify.sh` (ADR-0013).
  Verify: `scripts/verify.sh` runs the BPF compile and stays green. — Evidence:
  vmlinux.h pinned with 6.8.0-155-generic recorded in the file header and
  `bpf/README.md`; verify.sh green including the "bpf smoke compile" step.
- [x] 1.3 Ensure `scripts/apply-caps.sh` names the new binaries (`synsight-cli`,
  the e2e test binaries, the bench binary) and is invoked after every build
  (ADR-0005). Verify: after `scripts/apply-caps.sh build`, `getcap` on
  `build/synsight-cli` shows the capability set. — Evidence: script needed no
  change (CMake output paths match its patterns); getcap shows
  cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace=ep.
- [ ] 1.4 Deferred — `SYNSIGHT_FUZZ` CMake option (`-fsanitize=fuzzer,address`),
  `fuzz-smoke` target, four fuzzers (CIDR classifier, `/proc` parsers incl. comm
  with parens/spaces, JSONL serializer, ring-buffer decoder), smoke only in
  `verify.sh`. Do not implement in this change; the option is reserved
  (proposal.md §Impact). Verify: nothing to run — record the deferral and move on.

## 2. Core engine (`src/core/`, `include/synsight/`)

- [x] 2.1 Public API headers per ADR-0014 and design.md Decision 2: `Monitor`,
  `MonitorConfig`, `ProcessInstanceId` (pid + quantised `start_time_ns`),
  `ErrorCode`, the `NetworkEvent` variant family (`TcpConnectAttempt`,
  `TcpEstablished`, `TcpClose`, `UdpFlowAnnounced`, `UdpFlowExpired`), the
  `request_stop()` / `is_running()` / `stop()` lifecycle, and the clock anchor.
  `.hpp` + `#pragma once`, PascalCase types, snake_case members, no platform
  headers. Verify: compiles; root `.clang-tidy` reports no naming violations on
  the new headers. — Evidence: headers compile with
  `-Wall -Wextra -Wpedantic -Werror`; clang-tidy (root config, header-filter
  on include/synsight/) reports 0 readability-identifier-naming violations.
- [x] 2.2 `BoundedEventQueue` with per-cause loss counters: enqueue-failure
  increments `dropped_internal_queue` at the discard, exactly once (SS-9,
  design.md Decision 3). Verify: unit test that a full queue drops-and-counts
  each overflow exactly once. — Evidence: `unit.test_bounded_event_queue`
  green; fills a capacity-3 queue with 7 pushes → dropped == 4, survivors are
  the first 3, counter unchanged by pops; after close() every push counts;
  concurrent 4×500 push invariant `delivered + dropped == total` holds.
- [x] 2.3 TCP lifecycle tracker and UDP flow table in the core tracker; flow key
  `(ProcessInstanceId, family, local, remote)`, announce once, silent refresh
  (SS-3, SS-4, design.md Decision 8). Verify: unit tests for announce-once,
  silent refresh, and PID-reuse producing a distinct flow. — Evidence:
  `unit.test_tracker` green; TCP attempt→established→close in order, repeated
  established dropped, close always emitted; first datagram announces, further
  datagrams are silent (flow count stays 1), deadline follows the last
  activity; same pid with a different start time and different remotes each
  produce a distinct announced flow; min-heap pops in deadline order.
- [x] 2.4 Address classifier: ordered `(prefix, force_in | force_out)` rules over
  the documented default categories; IPv4-mapped IPv6 classified as IPv4
  (SS-7, design.md Decision 9). Verify: unit tests for every default category and
  both force directions. — Evidence: `unit.test_address_classifier` green;
  every default category asserted internal (IPv4 and IPv6, including range
  boundaries like 172.32.0.1 and fe00::1 external), public unicast external;
  `force_in` on a public /32, `force_out` on 10/8 and fc00::/7, and
  first-match-wins on overlapping rules; ::ffff:a.b.c.d classified as its
  IPv4 equivalent, including under a forced rule.
- [x] 2.5 Dispatcher: single callback thread, callback exceptions caught and
  counted, session continues (SS-8, design.md Decision 3). Verify: unit test that
  a throwing callback is counted and does not stop delivery. — Evidence:
  `unit.test_dispatcher` green; a callback that throws on its second of four
  invocations yields `callback_exceptions == 1`, the other three events are
  delivered afterwards (session continues), all four reached the callback
  (`delivered == 4`), and every invocation ran on the one dispatcher thread id.
- [x] 2.6 UDP expiry timer thread with a min-heap of BOOTTIME deadlines; expiry
  timestamped at the deadline; no flush on stop (SS-4, ADR-0008). Verify: unit
  test that an expired flow is delivered with the deadline timestamp and that a
  still-active flow is not emitted on stop. — Evidence: `unit.test_udp_expiry_timer`
  green against an injected BOOTTIME clock (no real sleeps); a flow expiring
  with the timer waking late (deadline 2.0 s, wake 2.5 s) is delivered with
  `ts == 2.0 s` exactly; a still-active flow (and even a just-passed deadline)
  is not emitted after `request_stop()` — the drained queue holds no expiry;
  three flows expire in one wake, in deadline order; stop-before-start emits
  nothing.
- [x] 2.7 Lifecycle: `request_stop()` idempotent and async, `stop(timeout)`
  completes or reports `Timeout`, `InvalidContext` only from the dispatcher
  thread, destructor requests stop and joins (SS-11, ADR-0004). Verify: unit
  tests for each outcome including the dispatcher-thread case. — Evidence:
  `unit.test_monitor_lifecycle` green; `request_stop()` called twice from the
  main thread, then `stop(2s) → Ok`, `is_running()` false; a fake source held
  in flight after close makes `stop(50ms) → Timeout` with `is_running()` still
  true (stopping state), then `stop(2s) → Ok` after release; inside the
  callback both `stop(10ms)` and `stop()` return `InvalidContext` immediately
  (no deadlock), the callback's `request_stop()` ends the session with
  `callback_exceptions == 0`; a monitor destroyed with a running session
  requests stop and joins (test process exits cleanly, channel closed);
  restart after stop works and delivered counters stay monotonic.
- [x] 2.8 Initial-synchronisation merge: attach → walk → stage in a grow-only
  buffer → state-based suppression keyed on instance identity → gate open
  (SS-6, design.md Decision 5). Verify: hermetic tests with a fake backend that
  script open/close during the walk and PID reuse at the boundary — no duplicate,
  no missed transition. — Evidence: `unit.test_initial_sync` green; the walk
  script replays a snapshot-established connection's attempt+established (both
  suppressed), an attempted-only connection's established (survives — state-based
  rule), a connection opened and closed entirely inside the walk (all three
  transitions survive in order), a snapshot flow's announce (suppressed), and
  the same pid with a different start time (survives): exactly five events, in
  timestamp order, nothing else after `stop()`; a separate test shows
  `take_snapshot()` output is identical before/during/after a session.

## 3. Linux backend — snapshot (`src/linux/`)

- [x] 3.1 `SOCK_DIAG` dump of the socket table with TCP state and connected-UDP
  selection (non-zero remote endpoint), no eBPF (SS-1, ADR-0010). Verify: unit
  test against a canned netlink reply; e2e test enumerates real sockets.
  (`unit.test_netlink_diag_parser` green; `e2e.test_snapshot_e2e` green 25/25
  runs — live TCP v4/v6/v4-mapped states and connected UDP verified)
- [x] 3.2 `/proc` walk: `inode → PID` mapping from `/proc/[pid]/fd/*` symlinks,
  path via `readlink /proc/[pid]/exe`, short name from basename (SS-5,
  design.md Decision 4). Verify: unit test on a fixture `/proc` tree.
  (`unit.test_proc_walk` green on the fixture tree)
- [x] 3.3 Completeness marks per record: `AccessDenied`, `process_exited`,
  `partial_metadata`; no record dropped on enrichment failure (SS-2). Verify:
  unit test each reason; e2e confirms an unreadable path still yields a record.
  (each reason unit-tested, plus the undumpable-child shape; e2e confirms a
  dumpable=0 child's accepted socket is returned Established + ProcessExited)
- [x] 3.4 `take_snapshot()` wiring: valid before/during/after a session, consults
  only the backend, identical with or without a monitor (SS-1, ADR-0010,
  design.md Decision 2). Verify: unit test that snapshot output is unaffected by
  session state.
  (`unit.test_snapshot_independent_of_session` green)

## 4. Linux backend — stream (`bpf/`, `src/linux/`)

- [x] 4.1 BPF programs: TCP `inet_sock_set_state` tracepoint (attempt at
  `SYN_SENT`, established, close), UDP `udp_sendmsg` fentry with
  kprobe-by-symbol fallback, `sched_process_exec` / `sched_process_exit`
  tracepoints; outbound-only filter via `SYN_SENT` (SS-3, ADR-0013,
  design.md Decisions 6/7). GPL-2.0-only SPDX on every file. Verify:
  `clang -target bpf` compiles; skeleton generates. — Evidence:
  `scripts/verify.sh` green including the "bpf smoke compile (-target bpf)"
  step (`build/bpf-smoke/synsight.bpf.o` produced); the CMake bpftool pipeline
  generated `build/bpf/synsight.skel.h` (`synsight_skel__open/load/attach`);
  `SPDX-License-Identifier: GPL-2.0-only` on line 1 of every `bpf/` file.
- [x] 4.2 libbpf consumer with a perf buffer; `dropped_os_buffer` reported as the
  delta of the perf-buffer lost counter, not the absolute (SS-9, design.md
  Decision 7). Verify: unit test on the delta computation; e2e exercises the
  load path. — Evidence: `unit.test_lost_counter` green (per-record deltas
  accumulate: record(10)+record(0)+record(20) → `take_pending() == 30` then 0,
  lifetime total 30; across-sweep sums 5 then 153, total 158; `2^64-3 + 5`
  exact); `./build/e2e/test_stream_e2e` exit 0 — the real skeleton loads and
  attaches, events cross the real perf buffer (TCP attempt→established→close
  in order, connected-UDP datagram → `UdpFlowAnnounced`).
- [x] 4.3 Graded attach: fentry primary, kprobe fallback, `PartialCapability` on
  UDP attach failure, `BtfNotAvailable` when BTF is absent, `InsufficientPrivileges`
  without the capability set (ADR-0013, SPEC §7). Verify: `check` reports the
  taken path; e2e runs degraded under partial capability. — Evidence:
  `unit.test_bpf_grade` green (BTF absent → `BtfNotAvailable` regardless of
  caps; `Ok` only with BTF + CAP_BPF + CAP_PERFMON; either cap missing →
  `InsufficientPrivileges`; `UdpAttachPath::Fentry`/`Kprobe` → `Ok`,
  `None` → `PartialCapability`); `unit.test_partial_capability_session` green
  (scripted `PartialCapability`: `start()` and `start_sync()` run degraded —
  `is_running()` true, TCP/UDP events and the snapshot still flow;
  `BtfNotAvailable`/`InsufficientPrivileges`: start refused, restart works once
  cleared); the stream e2e accepts `Ok` or `PartialCapability` at start
  (`tests/e2e/test_stream_e2e.cpp:227,339,401`) and asserts the diagnostics
  ring carries the taken attach path — a `linux`/`attach` record plus the
  `Monitor::start` outcome record — the same record slice-5's `check` prints.
  (The e2e ran `Ok` on this host: fentry attached, so the degraded run is the
  unit-tested path; `check` itself is task 5.1.)
- [x] 4.4 Stream-side attribution: `(pid, start_boottime)` identity in the event,
  path/short-name from the exec-tracepoint cache with an exit grace window, `/proc`
  fallback for pre-existing processes, completeness mark when both fail (SS-5,
  design.md Decision 6). Verify: e2e test for a short-lived process whose event
  outlives it. — Evidence: `unit.test_stream_attribution` green (cache hit
  serves path/short name/`Complete`; truncated path → `PartialMetadata`;
  `/proc` fallback resolves a pre-existing process; start-time mismatch →
  `ProcessExited`, the reused-PID occupant's path is not attached; grace
  predicate `exec_entry_expired` at the boundary); `unit.test_stream_event_decode`
  green (event carries pid + quantised `start_boottime`; pid-0 event delivered
  marked, not dropped); `test_short_lived_process` in
  `./build/e2e/test_stream_e2e` (exit 0): the child execs (path captured by the
  exec cache), connects, closes and exits, the parent reaps it before waiting —
  attempt/established/close all still carry pid, quantised start time, exe path,
  short name and `Complete`, no `ProcessExited`.

## 5. CLI (`src/cli.cpp`)

- [x] 5.1 `check`: read-only probes only (BTF, capability set, sysctls, tracepoint
  availability), never loads or attaches a program (SS-13, design.md Decision 10).
  Verify: `check` on this host reports the known per-subsystem support and starts
  no session. — Evidence: `cli.hermetic` green: `check` (human + JSON) reports
  snapshot supported and the truthful stream verdict in both configurations —
  unprivileged: `InsufficientPrivileges`; with the file-capability set (after
  `scripts/apply-caps.sh build`): `supported:true` with all tracepoints present,
  matching the real `monitor` attach (`Ok`) — the probe now opens read-only with
  the effective credentials (the `access()` real-uid view falsely reported
  `TracepointsUnavailable` for the cap-carrying binary). `strace -f -e trace=bpf`
  over `check` logs zero `bpf()` syscalls (test_cli.sh:96-111) — no session
  starts.
- [x] 5.2 `snapshot` command: emits the snapshot to stdout in human-readable and
  JSONL (SS-12). Verify: `synsight-cli snapshot --json` produces valid JSONL
  records matching the struct fields. — Evidence: `cli.hermetic` green:
  `snapshot --json` against a held loopback connection is valid JSONL (`jq`),
  every record matches the full `ConnectionInfo` field shape (16-number `bytes`
  array, port, remote endpoint, protocol, tcp_state, process/instance,
  netns_inode/netns_cookie, is_container, cgroup_id, is_external, completeness)
  and the held connection is attributed with its pid and completeness 0
  (test_cli.sh:113-165); the JsonWriter array-separator defect
  (`"bytes":[0000000000000000]`, not valid JSON) is fixed.
- [x] 5.3 `monitor` command: streams events to stdout, handles SIGINT via the stop
  contract (SS-12, ADR-0004). Verify: a short `monitor` run under load emits
  events and exits with code 0. — Evidence: `test_cli_privileged.sh` green
  (after `scripts/apply-caps.sh build`): `monitor --duration 4 --json
  --no-trace` under hermetic loopback load exits 0 with a header record, events
  emitted including a `TcpEstablished` for the load connection carrying
  `ts_ns`/`wall_ts_ns`, and a stats record (test_cli_privileged.sh:52-76);
  human-mode `monitor` under load also renders the wall-timestamped event lines
  and exits 0.
- [x] 5.4 `sync` command: `start_sync()` plus an agreement report — every event
  checked against the snapshot under the suppression rule, identity agreement
  per record (SS-6, ADR-0009, design.md Decision 10). Verify: `sync` reports
  agreement on a quiet host. — Evidence: `test_cli_privileged.sh` green:
  `sync --window 3 --json --no-trace` on a quiet host exits 0 with
  `sync_report.agreement == true`, every event record carries a `sync_check`
  with suppression `consistent` and an identity verdict, and a stats record
  follows (test_cli_privileged.sh:112-129).
- [x] 5.5 Output contract: machine data on stdout, diagnostics on stderr, JSONL
  carries `ts_ns`, derived `wall_ts_ns` and the clock anchor; exit codes 0/1/2/3
  and `PartialCapability` start exits 0 with a stderr diagnostic (SS-12,
  ADR-0003, design.md Decision 10). Verify: scripted exit-code checks for the
  documented outcomes. — Evidence: scripted exit-code checks green — 0
  (`--version`, `--help`, `check`, `snapshot`, privileged `monitor`/`sync`), 1
  (trace-file I/O error, test_cli.sh:182-183), 2 (usage errors,
  test_cli.sh:45-62), 3 (unprivileged `monitor`/`sync` refused with
  `InsufficientPrivileges` on stderr and empty stdout — the verify.sh default
  state); JSONL carries the header clock anchor (mono_ns/wall_ns) and per-event
  `ts_ns` + derived `wall_ts_ns` (test_cli_privileged.sh:59-76); the Decision 12
  trace dump passes `scripts/trace-humanize.py` (test_cli_privileged.sh:78-105);
  the `format_wall_ns` truncation (snprintf needing up to 77 bytes into a
  40-byte buffer) is fixed — the build is clean of `-Wformat-truncation`.

## 6. Tests

- [x] 6.1 Hermetic unit suite over the fake backend: the core invariants of
  ADR-0006 (no unbounded RSS, loss counted exactly once, snapshot always
  terminates coherently, no duplicate/missed transition across sync) run with no
  privileges (SS-15, ADR-0007). Verify: `ctest --test-dir build` green without
  capabilities. — Evidence: `unit.test_nfr_invariants` green in `ctest
  --test-dir build` (23/23 passed, no capabilities, `e2e.test_stream_e2e` and
  `cli.privileged` Not Run): (a) no unbounded RSS — 4 × 40 000 TCP cycles
  (480 000 records) through the real pipeline, `ru_maxrss` plateau within
  8 MiB; (b) loss counted exactly once — capacity-64 queue, blocked
  dispatcher, 300 emitted → delivered + dropped == 300 (dropped 235 or 236
  depending on whether the dispatcher pulled its first event before overflow),
  monotonic, stop adds nothing; (c) snapshot terminates coherently — 20 000 records with every
  completeness mark, identical across 3 calls and during a session; (d) sync
  — the SS-6 boundary script yields exactly 5 survivors in timestamp order
  (no duplicate, no gap).
- [x] 6.2 Capability-tagged e2e suite for the real backend, excluded from the
  default run (ADR-0005). Verify: `scripts/apply-caps.sh build` then the tagged
  suite runs green. — Evidence: `SYNSIGHT_PRIVILEGED_TESTS` (OFF, pinned by
  verify.sh: the tagged tests are Disabled in the default run, so bare
  `ctest` needs no privileges); `scripts/run-tagged-tests.sh build` configures
  ON, builds, runs `scripts/apply-caps.sh build` (getcap shows the `=ep` set
  on `synsight-cli`, `synsight-bench`, `test_stream_e2e`) and then
  `ctest -L privileged`: `e2e.test_stream_e2e` + `cli.privileged` green 2/2.

## 7. Bench and NFR baseline

- [x] 7.1 Load generator with known synthetic outbound TCP/UDP counts, whose own
  record count reconciles with delivered + dropped (ADR-0006). Verify: a generator
  run reports the reconciliation and it balances. — Evidence: `bench/
  synsight_bench.cpp` `generate` mode; five runs of `synsight-bench generate
  --tcp 300 --udp 300 --workers 4` (after `scripts/apply-caps.sh build`) all
  print `generated records: 1200`, `delivered (own pid): 1200`, drops 0,
  `balance: generated == delivered + dropped`, exit 0. Exact by construction:
  bound distinct local ports (no flow-key reuse → no silent refresh), the
  listener FIN-closes so a failed connect() never reached ESTABLISHED, and
  the run stops before `udp_idle_timeout` so no expiry is generated in-window.
- [x] 7.2 NFR measurement harness sampling the six metrics over defined windows,
  writing its protocol (start/stop instants, filters, generator, host state,
  sample size) into `docs/economics/` alongside the numbers (ADR-0006, SS-17).
  Verify: a run produces both the numbers and the protocol file; no target values
  are asserted. — Evidence: `synsight-bench measure --out
  docs/economics/2026-12-14-nfr-baseline` wrote
  `2026-12-14-nfr-baseline.md` (the six numbers), `-protocol.json` (run
  start/stop instants, host state incl. `hermes_processes`, generator,
  filters, per-metric window instants and sample sizes — JSON validates) and
  `-latency-samples.json` (raw samples, ADR-0006: artefacts committed); the
  run-end reconciliation holds with the burst residual (3) recorded as the
  kernel LOST-record boundary tail; no target values asserted (SS-17).
