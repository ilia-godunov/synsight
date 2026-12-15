# Tasks: Windows v1

Work queue for the `windows-v1` change. Each task names its verification. Lane
assignment follows `AGENTS.md` by path: `src/windows10/` goes to the strong
(`implementer`) lane (the platform backend carries the same implicit invariants
as `src/linux/`); build glue, CLI plumbing, docs and mechanical edits to
`implementer-lite`. The `openspec` delta specs are the source of truth for
behaviour; `design.md` for structure.

## Execution order (slices)

Implementation proceeds in four sequential slices, each run by Claude Code as a
scoped `claude -p` session and finished with a checkpoint commit (evidence in the
message). The orchestrator verifies the diff and re-runs the load-bearing checks
before pushing. Role gates are run at their listed slice.

| Slice | Tasks | Lane | Gate after |
| --- | --- | --- | --- |
| 1 — parsers | 1.1–1.3 | implementer | `qa` (Linux unit tests) |
| 2 — backend | 2.1–2.4 | implementer | — (ticked by slice 3 green) |
| 3 — MSVC build + CI | 3.1–3.3 | implementer-lite | `qa` (Windows job green) |
| 4 — CLI + docs + live | 4.1–4.3 | implementer-lite | `reviewer` (archive gate) |
| 5 — release | 5.1 | release | — |

`architect` owns `design.md` and ADR-0018 (the reopen record; ADR-0012's status
line becomes `superseded by 0018`). `reviewer` runs one read-only pass over the
diff before the change is archived. The live verification (task 4.3) is the
human-bridge step: the orchestrator gives commands, the owner pastes output on
their NAT-isolated Windows machines.

### Keeping this plan accurate

Same rule as `poc-v1`: the slice table is maintained only while the change is
active, and a change to a task, lane or gate lands in the same commit that
changes it. The table dies with the archive.

## 1. Windows snapshot parsers (`src/windows10/`, `tests/unit/`)

- [x] 1.1 TCP table decoder: `MIB_TCPTABLE_OWNER_PID` / `MIB_TCP6TABLE_OWNER_PID`
  → connection records (local/remote endpoint, family, TCP state, owning PID),
  IPv4/IPv6/dual-stack rows, byte order. Verify: unit test on Linux against
  byte fixtures covering every TCP state and both families. — Evidence:
  `unit.test_iphlp_parse_tcp` green in verify.sh: every MIB_TCP_STATE 0–12
  mapped (DELETE_TCB→Unknown), v4+v6 endpoints with the network-order port swap
  (wire `12 34` → 0x1234, not 0x3412) and LE pid, IPv4-mapped `::ffff:127.0.0.1`
  kept canonical (family Ipv6, 0xff in bytes[10..11], v4 in bytes[12..15]),
  truncation-safe row loop.
- [x] 1.2 UDP table decoder: `MIB_UDPTABLE_OWNER_PID` / `MIB_UDP6TABLE_OWNER_PID`,
  bound UDP endpoints (remote projected zero — no connected-UDP distinction on
  Windows; owner variant A, design.md Decision 1). Verify: unit test on Linux
  against byte fixtures (v4/v6 bound rows).
  — Evidence: `unit.test_iphlp_parse_udp` green in verify.sh: v4/v6 rows,
  network-order ports, LE pid, scope-id skip, truncation safety. Contradiction
  recorded, not silently dropped: the documented `MIB_UDPROW_OWNER_PID` /
  `MIB_UDP6ROW_OWNER_PID` layouts carry NO remote endpoint members (Microsoft
  Learn, udpmib.h), so connected-UDP selection by a non-zero remote cannot be
  applied at parse time — the decoder keeps every row with remote projected
  zero (header documents it); the selection wording is reported to the
  orchestrator for design.md/tasks.md.
- [x] 1.3 Path/name + error-mapping helpers: UTF-16→UTF-8 conversion, basename /
  short-name extraction, Win32 error → completeness mark (`AccessDenied`,
  `process_exited`, `partial_metadata`). Verify: unit test on Linux for the pure
  parts (conversion, basename, error mapping). — Evidence:
  `unit.test_iphlp_parse_helpers` green in verify.sh: UTF-16→UTF-8 (BMP,
  surrogate pair U+1F600, lone surrogates → U+FFFD), basename (`\` primary, `/`
  tolerated, trailing separator, bare name), 0/5/87/other →
  Complete/AccessDenied/ProcessExited/PartialMetadata.

## 2. Windows backend (`src/windows10/`)

- [x] 2.1 `Windows10Backend : PlatformBackend` — `take_snapshot()` calls
  `GetExtendedTcpTable` / `GetExtendedUdpTable` (live-verified in task 4.3:
  `TCP_TABLE_OWNER_PID_ALL` / `UDP_TABLE_OWNER_PID` return the full table at
  both elevation levels — the single unconditional constant at
  `src/windows10/iphlp_transport.cpp:26-27` — and the unelevated-vs-elevated
  difference is attribution only),
  maps rows via the parsers, resolves
  paths via `OpenProcess` + `QueryFullProcessImageNameW`, marks completeness,
  and fills netns zeros (ADR-0009). `start_stream()`/`stop_stream()` report the
  agreed stream-absence result (proposal Open Questions). Verify: compiles under
  MSVC (slice 3); live behaviour (slice 4).
  — Evidence: compiles under MSVC — Windows CI run 49584468594 green, 52/52
  objects (recorded in task 3.1); live behaviour verified in task 4.3 (see its
  evidence block below): the single unconditional constant at
  `src/windows10/iphlp_transport.cpp:26-27` returns the FULL table at both
  elevation levels (unelevated: System pid 4 and foreign PIDs present), the
  unelevated-vs-elevated difference attribution only.
- [x] 2.2 `check` probe — elevation level (`TokenElevation`), IP Helper
  availability, and the truth for `snapshot`/`stream` support. Verify: compiles
  under MSVC; live (slice 4).
  — Evidence: compiles under MSVC — Windows CI run 49584468594 green, 52/52
  objects (recorded in task 3.1); live verified in task 4.3 (see its evidence
  block below): `check` at both elevation levels reports `elevated: no`/`yes`,
  `iphlp: available`, `snapshot: supported`, `stream: unavailable
  (InsufficientPrivileges)` — matches design Decision 6.
- [x] 2.3 `make_backend()` dispatch under `_WIN32`. Verify: compiles under MSVC;
  the Linux build is unchanged (Linux CI stays green).
  — Evidence: compiles under MSVC — Windows CI run 49584468594 green, 52/52
  objects (recorded in task 3.1), the `_WIN32` dispatch included; the Linux
  build is unchanged — Linux CI green in run 49596235009 (recorded in task 4.1)
  and `scripts/verify.sh` exit 0 this run.
- [x] 2.4 Clock platform split (design.md Decision 5, ADR-0019):
  `src/core/clock.hpp` declares `boottime_now_ns`, `realtime_now_ns`,
  `current_pid`, `current_tid`; `src/core/clock.cpp` keeps the Linux
  definitions (the `getpid`/`gettid` one-liners move out of
  `diagnostics_trace.hpp` beside the clock reads — behaviour-identical);
  `src/windows10/clock_win32.cpp` defines them via `QueryInterruptTime`,
  `GetSystemTimePreciseAsFileTime`, `GetCurrentProcessId`,
  `GetCurrentThreadId`. Verify: Linux `scripts/verify.sh` green unchanged —
  the hermetic clock/diagnostics tests pass identically.
  — Evidence: `scripts/verify.sh` exit 0 (green) with zero test-source
  changes; `unit.test_clock_anchor` and `unit.test_diagnostics` (the
  `{mono_ns, wall_ns}` anchor and the pid/tid trace record) plus
  `unit.test_nfr_invariants` and every other `boottime_now_ns`-using test
  pass against the moved casts — `current_pid`/`current_tid` in
  `clock.cpp` return the exact `getpid`/`gettid` expressions, bit-identical
  record values; clang-tidy ran over all 59 src/include files, exit 0,
  including the new empty-TU `src/windows10/clock_win32.cpp`.

## 3. MSVC build + Windows CI

- [x] 3.1 CMake: add `src/windows10/` to the sources under `WIN32`, MSVC warning
  flags, link `iphlpapi`. Verify: `windows-latest` configure + build.
  — Evidence: Windows CI run 49584468594 green — MSVC (VS 18) configure via
  `msvc-dev-cmd@v1` + Ninja, 52/52 objects built; `mincore.lib` added for
  `QueryInterruptTime` (LNK2019 fix, run 49584468594 commit `1370f11`).
- [x] 3.2 GitHub Actions `windows` job: `windows-latest`, MSVC, build + `ctest`
  (hermetic parser tests + fake-backend core tests). Verify: job green.
  — Evidence: run 49584468594 `Windows build + hermetic tests (MSVC)` green in
  1m15s; 17/17 hermetic tests passed (core + iphlp parsers).
- [x] 3.3 Parity: the Windows job runs the full platform-independent hermetic
  suite (core + parsers). The Linux-backend test TUs (`test_netlink_diag_parser`,
  `test_proc_walk`, `test_stream_attribution`, `test_stream_event_decode`, the
  POSIX-socket / `getpid` / `getrusage` tests, `cli.*`) are gated out under
  `NOT WIN32` because they include Linux headers or exercise the Linux backend
  — there is no Windows analogue to run. The ~2 core tests among them that use
  non-portable primitives (`getpid`, `getrusage`, POSIX sockets) are a small
  later port, out of windows-v1 scope (owner variant A, 2026-12-15). Verify:
  the `windows` job green over the platform-independent set.
  — Evidence: run 49584468594 Windows job ran 17 platform-independent tests
  (core + parsers) — `100% tests passed out of 17`; Linux job ran 28 (2
  disabled by design) — both green.

## 4. CLI, docs, live

- [x] 4.1 CLI `check`/`snapshot` on Windows via the probe + backend: `check`
  reports snapshot supported / stream unsupported; `snapshot` emits records.
  Verify: live (slice 4) and/or the Windows smoke.
  — Evidence: `src/cli.cpp` ported per design.md Decision 6 portability map —
  pure platform-independent `format_address` (`src/cli/format_address.hpp`,
  replaces `inet_ntop`, no `ws2_32`), `host_info` via dynamically resolved
  `RtlGetVersion` + `_M_X64`/`_M_ARM64` (no new link library), `gmtime_s`,
  Linux probes/signal code guarded `#ifndef _WIN32`, Windows `check` routed
  through `windows10::probe_windows10()` emitting
  `{"subsystem":"snapshot","supported":true}` +
  `{"subsystem":"stream","supported":false,"reason":"InsufficientPrivileges"}`
  (the agreed stream-absence convention, Decision 6), `monitor`/`sync` refuse
  with exit 3 and a stderr diagnostic naming the stream absence before any
  session or trace file is touched; CLI target un-gated under WIN32 in
  CMakeLists.txt (`/W4`, `src/windows10` include path). Linux unchanged:
  `scripts/verify.sh` exit 0 — 27/27 tests passed (29 registered, 2 disabled
  by design), `cli.hermetic` green with zero test-source changes, new
  `unit.test_cli_format_address` green (formatter byte-identical to
  `inet_ntop`, cross-checked over 8,500 addresses). The `windows` CI job
  gained the smoke steps (`check --json` exit 0 snapshot-supported +
  stream-unsupported; `snapshot --json` exit 0 with valid JSONL; `monitor
  --duration 1` and `sync --window 1` exit 3, stdout empty, stderr naming the
  stream absence). Verified by CI run 49596235009 (`CI`, push, headSha
  c66d044091d127469913040c7fa64ca4c2f4d01b, conclusion `success`): the
  Windows job `Windows build + hermetic tests (MSVC)` (ID 152726896103) was
  green in 45s with all steps passed, including the four CLI smoke steps —
  `CLI smoke: check --json`, `CLI smoke: snapshot --json`, `CLI smoke:
  monitor refused (exit 3)`, `CLI smoke: sync refused (exit 3)` — each
  `"conclusion":"success"`. Step assertions (`.github/workflows/ci.yml`):
  `check --json` exits 0 with exactly one record of
  `type=="check"`, `subsystem=="snapshot"`, `supported==true` and one of
  `subsystem=="stream"`, `supported==false`,
  `reason=="InsufficientPrivileges"`, every line valid JSON;
  `snapshot --json` exits 0 with every line a JSON object of
  `type=="snapshot"`; `monitor --duration 1` and `sync --window 1` exit 3,
  stderr matches `stream`, stdout empty. The Windows job's
  `Test (hermetic suite)` step runs 18/18 tests passed (including
  `unit.test_cli_format_address`, up from the 17 recorded in slice 3). The
  Linux job `Hermetic green gate (scripts/verify.sh)` (ID 152726896941) was
  green in 1m52s. Local re-verification this run: `scripts/verify.sh` exit
  0 — `100% tests passed, 0 tests failed out of 27` (29 registered, 2
  disabled by design), openspec validate `Totals: 9 passed, 0 failed (9
  items)`, final line `verify.sh: green`. The caveat is closed: the MSVC
  compile of the CLI and the Windows command contract are now verified by
  run 49596235009, not just written.
- [x] 4.2 Docs: `docs/building.md` Windows toolchain section; README
  platform-support note. Verify: rendered, correct.
  — Evidence: `docs/building.md` retitled to cover both platforms — sections
  1–6 marked as the Linux path, new §7 "Building on Windows (MSVC)" with
  prerequisites (VS Build Tools/MSVC, CMake ≥ 3.20, Ninja, 1809+ floor per
  ADR-0018), the exact configure/build/ctest commands the CI job runs, what
  works on Windows (`check`/`snapshot`; `monitor`/`sync` exit 3 — stream is
  windows-v2) and what the job proves vs task 4.3's live verification; README
  platform-support note replaces the "interface only (ADR-0012)" lines with
  the ADR-0018 snapshot-backend support statement pointing at
  `docs/adr/0018-windows10-backend.md` and `docs/building.md` §7. Reviewed
  against the actual `windows` CI job steps and ADR-0018 — accurate.
- [x] 4.3 Live verification on the owner's Windows machines (human bridge):
  `check` truth at both elevation levels, unelevated snapshot (returns the
  FULL table — the "own-process subset" expectation was falsified live),
  elevated snapshot with attribution. Verify: owner-confirmed output.
  — Evidence: owner-confirmed output from the owner's Windows machines
  (2026-12-15), collected under task 4.3. `check` unelevated:
  `elevated: no`, `iphlp: available`, `snapshot: supported`,
  `stream: unavailable (InsufficientPrivileges)`, exit 0 — matches design
  Decision 6; `check` elevated: `elevated: yes`, otherwise identical.
  `snapshot` unelevated: FULL table returned (not the own-process subset
  Decision 1 once predicted) — System pid=4 and foreign PIDs all present;
  foreign/unopenable processes carry `completeness:1` (AccessDenied), empty
  path; TIME_WAIT rows carry pid 0 and `completeness:2` (ProcessExited).
  `snapshot` elevated (after the `image_path()` fix, commit 6106a4f):
  attribution works — SearchApp.exe, Code.exe, chrome.exe (multiple PIDs),
  esrv.exe, OneDrive.Sync.Service.exe all got non-empty `exe_path` +
  `short_name`, non-zero quantised `start_time_ns`, `completeness:0`; the
  same PID carries the same `start_time_ns` across rows. System services
  (System pid=4, svchost pool, lsass) remain `completeness:1` (AccessDenied)
  — marked, never dropped (SS-2). Defect found and fixed en route:
  `IphlpProcess::image_path()` used a NULL-buffer sizing call for
  `QueryFullProcessImageNameW`, which has no such contract — every path came
  back empty and attribution never ran live. Fixed in 6106a4f (real
  32,768-unit buffer, sized at the documented long-path ceiling). The fix is
  on main; CI green; the live re-run above is with the fix.

## 5. Release

- [x] 5.1 Windows release artifacts: `synsight-cli.exe` and `synsight.lib` built
  under MSVC, packaged as `v0.2.0` (pre-release, matching the v0.1.x pattern),
  via the `release` role. Verify: artifacts uploaded, `releases/latest/download`
  pin noted (all pre-release), Linux release unchanged.
  — Evidence: GitHub pre-release `v0.2.0` published
  (https://github.com/ilia-godunov/synsight/releases/tag/v0.2.0, 2026-12-16),
  assets `synsight-cli.exe` (113 664 bytes, PE32+ x64) and `synsight.lib`
  (4 671 324 bytes, ar archive with all core+windows10 objects) — built by the
  Windows CI job's Release configure/build (run 49671220795), version string
  `0.2.0` verified in the exe, `.lib` contains `placeholder.cpp.obj`
  (SYNSIGHT_VERSION). `isPrerelease: true`, so `releases/latest/download/…`
  does not resolve (noted in the release notes and docs/quickstart.md); Linux
  release unchanged (v0.1.2 remains the Linux binary, no re-release).
