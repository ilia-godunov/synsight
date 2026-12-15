# Design: Windows v1 — the point-in-time snapshot backend on Windows 10 (IP Helper API)

## Context

ADR-0012 deferred all Windows code until a Windows environment could run
privileged end-to-end tests. Its reopen trigger is now met: the owner has
Windows machines (behind NAT, driven via the human bridge — the orchestrator
gives commands, the owner pastes output). ADR-0007 built the `PlatformBackend`
seam precisely so a second platform could land without disturbing the
platform-free core, and ADR-0018 records the reopen.

This change is the first half of that port: the point-in-time snapshot backend
on Windows 10, via the IP Helper API. The event stream (ETW) is a separate
change (`windows-v2`) and is out of scope; the Windows stream surface in this
change is the agreed absence convention at both the library and the CLI
surface (Decision 6). Every scope decision is
locked in proposal.md and owner-confirmed (2026-12-15); this document records
how the change is built, not a re-debate of its scope.

Current tree state: the core engine, the Linux backend (`src/linux/`) and the
hermetic fake-backend suite exist and are green; `src/windows10/` is empty.
Everything described here is greenfield within that directory plus three
surgical touches: the dispatch point, the CLI's probe split and monitor/sync
refusal, and the relocation of two core platform primitives (Decision 5).

Constraints that shape the approach (established in the ADRs, referenced
throughout and not re-argued here):

- One clock domain per ADR-0003: a monotonic base that survives suspend, a
  10 ms process-start quantum, wall time derived from an anchor and never
  stored in events. ADR-0003's consequence names QPC for a future Windows
  backend; Decision 5 resolves what that means against the actual Windows
  clock sources.
- Network-namespace identity is zero on Windows: `netns_inode=0`,
  `netns_cookie=0`, `is_container=false` (ADR-0009).
- The snapshot path uses standard OS interfaces and no stream state
  (ADR-0010). Connected UDP is selected by a non-zero remote endpoint on
  Linux (ADR-0010); on Windows the IP Helper tables carry no remote endpoint,
  so the snapshot returns bound UDP endpoints with remote zero (Decision 1).
- Enrichment failure marks a record incomplete, never drops it (SS-2);
  `take_snapshot()` works without elevation (SPEC §6.2).
- C++ style per ADR-0014/0017; `include/synsight/` stays platform-free
  (ADR-0007, SS-16).
- The parser/transport pattern that made the netlink/proc parsers testable
  without privileges (`src/linux/netlink_diag.hpp`) is the model for the
  Windows table decoders.

## Goals / Non-Goals

Design-level goals:

- A Windows 10 snapshot backend behind the existing `PlatformBackend` seam
  with **no public API change**: the core, the data model, the JSONL schema
  and the Linux path are untouched by construction.
- The Windows parsers are unit-testable on Linux CI against byte fixtures —
  the same property that made the netlink/proc parsers verifiable without
  privileges. This is what the parser/transport split (Decision 3) buys, and
  it is *more* necessary here than on Linux: the test host and the target
  host are different operating systems.
- The Windows backend is honest about privilege: it enumerates what the
  ambient token permits, resolves what it can, and marks the rest — never
  drops, never self-elevates (proposal Decision 11).
- The unprivileged-vs-elevated difference from Linux is documented, not
  accidental: Linux lists all sockets and marks the unreadable ones;
  Windows returns the full OWNER_PID table at both elevation levels —
  live-verified on the owner's machines (task 4.3, 2026-12-15) — and the
  difference is attribution only: unelevated, rows for processes the caller
  may not query carry `AccessDenied`, never dropped. ADR-0018's
  "own-process subset" wording predates that evidence: the contradiction is
  stated here and reported to the orchestrator; the ADR is not edited
  (AGENTS.md). See Decision 1 and Risks.

Non-goals:

- The ETW event stream (`windows-v2`), any attribution-spike code, any
  `start_stream()` implementation on Windows.
- Win7/WinXP backends: they use different API surfaces (`GetTcpTable` +
  `GetOwnerModuleFromTcpEntry`, PSAPI `GetModuleFileNameEx`, no OWNER_PID
  `GetExtended*Table`, no `QueryFullProcessImageNameW`) and would be sibling
  backends, not version tiers of this one (proposal Decision 5).
- Self-elevation of any kind; the library is a passive consumer of the
  integrating process's ambient token.
- mingw cross-compile, compile-only stubs, kernel drivers (ADR-0012's
  rejections stand, proposal Decision 12).
- Network-namespace collection on Windows (zeros per ADR-0009).

## Decisions

### 1. Enumeration: `GetExtendedTcpTable` / `GetExtendedUdpTable`, OWNER_PID classes

The snapshot mechanism is locked by proposal Decision 3 and ADR-0018: the IP
Helper extended tables with the `OWNER_PID` table classes. The owning PID is
a field of every row, so there is no inode→PID walk — the Windows analogue of
ADR-0010's `/proc` mapping phase simply does not exist. Design shape:

- **Table classes — one unconditional choice, both elevation levels**:
  `GetExtendedTcpTable` with `TCP_TABLE_OWNER_PID_ALL` and
  `GetExtendedUdpTable` with `UDP_TABLE_OWNER_PID`, held as a single
  compile-time constant in the transport (`iphlp_transport.cpp`) — the code
  never branches on elevation. One table call per address family: `AF_INET`
  (`MIB_TCPTABLE_OWNER_PID` / `MIB_UDPTABLE_OWNER_PID`) and `AF_INET6`
  (`MIB_TCP6TABLE_OWNER_PID` / `MIB_UDP6TABLE_OWNER_PID`).
- **Live-verified class behaviour (task 4.3, owner's Windows machines,
  2026-12-15)**: the OWNER_PID classes return the FULL table at both
  elevation levels — an unelevated snapshot shows System (pid 4) and
  foreign PIDs, exactly as an elevated one does. The unelevated-vs-elevated
  difference is attribution only: unelevated, rows for processes the caller
  may not query carry `completeness:1` (`AccessDenied`) with an empty path,
  and TIME_WAIT rows carry pid 0 with `completeness:2` (`ProcessExited`);
  elevated, the same table resolves those paths wherever the ambient token
  allows (Decision 2). The provisional own-process-subset wording this
  design once carried — proposal Decision 11's language, shared with
  ADR-0018 — is contradicted by that evidence: the contradiction is stated
  here and reported to the orchestrator, and those texts are not edited
  here (AGENTS.md: an ADR is never rewritten, only superseded). The record
  shape never needed a two-class split; the one-constant implementation
  serves both levels unchanged.
- **UDP rows are bound endpoints, remote projected zero (variant A,
  owner-decided 2026-12-15).** The IP Helper OWNER_PID UDP tables are the
  *bound*-endpoint tables: `MIB_UDPROW_OWNER_PID` carries
  `{dwLocalAddr, dwLocalPort, dwOwningPid}` and `MIB_UDP6ROW_OWNER_PID`
  carries `{ucLocalAddr, dwLocalScopeId, dwLocalPort, dwOwningPid}` — no
  remote endpoint members exist, and no user-mode API exposes UDP remote
  endpoints, so connected-vs-unconnected is indistinguishable on Windows.
  The snapshot therefore returns each bound UDP endpoint with its local
  address, local port and owning PID, and a zero remote endpoint; the
  connected-vs-unconnected distinction is not available in user mode on
  Windows and is not reported (delta-spec requirement "Windows UDP snapshot
  returns bound endpoints"). ADR-0010's Linux connected-UDP rule — keep a
  UDP row only when its remote endpoint is non-zero — selects connected UDP
  from a socket table that carries remote endpoints; it has no Windows
  analogue and does not carry over. All TCP states the table reports are
  kept, including listeners (mirrors the Linux walk, poc-v1 design Decision
  4).
- **Row decoding**: the table blob's fields are little-endian host memory of
  a little-endian platform (all supported Windows architectures are LE), but
  two kinds of field are network byte order: the port fields, per the API
  documentation, and the IPv4 address DWORDs (`in_addr` format — the
  documentation suggests `ntohl`). The decoder reads ports with an explicit
  swap and addresses as verbatim octets (doc-faithful either way), with no
  `ntohs` dependency (Decision 3 keeps the decoder free of platform
  headers).
  The `MIB_TCP_STATE_*` set maps onto `TcpState`; `DELETE_TCB` has no
  SOCK_DIAG analogue and maps to `TcpState::Unknown`. IPv4-mapped IPv6 rows
  are projected per the snapshot spec: family `Ipv6`, the canonical
  `::ffff:a.b.c.d` form in `bytes[12..15]` — lossless by construction.
- **Table sizing** is a transport concern, not a parser one: call with a zero
  size, get `ERROR_INSUFFICIENT_BUFFER` plus the required size, allocate,
  retry (the documented `GetExtended*Table` pattern). The parser never
  allocates tables; it decodes bytes.

Rejected: the legacy `GetTcpTable`/`GetUdpTable` without OWNER_PID (no PID in
the row — attribution would need `GetOwnerModuleFromTcpEntry`, the Win7-era
surface this backend deliberately does not target, proposal Decision 5);
parsing `netstat` text output (the exact text-parsing defect ADR-0010
rejected for `/proc/net/tcp`); any ETW-based enumeration (ETW is windows-v2,
and the snapshot must not depend on the stream — ADR-0010).

### 2. Path resolution: `OpenProcess` + `QueryFullProcessImageNameW`, completeness per record

The owning PID comes from the table row; the executable path is resolved
per distinct PID:

- **No privilege adjustment or escalation of any kind**: the backend never
  calls `AdjustTokenPrivileges` or `LookupPrivilegeValue`, never enables
  `SeDebugPrivilege`, and never escalates. Attribution runs under the
  ambient token of the integrating process — whatever elevation level the
  caller already holds — consistent with the never-self-elevates goal and
  with the probe's reporting of the ambient token (Decision 6). The
  live-verified consequence (task 4.3, 2026-12-15): system services stay
  `AccessDenied` even elevated, and their rows are returned marked, never
  dropped.
- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)` under that
  ambient token — the least-rights access that permits the image-name query
  — then `QueryFullProcessImageNameW`. The short name is the basename of the
  image name, exactly as on Linux (`/proc/[pid]/exe` basename). These two
  calls are the whole attribution mechanism; nothing else grants, requests
  or assumes rights.
- **UTF-16→UTF-8 conversion lives in the parser layer** (Decision 3): a pure
  `utf16le` decoder with U+FFFD substitution for malformed units, unit-tested
  on Linux. The transport hands over a `std::wstring` view; nothing in the
  backend does hand-rolled conversion.
- **Win32 failure → completeness mark, never a drop (SS-2)**:
  `ERROR_ACCESS_DENIED` → `Completeness::AccessDenied`;
  `ERROR_INVALID_PARAMETER` → `Completeness::ProcessExited`; any other
  failure of the open → `Completeness::PartialMetadata`. The mapping is a
  pure function, so the fixture tests cover the enum table without a
  Windows host. Two precision points, live-pinned by task 4.3
  (2026-12-15): TIME_WAIT rows carry pid 0, whose `OpenProcess(0)` fails
  with `ERROR_INVALID_PARAMETER` — the same `ProcessExited` mark as an
  exited PID, a different cause (no PID, not a dead one); and an image-name
  query that fails on an already-open handle loses its `GetLastError()` —
  the transport's `image_path()` returns an empty path and the backend maps
  that to `PartialMetadata`, so every live `AccessDenied` row comes from
  the `OpenProcess` failure itself, never from the image-name query.
- **Protected processes (PPL) are unopenable even by an administrator** —
  `OpenProcess` fails with `ERROR_ACCESS_DENIED`. Live-verified on the
  owner's machines (task 4.3, 2026-12-15): even elevated, System (pid 4),
  the svchost pool and lsass stay `AccessDenied` — the expected mark, not a
  defect; the elevated snapshot still returns the record, marked, never
  dropped (SS-2).
- One open per distinct PID within the snapshot call (a small pid→handle
  memo), mirroring the Linux walk's in-call reuse.
- The record is returned with whatever resolved — an exited or protected
  owning process costs completeness, never the row.

Rejected: `GetModuleFileNameEx` via PSAPI (the Win7 surface, and
`PROCESS_QUERY_LIMITED_INFORMATION` does not grant it);
`QueryFullProcessImageNameW` on a `PROCESS_QUERY_INFORMATION`-opened handle
(more rights than needed — least privilege is the point of
`PROCESS_QUERY_LIMITED_INFORMATION`); dropping rows whose path cannot be
resolved (the SS-2 defect itself).

### 3. Parser/transport split: pure decoders in `src/windows10/`, thin Windows-only transport

The same pattern as the netlink/proc parsers, with one inversion the Windows
target forces: **the parser translation units must compile on Linux**, because
that is where the fixture tests run.

- `src/windows10/iphlp_parse.{hpp,cpp}` — pure functions of bytes → records:
  the `MIB_*TABLE_OWNER_PID` / `MIB_*6TABLE_OWNER_PID` table decoders, the
  UTF-16→UTF-8 converter, the basename helper (primary separator `\`,
  `/` tolerated), and the Win32-error→completeness mapping. No Windows
  header, no OS call; the documented table layouts are encoded as explicit
  little-endian reads over `std::span<const std::uint8_t>`, so the fixtures
  are byte-stable on any CI host.
- `src/windows10/iphlp_transport.{hpp,cpp}` — thin and Windows-only: the
  `GetExtended*Table` calls with the sizing loop, `OpenProcess`,
  `QueryFullProcessImageNameW`, `GetProcessTimes`. Compiled only under
  `WIN32`; it is exercised by the live verification (task 4.3), exactly as
  the Linux transport is exercised by the e2e suite.
- `tests/unit/` fixture tests mirror `test_netlink_diag_parser.cpp`:
  `test_iphlp_parse_*.cpp` covering every TCP state, both families,
  dual-stack rows, byte order, bound UDP endpoints (remote projected zero),
  and the UTF-16/basename/error-mapping helpers (tasks 1.1–1.3).

This is what makes the Windows parsers verifiable on Linux CI: everything
that can be wrong about decoding a table is wrong in a pure function, and
everything that can only be wrong on Windows (a live API's actual behaviour)
is behind the thin transport that task 4.3 exercises on real machines.

Rejected: parsing inside the transport (nothing is unit-testable on Linux CI,
and the whole Windows slice would be verified only through the slow
human-bridge loop); a Windows-only parser test target (defeats the purpose —
the fixtures exist to run where the developers are).

### 4. Process identity: `(pid, creation time)` from `GetProcessTimes`, quantised to the 10 ms quantum

`ProcessInstanceId` on Windows is `(pid, process creation time)`. The table
row carries only the PID; the creation time comes from `GetProcessTimes` on
the handle opened in Decision 2.

- **Source**: `GetProcessTimes` returns the creation time as a FILETIME —
  100 ns units since 1601-01-01 UTC. There is no Windows API that returns
  process creation time in a boot-relative epoch; the design does not invent
  one.
- **Stored value**: the creation FILETIME converted to Unix-epoch
  nanoseconds (FILETIME − 116444736000000000, ×100), quantised down to
  ADR-0003's 10 ms quantum. On Windows the quantum is the ADR's
  normalisation constant, used directly — there is no `_SC_CLK_TCK`
  equivalent to read; on Linux the constant is derived from `sysconf`
  because the tick is architecture-dependent.
- **Why wall-epoch and not derived boot-epoch**: converting creation time to
  a boot-relative epoch would require subtracting two independent clock
  reads (`wall_now − boot_now`), and a wall step between them (NTP) would
  corrupt the *identity* value — the exact failure ADR-0003's "wall time is
  derived, not stored" exists to prevent. Storing the creation time in its
  native wall domain is immune to steps: both Windows paths read the same
  FILETIME source. The field's epoch therefore differs per platform
  (BOOTTIME on Linux, wall-derived on Windows), and its *purpose* — PID-reuse
  discrimination and snapshot/stream agreement — holds on each host, where
  both paths always use the same backend. The field is documented as such in
  this design; `connection.hpp`'s "BOOTTIME" comment is Linux-specific and
  is reported, not edited here.
- **Agreement with the future stream**: windows-v2 (ETW) derives creation
  time from the same FILETIME wall source ETW exposes for process events,
  quantised with the same rule. The 10 ms quantum guarantees the snapshot and
  the stream produce the same `ProcessInstanceId` for the same process — the
  property ADR-0003 exists for, carried onto Windows with the native source.
- **PID reuse**: the reuse race between table enumeration and `OpenProcess`
  exists on Windows exactly as it exists in the Linux `/proc` walk (the
  snapshot cut is best-effort, ADR-0010). The creation time read from the
  opened handle always yields an internally consistent pair — the residual
  hazard is that the pair belongs to a reused PID, and it is recorded as a
  risk with the same standing as the Linux one.

Rejected: storing raw FILETIME (violates the quantum, and a raw 100 ns value
cannot agree with the stream's value for the same process); a derived
boot-epoch value (NTP-step corruption of identity, above); reading creation
time from the PEB or other undocumented surfaces (no such API — that is the
"inventing a Windows API that does not exist" failure this decision is
written to avoid).

### 5. Clock: `QueryInterruptTime` as the monotonic base, FILETIME→Unix-epoch wall anchor, core stays platform-free

ADR-0003 is authoritative and is not re-argued: a monotonic base that
**survives suspend**, wall time derived from an anchor and never stored in
events, `CLOCK_REALTIME` never reaching `NetworkEvent`. The Windows mapping
is resolved against that property, not against the ADR's example wording:

- **The monotonic base is `QueryInterruptTime`** — 100 ns units since boot,
  documented to include time spent in sleep and hibernation. That is the
  Windows source with BOOTTIME's defining property. `QueryPerformanceCounter`
  (QPC) is **not specified to advance across suspend**; making it the base
  would silently lose the very property ADR-0003 chose BOOTTIME for.
  `QueryUnbiasedInterruptTime` excludes suspend and must not be used.
  ADR-0003's consequence saying "Windows … uses QPC as the monotonic base"
  was written before any Windows backend existed; this design records the
  corrected source and the contradiction is reported to the orchestrator,
  not silently rewritten (an ADR is never edited into a new meaning —
  AGENTS.md).
- **The wall anchor** keeps ADR-0003's shape `{mono_ns, wall_ns}`:
  `mono_ns` from the interrupt-time base, `wall_ns` from the current wall
  time as FILETIME converted to the Unix epoch (`GetSystemTimePreciseAsFileTime`
  on the 1809+ floor). Two independent reads, the same read-skew property as
  the Linux `clock_gettime` pair. The consumer formula `wall = wall0 +
  (mono − mono0)` is unchanged — that is the point of ADR-0003's "the
  aggregator does not change".
- **Where the code lives — core stays platform-free.** `src/core/clock.cpp`
  currently calls `clock_gettime(CLOCK_BOOTTIME)` and
  `diagnostics_trace.hpp` calls `getpid()`/`gettid()` from `<unistd.h>`; none
  of that exists under MSVC, and the Windows CI job builds the core. The
  resolution honours ADR-0007 ("core has no include that names a platform")
  rather than weakening it: `src/core/clock.hpp` declares the four platform
  primitives (`boottime_now_ns`, `realtime_now_ns`, and the `current_pid` /
  `current_tid` helpers the diagnostics record needs). Linux defines them in
  the unchanged `clock.cpp` (the two `getpid`/`gettid` one-liners move out of
  the header beside the clock reads — behaviour-identical); **Windows defines
  them in `src/windows10/clock_win32.cpp`** (`QueryInterruptTime`,
  `GetSystemTimePreciseAsFileTime`, `GetCurrentProcessId`,
  `GetCurrentThreadId`), compiled into the library under `WIN32`. Core gains
  no `_WIN32` and no platform include — the selection is link-time, by CMake
  source list, not by preprocessor. The platform-conditional points in core
  remain exactly one: the dispatch in Decision 6.

Rejected: QPC as the base (suspend property lost — the finding above);
`QueryUnbiasedInterruptTime` (excludes suspend, wrong direction);
`GetTickCount64` as the base (1 ms granularity; redundant on the 1809+ floor
where `QueryInterruptTime` always exists); `#ifdef _WIN32` inside core clock
code (breaks the property ADR-0018 records — the link-time split keeps it
true); storing wall time in events (ADR-0003's rejected alternative, still
rejected).

### 6. Dispatch: `make_backend()` under `_WIN32`; stream absence is `InsufficientPrivileges`

- `make_backend()` in `src/core/platform_backend.cpp` gains the single
  platform conditional the whole change puts into core: `#ifdef _WIN32`
  selects `windows10::Windows10Backend`, otherwise
  `linux::LinuxBackend` (proposal Decision 5, ADR-0018). The
  `set_backend_factory` test seam is unchanged and still wins — it returns
  before any platform branch, so the hermetic suite constructs the same fake
  backend on Windows CI and on Linux CI (proposal: the seam is exercised by
  the fake, ADR-0007).
- **The stream surface is the agreed absence convention** (proposal Open
  Questions, owner-confirmed 2026-12-15), stated at the two layers it
  actually occupies. At the library layer, `start_stream()` on Windows
  returns `ErrorCode::InsufficientPrivileges` — the existing convention for
  "no stream path on this host", the same code the Linux backend returns
  before a capability check passes. No new `ErrorCode` is added; a new
  `ErrorCode::Unsupported` is introduced only if a later platform genuinely
  has no stream at all, and windows-v2 replaces the stub with the real ETW
  stream. The public API is untouched. At the CLI layer, `run_monitor()` /
  `run_sync()` refuse the command up front under `_WIN32`, before a
  `Monitor` is constructed or a trace file is touched: exit code 3
  (`exit_unsupported`) with a stderr diagnostic naming the stream absence
  ("the event stream does not exist on Windows (windows-v2)"). The refusal
  is a preprocessor branch in `src/cli.cpp`, so the backend's
  `start_stream()` path is never reached through the CLI on Windows — a
  non-CLI embedding sees the library convention, the CLI sees the command
  refusal (the `cli` delta spec's "Windows monitor and sync are refused"
  scenario).
- **The CLI's `check`/`snapshot` truth** (proposal: "report truthfully"):
  the probe needs Win32 APIs (`OpenProcessToken` + `TokenElevation`, IP
  Helper availability), so the probe logic lives in `src/windows10/`
  (`windows10_probe.hpp`, task 2.2) and `src/cli.cpp` gains a platform split
  that calls it under `_WIN32` — mirroring the existing Linux probe
  (`probe_host()` in `src/cli.cpp`, which reads `/proc`, `/sys` and
  tracepoints). The CLI stays a thin adapter over the public API plus the
  platform probe; it never reaches into the backend beyond that.

The split's concrete portability map — each Linux-only dependency in
`src/cli.cpp` and its Windows counterpart, recorded so the slice-4
implementer does not invent the counterpart mid-run:

- `format_address` uses `inet_ntop` (`<arpa/inet.h>`) → replace with a small
  platform-independent IPv4/IPv6 formatter (a pure function, unit-testable
  on Linux) rather than pulling in `ws2_32`/`InetNtop`; the Linux output
  must be byte-identical.
- `host_info()` uses `uname` (`<sys/utsname.h>`) → Windows counterpart
  `RtlGetVersion` for the os/kernel fields plus `_M_X64`/`_M_ARM64` for the
  arch field; the Linux path stays `uname`.
- `format_wall_ns` uses `gmtime_r` → Windows `gmtime_s` (the argument order
  differs), guarded with `#ifdef _WIN32`; Linux keeps `gmtime_r`.
- The Linux probes — `probe_host`, `probe_capabilities`, `probe_tracepoints`,
  `file_readable`, `read_sysctl`, the `/proc` and tracefs reads, and the
  capability/tracepoint/sysctl fields of the check record — are Linux-only
  and are guarded under `#ifndef _WIN32`. The Windows `check` routes through
  the existing `windows10::probe_windows10()` (built in slice 2, task 2.2).
- The SIGINT handling (`handle_sigint` / `install_sigint_handler` /
  `sigint_received`) is used by monitor/sync only — those commands refuse on
  Windows (exit 3, before any session — Decision 6, the `cli` delta spec),
  so the signal code may stay Linux-guarded; `main` must still compile
  cleanly under MSVC.
- The record writers, `JsonWriter`, `OutputSink`, the name tables, the
  sync/verdict helpers and the snapshot path are platform-independent and
  must compile as-is under MSVC with no Linux headers.
- CMake: the CLI target is un-gated under WIN32 (currently excluded). The
  Windows CLI needs no link library beyond what the backend already links
  (`iphlpapi`, `mincore`), provided `format_address` is written without
  `ws2_32`.

Rejected: a new `ErrorCode::Unsupported` for Windows now (the proposal
decided against it — "no stream path on this host" already has a code, and
windows-v2 makes the stub temporary); a Windows backend behind a different
construction path than `make_backend()` (the seam is the point — ADR-0007);
embedding the Windows probe in `cli.cpp` directly (platform code in the
adapter, and the probe is untestable there).

### 7. Build: MSVC, CMake, `iphlpapi.lib`, `WIN32`-gated sources, a `windows-latest` CI job

- **Toolchain**: MSVC, not clang-cl (proposal Decision 5) — the platform's
  native toolchain, with the `windows-latest` GitHub runner supplying the
  SDK and the compiler.
- **CMake**: `src/windows10/` sources split in two — the pure parser TUs
  (`iphlp_parse.cpp`) compile unconditionally (they are platform-free byte
  decoders, and Linux CI unit-tests them), the transport/backend/clock TUs
  (`iphlp_transport.cpp`, `windows10_backend.cpp`, `clock_win32.cpp`,
  `windows10_probe.cpp`) are added only under the CMake `WIN32` variable
  (note: the CMake variable, distinct from the `_WIN32` preprocessor macro).
  `iphlpapi.lib` links into the library; no third-party dependencies.
  MSVC warning level `/W4`, the warnings treated as errors where the Linux
  build applies `-Werror` equivalents. The Linux build's source list is
  untouched (tasks 2.3, 3.1).
- **CI**: a `windows` GitHub Actions job on `windows-latest` configures,
  builds and runs `ctest` — the hermetic parser fixture tests plus the
  fake-backend core tests, the same list as the Linux job with no
  exclusions (tasks 3.2, 3.3). The job is reachable via `gh` with no inbound
  access (proposal Decision 9). The job proves: the core compiles and passes
  under MSVC (ADR-0007's platform-free claim, now enforced), and the parsers
  decode correctly. What it cannot prove — live API behaviour — is exactly
  what task 4.3's human-bridge verification on the owner's machines covers.
- **Release** (task 5.x, release role): `v0.2.0` pre-release with
  `synsight-cli.exe` and `synsight.lib`; the Linux release is unchanged
  (proposal Open Questions).

Rejected: mingw cross-compilation (ADR-0012: proves the build, proves
nothing about semantics); clang-cl (the locked toolchain decision — proposal
Decision 5); building the Windows backend on Linux CI (no SDK, and a
build-only signal is the confusion ADR-0012 rejected); exclusions in the
Windows `ctest` list (task 3.3 is the parity gate — a skipped test on Windows
would be an unverified claim about the core).

## Risks / Trade-offs

- [Risk] **The unelevated table-class behaviour — closed by live evidence.**
  Task 4.3 on the owner's Windows machines (2026-12-15) settled the question
  this risk once guarded: `GetExtendedTcpTable` with
  `TCP_TABLE_OWNER_PID_ALL` and `GetExtendedUdpTable` with
  `UDP_TABLE_OWNER_PID` return the FULL table without elevation — System
  (pid 4) and foreign PIDs present, the same shape with and without
  elevation. The provisional "own-process subset" mechanism never
  materialised: the transport's single unconditional table-class constant
  serves both elevation levels as-is, so the anticipated one-constant
  change was zero lines, and the parsers, the backend structure and the
  tests were right for both cases by construction. The unprivileged-vs-
  elevated difference is attribution only (unelevated foreign-process rows
  carry `completeness:1` `AccessDenied` with an empty path; TIME_WAIT rows
  carry pid 0 and `completeness:2` `ProcessExited`) — the known SS-2
  marking behaviour, not a class-selection defect. No mitigation remains.
- [Risk] **Dual-stack sockets may appear in both the IPv4 and the IPv6
  table** (the IPv4-mapped view plus the native view of one socket) —
  **closed by live evidence: no cross-table dedup rule is needed.** A
  dedicated dual-stack test on the owner's Windows machine (2026-12-16) ran
  a dual-mode `TcpListener` bound to `[::]:45678` (IPv6Any,
  `DualMode = true`) with an IPv4 client connecting to `127.0.0.1:45678`,
  then `snapshot --json`. The output contained exactly four records for
  port 45678, no others, all carrying pid 27288 (`pwsh.exe`) and
  `completeness:0`: `Established` `127.0.0.1:1392 → 127.0.0.1:45678`
  (client half) and `Established` `127.0.0.1:45678 → 127.0.0.1:1392`
  (server half), both family Ipv4 — the two ends of the one IPv4
  connection, correct by construction — plus `Listen` `0.0.0.0:45678` and
  `Listen` `:::45678`.
  → Conclusion: the established connection appears in its native family
  only — no IPv4-mapped `::ffff:127.0.0.1` row appeared in the IPv6 table,
  so the "mapped view plus native view" double-report this risk guarded did
  not materialise. The two Listen rows are legitimate, not duplicates:
  `GetExtendedTcpTable`/`GetExtendedUdpTable` return `0.0.0.0:<port>` and
  `:::<port>` as separate rows, and the API exposes no way to distinguish
  one dual-stack socket (DualMode) from two separate binds (one `AF_INET`
  wildcard + one `AF_INET6` wildcard) — both produce the identical
  two-row shape. A dedup rule would collapse a legitimate two-socket bind
  into one and corrupt the data; the correct behaviour is to report each
  table row as-is, which is what the current implementation does (the
  parsers keep decoding each table independently and projecting
  IPv4-mapped rows losslessly, Decision 1). No mitigation remains.
- [Risk] **PID reuse between enumeration and `OpenProcess`** attributes a
  record to the wrong process instance — the same class of race the Linux
  `/proc` walk carries (ADR-0010's best-effort cut).
  → Mitigation: the creation-time read makes every pair internally
  consistent; the residual hazard is recorded with the same standing as on
  Linux and is not silent (SS-2 marks cover the failure modes that are
  detectable).
- [Risk] **Protected processes (PPL) are unopenable even elevated**, so the
  elevated snapshot also carries `AccessDenied` marks for some rows.
  Live-verified on the owner's machines (task 4.3, 2026-12-15): System
  (pid 4), the svchost pool and lsass stay `AccessDenied` even elevated —
  their protections hold against an elevated token when the backend enables
  no extra privilege (Decision 2: none, by design).
  → Mitigation: it is the documented Win32 outcome, mapped to the existing
  completeness enum — the record is returned marked, per SS-2, and the
  elevated scenario in the delta spec says "for the processes the caller is
  allowed to query" precisely because of this.
- [Risk] **The human-bridge loop is slow.** Live verification (task 4.3) is
  asynchronous, behind NAT, with the owner pasting output; a wrong API
  assumption surfaces late.
  → Mitigation: everything decidable without a Windows host — decoding, byte
  order, conversion, error mapping, the core — is fixture-tested on Linux CI
  and the Windows job; the live step is deliberately small (one snapshot
  each way, one `check`), which is what the parser/transport split buys.
- [Risk] **ADR-0003's QPC wording and the chosen base disagree.** A reader
  following only the ADR would expect `QueryPerformanceCounter`.
  → Mitigation: the contradiction is stated here and reported to the
  orchestrator; the ADR is not edited (AGENTS.md: never rewritten, only
  superseded).
- [Risk] **ADR-0018's privilege-model wording and the observed behaviour
  disagree.** The ADR records "no elevation → the own-process subset of the
  connection table; elevation → the full set"; the task-4.3 live evidence
  (owner's Windows machines, 2026-12-15) shows the OWNER_PID classes return
  the full table at both levels, the difference confined to attribution.
  → Mitigation: the contradiction is stated here and reported to the
  orchestrator; the ADR is not edited (AGENTS.md: never rewritten, only
  superseded).
- [Risk] **The core's clock relocation touches a tested surface** (the
  diagnostics trace record and the anchor).
  → Mitigation: behaviour-identical on Linux (same calls, same values — the
  hermetic clock/diagnostics tests must stay green unchanged); the slice runs
  its QA inside the run per AGENTS.md.

## Migration Plan

Not applicable in the usual sense — `src/windows10/` is greenfield and no
existing behaviour migrates. The deliberate touches to existing surfaces are
recorded as such:

- `src/core/platform_backend.cpp` gains one conditional (Decision 6); the
  Linux branch is byte-identical.
- `src/core/clock.cpp` / `diagnostics_trace.hpp` relocate two one-liners and
  the clock definitions split per platform at link time (Decision 5);
  Linux behaviour is identical, verified by the unchanged hermetic suite.
- `src/cli.cpp` gains the platform probe split and the `_WIN32` monitor/sync
  command refusal (Decision 6); the Linux branch is unchanged.
- ADR-0012 is superseded by ADR-0018 (the only permitted edit: the status
  line); the reopen trigger it stated is the reason this change exists.

## Open Questions

- **Dual-stack dedup** (Risks) — **settled by a dedicated dual-stack live
  test (owner's Windows machine, 2026-12-16)**: no cross-table dedup rule
  is needed. A dual-mode `TcpListener` bound to `[::]:45678` with an IPv4
  client connecting to `127.0.0.1:45678` produced exactly four records for
  port 45678: the two `Established` ends of the one IPv4 connection in the
  IPv4 table only (no IPv4-mapped `::ffff:127.0.0.1` duplicate in the IPv6
  table), and the `Listen` `0.0.0.0:45678` and `:::45678` wildcard rows.
  The wildcard pair is legitimate, not a duplicate: the API cannot
  distinguish one dual-stack socket (DualMode) from two separate binds, so
  reporting each table row as-is (the current implementation) is correct —
  collapsing the pair would corrupt a legitimate two-socket bind into one.
- **The exact unelevated table classes** (Risks, task 2.1) — **settled by
  the task-4.3 live evidence (owner's Windows machines, 2026-12-15)**: the
  OWNER_PID classes return the full table without elevation, so no class
  change was ever needed. The transport's single unconditional constant
  serves both elevation levels as-is — the anticipated one-line change was
  zero lines — and the unprivileged-vs-elevated difference is attribution
  only (Decision 1).
- The proposal's `ErrorCode::Unsupported` question is **not open**: decided
  (owner, 2026-12-15) as `InsufficientPrivileges`, recorded in Decision 6.
