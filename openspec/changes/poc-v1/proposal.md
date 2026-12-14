# Proposal: PoC v1 — snapshot, event stream, and the CLI that proves them

## Why

SynSight must answer two questions with one library: *right now, which processes
have connections open, and to where?* (snapshot) and *from now on, tell me every
time a process opens or closes one* (monitor). The zero iteration delivered the
scaffold, the specification (`SPEC.md` SS-1..SS-18) and the decision records
(`docs/adr/0001..0014`). This change turns that agreement into the first
implementable slice: the point-in-time snapshot, the TCP/UDP event stream, the
initial-synchronisation handshake, and a CLI that exercises every subsystem
separately and proves the two views agree.

## What Changes

- A platform-independent engine (`src/core/`) behind an abstract
  `PlatformBackend`, so the tracker, classifier, queue and synchronisation logic
  are testable without privileges and without a kernel (ADR-0007, SS-15).
- A Linux backend (`src/linux/`) implementing the snapshot via `SOCK_DIAG` +
  `/proc` (ADR-0010) and the stream via a CO-RE eBPF program (ADR-0013).
- The public API named by the ADRs: `Monitor`, `MonitorConfig`,
  `ProcessInstanceId`, `ErrorCode`, the `NetworkEvent` family, and the
  `request_stop()` / `is_running()` / `stop()` lifecycle (ADR-0004).
- A `synsight-cli` with `check`, `snapshot`, `monitor` and `sync`, human-readable
  and JSONL output, and documented exit codes.
- A benchmark harness (`bench/`) that records the six NFR metrics as a baseline
  with a written measurement protocol (ADR-0006, SS-17).

## Capabilities

### New Capabilities

All eight are new; `openspec/specs/` is empty at the start of this change.

- `snapshot`: point-in-time TCP/connected-UDP snapshot with process ownership,
  and completeness marks when attribution partially fails (SS-1, SS-2).
- `tcp-events`: ordered TCP connect-attempt / established / close events (SS-3).
- `udp-flows`: outbound UDP datagrams aggregated into flows, announced once and
  expired after a configurable idle timeout (SS-4).
- `process-attribution`: a process instance identifier that survives PID reuse,
  plus executable path and short name, correct for short-lived processes (SS-5).
- `initial-sync`: start monitoring and receive a snapshot plus events with
  neither duplicates at the boundary nor missed transitions (SS-6).
- `address-classification`: what counts as an external destination, with the
  documented defaults and caller overrides (SS-7).
- `core-engine`: caller-code isolation, backpressure visibility, the clock model,
  and the lifecycle contract (SS-8, SS-9, SS-10, SS-11).
- `cli`: `check`/`snapshot`/`monitor`/`sync` commands, output contract, exit
  codes, and privilege diagnostics without starting a session (SS-12, SS-13).

### Modified Capabilities

None — no capability spec exists yet.

## Impact

- Code: `src/core/`, `src/linux/`, `bpf/`, `include/synsight/`, `tests/`,
  `bench/`, and the `src/cli.cpp` placeholder becomes the real CLI.
- Build: CMake gains a libbpf-based BPF object pipeline (bpftool gen skeleton,
  CO-RE), plus an optional `SYNSIGHT_FUZZ` option (deferred; see tasks).
- Privileges: `scripts/apply-caps.sh` grants the capability set to build-tree
  binaries for the e2e tests and the benchmark (ADR-0005); the hermetic suite
  needs none.
- Dependencies (build-time): libbpf, libelf, zlib, clang-18 for the BPF object.
- No public API exists yet, so there are no breaking changes; the frozen surface
  is the set of identifiers already locked by the ADRs and `SPEC.md`.
