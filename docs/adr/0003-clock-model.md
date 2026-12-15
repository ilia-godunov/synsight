# ADR-0003 — One clock domain: BOOTTIME, with a 10 ms normalisation and a wall anchor

- **Status:** superseded by 0019
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0002 (GPL-only helper), ADR-0006 (NFR as baseline)

## Context

Three time sources meet in this library and none of them agree:

1. **BPF events.** `bpf_ktime_get_ns()` returns `CLOCK_MONOTONIC` — it does not
   advance across suspend. `bpf_ktime_get_boot_ns()` returns `CLOCK_BOOTTIME`, which
   does. They differ by exactly the accumulated suspend time.
2. **Process start time from `/proc/[pid]/stat`.** Field 22 is in clock ticks since
   boot, and on this host `USER_HZ = 100`, so its granularity is **10 ms** — not
   nanoseconds, despite the field being read as a nanosecond value in the source
   document.
3. **Process start time from BPF.** `task->start_boottime` is nanoseconds in the
   BOOTTIME epoch, exact.

A snapshot and a stream must agree on the identity of a process. If the snapshot
derives `start_time_ns` from `/proc` (tick granularity) and the stream from eBPF
(nanosecond), the same process yields two different identifiers and the initial
synchronisation phase treats it as two processes: duplicate events, or a missed
close.

Wall-clock time is a fourth question. Events need to be displayed with a time of day,
and latency must be measurable. These pull in opposite directions: `CLOCK_REALTIME`
can step under NTP, which would make the event stream non-monotonic and break
ordering, deduplication and latency measurement.

## Decision

- **BOOTTIME is the only clock in the event stream.** BPF uses
  `bpf_ktime_get_boot_ns`; user space uses `CLOCK_BOOTTIME`. Monotonic, survives
  suspend, and shares an epoch with `task->start_boottime`.
- **`start_time_ns` is normalised to a 10 ms quantum** on Linux, so the snapshot
  source and the stream source produce the same value for the same process. The
  quantisation is read from `sysconf(_SC_CLK_TCK)`, not hard-coded to 100, because
  the value is architecture-dependent.
  This costs no protection: two processes cannot reuse a PID within 10 ms, so
  PID-reuse discrimination is unaffected.
- **Wall time is derived, not stored.** `Monitor` exposes a clock anchor
  `{mono_ns, wall_ns}`; a consumer computes
  `wall = wall0 + (mono - mono0)`. The CLI refreshes the anchor on each statistics
  tick to bound drift. JSONL output carries both the monotonic `ts_ns` and the
  derived `wall_ts_ns`, plus the anchor, so an offline report can be rebuilt.
- **`CLOCK_REALTIME` never reaches `NetworkEvent`.** A clock step must not be able to
  make the stream run backwards.

## Consequences

- Snapshot and stream agree on process identity by construction, so phase-3
  deduplication of the initial-sync protocol has a well-defined key.
- Losing sub-10 ms precision on `start_time_ns` is a real loss in principle and an
  irrelevant one in practice: the field exists to detect PID reuse, not to timestamp
  process creation.
- Cross-host reports are limited by NTP accuracy, typically single-digit
  milliseconds. That is adequate for "when did this happen" and irrelevant for
  "how fast was this", which uses monotonic differences within one stream.
- Portability: `bpf_ktime_get_boot_ns` exists since Linux 5.8, `start_boottime` since
  4.18, `/proc/[pid]/stat` ticks everywhere. The decision holds across the declared
  support range (Ubuntu 24.04+, Debian 12+, RHEL 9+).
- Windows, when a backend is eventually added, uses QPC as the monotonic base and
  FILETIME converted to the Unix epoch for the anchor — the same two-layer shape, so
  the aggregator does not change.
- Rejected alternatives: **MONOTONIC everywhere** (breaks `start_boottime` agreement
  and loses time across suspend); **REALTIME in each event** (NTP steps corrupt
  ordering and latency); **tolerance-based comparison instead of quantisation**
  (`|Δ| ≤ 10 ms`) — rejected because it makes merging non-deterministic: the same
  pair of records could match or not depending on rounding, which is untestable.
