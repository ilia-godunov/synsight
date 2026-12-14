# ADR-0008 — UDP flow expiry runs in a dedicated timer thread

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0004 (stop contract), ADR-0006 (NFR baseline)

## Context

UDP has no connection state. The library models outbound datagrams as an aggregated
flow keyed by `(ProcessInstanceId, family, local, remote)`: announced on first
activity, refreshed silently while active, and reported expired after
`udp_idle_timeout` (60 s by default).

Something has to notice that a flow went quiet. The options are structurally
different, not cosmetic:

- the event loop could poll with a timeout equal to the nearest deadline;
- a separate thread could own the deadlines;
- expiry could be computed lazily, only when a flow is touched again or at shutdown;
- the kernel could hold the timer.

The decision interacts with two earlier ones: the stop contract (ADR-0004) and the
CPU budget (ADR-0006). It also has a correctness dimension — a late expiry is a
worse defect than a missing one, because consumers treat `UdpFlowExpired` as the
signal that a flow is done.

## Decision

- **A dedicated timer thread owns a min-heap of deadlines.**
  - It sleeps until the earliest deadline, wakes, and moves expired flows into the
    same `BoundedEventQueue` as kernel events. It never calls user code.
  - Ordering is preserved by deadline: an expired flow is delivered in event-time
    order relative to the events around it, not in the order the thread happened to
    wake.
  - The timestamp of `UdpFlowExpired` is the deadline (`last_seen + timeout`), not
    the moment the thread noticed. A delayed wake therefore does not distort the
    timeline or the reported flow duration.
- **The thread is part of the monitor's lifecycle**, started and stopped with it.
  `stop()` (see ADR-0004) waits for it like the other threads; the helper's contract
  covers it without change.
- **No flush on stop.** Flows still alive when monitoring ends are simply dropped;
  emitting a burst of expiries at shutdown would report as "expired" something that
  was still active.
- **A monotonic clock drives the deadlines** (`CLOCK_BOOTTIME`, per ADR-0003), so a
  system clock step cannot expire every flow at once.

## Consequences

- Expiry is close to precise (bounded by the thread's wake granularity, tens of
  milliseconds for a 60 s timeout) and never blocks event collection: a slow
  consumer cannot delay a timer.
- The library has a third thread. This is a real cost — more state, one more join
  path, one more thing to leak — accepted because the event loop alternative makes
  the timeout-dependent work compete with the work that must never be delayed.
- A burst of simultaneous deadlines is handled in one wake (pop all due entries),
  so the thread's wakeup rate is bounded by `flows / timeout`, not by flow count.
- Rejected alternatives: **poll with a timeout in the event loop** (simple, no extra
  thread, but ties timer precision to event traffic and makes an idle system wake on
  the wrong cadence — and the same thread then serves two unrelated clocks);
  **lazy expiry** (contradicts the event model: a quiet flow would never be
  reported, and consumers would need their own timer, which is the library's job);
  **kernel timers** (no mechanism exists for this, and it would put policy in the
  kernel); **a generic thread pool** (more machinery than one timer needs, and it
  makes shutdown ordering harder to reason about).
