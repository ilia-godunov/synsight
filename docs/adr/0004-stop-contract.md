# ADR-0004 — `stop()` is asynchronous, with a synchronous helper built on top

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0011 (layering)

## Context

The architecture document (§7) declares `void stop()` and (§4.2) promises
`ErrorCode::InvalidContext` when it is called from inside a user callback. Both
cannot be true: a `void` function has nowhere to return a code.

The underlying problem is real. Two clients want opposite things:

- A service, a CLI handling SIGINT, or a test wants to know that the monitor has
  **actually** finished — threads joined, no callback in flight — before it tears
  down the state the callback reads. Returning early here produces a use-after-free
  that appears only under load.
- A callback that wants to stop monitoring cannot wait for itself. It is the work
  that has to finish; blocking inside it is a self-deadlock by construction, not an
  implementation detail.

A single signature cannot serve both: a synchronous `stop()` deadlocks from the
callback, and an asynchronous one gives the service no way to know when it is safe
to proceed.

## Decision

Two primitives and a helper:

```cpp
// Always asynchronous. Safe from any thread, including the dispatcher thread.
void request_stop() noexcept;
bool is_running() const noexcept;

// Synchronous helpers, built only on the primitives above.
ErrorCode stop(std::chrono::milliseconds timeout);  // Ok | Timeout | InvalidContext
ErrorCode stop();                                    // unbounded wait
```

- `request_stop()` posts the stop and returns immediately. Idempotent; calling it
  twice, or concurrently, is a no-op.
- `stop()` calls `request_stop()`, then waits until the collector and dispatcher have
  finished and no callback is in flight, and only then returns `Ok`. `Timeout` is a
  normal outcome, not an error: the monitor stays in the "stopping" state and the
  caller decides (a service with a watchdog proceeds, a test fails).
- Called from the dispatcher thread, `stop()` returns `InvalidContext` immediately.
  This is the single meaning of that code in the whole API.
- The destructor performs `request_stop()` and joins. Destroying a monitor from
  inside a callback violates the precondition; it is documented and asserted in debug
  builds.
- The helper is non-virtual and touches no backend: it is `request_stop()` plus
  waiting on state the base class already owns. A backend cannot observe or override
  it, which is why "synchronous helper" does not cost a second contract.

## Consequences

- Both client shapes are served correctly, and neither has to guess.
- The API grows by two symbols. Accepted: the alternative is one symbol that is
  wrong for half its callers.
- `ErrorCode::Ok` is now returned only by `start*()`, `take_snapshot()` and the
  `stop()` helper, which makes the error surface of the class easy to state in one
  line.
- An unbounded `stop()` can hang if a user callback hangs. This is deliberate: the
  library does not abandon threads it cannot cancel. Callers that cannot accept an
  unbounded wait use `stop(timeout)`.
- Rejected alternatives: **`void stop()` with a `Stats` counter for the rejected
  call** (silently ignores the caller's intent — the worst of both worlds);
  **`ErrorCode stop() noexcept` only** (cannot be called from a callback at all,
  so a legitimate use case becomes "restart the process"); **`std::future`-returning
  `stop()`** (allocates on the stop path, and most callers immediately block on it
  anyway).
