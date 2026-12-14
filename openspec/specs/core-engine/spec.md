# core-engine Specification

## Purpose
The runtime guarantees shared by every subsystem: caller-code isolation,
backpressure visibility, a single monotonic clock with wall-clock derivation,
and a lifecycle that is well-defined from any thread.

## Requirements

### Requirement: Caller-code isolation
The system SHALL prevent a caller callback's exception from terminating a
library thread or losing the session, and SHALL NOT let a slow callback block
collection from the operating system.

#### Scenario: Callback exception is contained
- **WHEN** a user callback throws an exception
- **THEN** no library thread is terminated and the monitoring session is not lost; the exception is reported and counted

#### Scenario: Slow callback does not block collection
- **WHEN** a user callback is slow
- **THEN** collection from the operating system continues and is not blocked by the callback

### Requirement: Backpressure visibility
The system SHALL count and report, per cause, every lost event it observes —
every event the kernel reports lost at the kernel buffer, and every event
the library discards in the queue — and SHALL NOT count any event twice. A
dropped event the kernel does not report — the final dropped samples of a
burst, and only those — is not counted by a counter, but it is not silent:
the measurement harness's reconciliation of generated with delivered +
dropped exposes it as a residual, and an unexplained residual fails the
harness's run. Silent loss is a defect.

#### Scenario: Kernel-buffer loss counted
- **WHEN** events are dropped at the kernel buffer and the kernel reports them as lost
- **THEN** the reported loss is counted and reported with that cause

#### Scenario: Internal-queue loss counted
- **WHEN** events are dropped in the library queue
- **THEN** the loss is counted and reported with that cause

#### Scenario: A reported dropped event is counted exactly once
- **WHEN** the system observes an event being dropped — the kernel reports it lost, or the library discards it from the queue
- **THEN** it is counted exactly once, and no event is counted twice

#### Scenario: Unreported kernel-boundary loss is not silent
- **WHEN** events are dropped at the kernel buffer without the kernel materialising a lost record — the final tail of a burst
- **THEN** the loss is not counted by a counter, but it is not silent: the measurement harness's reconciliation of generated with delivered + dropped exposes it as a residual, and an unexplained residual fails the harness's run

### Requirement: Clock model
Every event SHALL carry a monotonic timestamp, and the caller SHALL be able to
convert it to wall-clock time without the event stream being sensitive to
system clock steps.

#### Scenario: Monotonic timestamp on every event
- **WHEN** an event is delivered
- **THEN** it carries a monotonic timestamp in a single clock domain

#### Scenario: Wall-clock conversion via an anchor
- **WHEN** a consumer needs wall-clock time
- **THEN** it can derive it from an exposed clock anchor without the stream storing wall-clock time per event

#### Scenario: System clock step does not reorder the stream
- **WHEN** the system wall clock steps
- **THEN** event ordering and timestamps are unaffected

### Requirement: Lifecycle
Starting, stopping and destroying a monitor SHALL be well-defined from any
thread, including from inside a callback, and a stop SHALL either complete or
report that it did not.

#### Scenario: Stop from any thread
- **WHEN** `request_stop()` is called from any thread
- **THEN** it returns immediately and is idempotent

#### Scenario: Synchronous stop completes or reports
- **WHEN** `stop(timeout)` is called
- **THEN** it returns success only after the monitor has finished, or reports timeout without falsely claiming completion

#### Scenario: Stop from inside the dispatcher thread
- **WHEN** the synchronous stop helper is called from the dispatcher thread
- **THEN** it returns `InvalidContext` immediately instead of deadlocking

#### Scenario: Destroy joins threads
- **WHEN** a monitor is destroyed
- **THEN** it requests stop and joins its threads, and destroying from inside a callback violates a documented, debug-asserted precondition

### Requirement: Diagnostics trace
The system SHALL expose an opt-in structured diagnostics trace through an
injected sink, and SHALL NOT emit any trace or incur trace overhead when the
caller has not enabled it.

#### Scenario: No trace by default
- **WHEN** a monitor runs without a sink configured and diagnostics disabled
- **THEN** no trace record is produced and no trace overhead is incurred

#### Scenario: Trace records carry the required fields
- **WHEN** diagnostics are enabled and a trace event occurs
- **THEN** the record carries a process id, a thread id, a BOOTTIME timestamp, a module identifier, a function or method identifier, a severity level, and a readable description of what happened

#### Scenario: Wall-clock time is derived, not stored
- **WHEN** a consumer needs the human-readable time of a trace record
- **THEN** it is derived from the clock anchor, never stored as a wall-clock value in the record

#### Scenario: Bounded tail survives a failure
- **WHEN** diagnostics are enabled and a failure occurs
- **THEN** the recent trace tail is recoverable from the bounded ring buffer via `diagnostics()`, without an external sink having been attached
