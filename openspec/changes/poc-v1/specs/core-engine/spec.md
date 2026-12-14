## Purpose

The runtime guarantees shared by every subsystem: caller-code isolation,
backpressure visibility, a single monotonic clock with wall-clock derivation,
and a lifecycle that is well-defined from any thread.

## ADDED Requirements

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
The system SHALL count and report every lost event per cause, at the kernel
buffer and in the library queue. Silent loss is a defect.

#### Scenario: Kernel-buffer loss counted
- **WHEN** events are dropped at the kernel buffer
- **THEN** the loss is counted and reported with that cause

#### Scenario: Internal-queue loss counted
- **WHEN** events are dropped in the library queue
- **THEN** the loss is counted and reported with that cause

#### Scenario: A dropped event is always counted
- **WHEN** an event is dropped for any reason
- **THEN** it is counted exactly once, and no event is counted twice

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
