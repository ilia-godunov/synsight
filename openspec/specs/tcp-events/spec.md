# tcp-events Specification

## Purpose
Ordered live notifications for the TCP connect lifecycle: an outbound connection
attempt, its successful establishment, and its close.

## Requirements

### Requirement: TCP connect lifecycle events
A running monitor SHALL report, for each TCP connection it observes, an outbound
connection attempt, a successful establishment, and a close, in that order, each
carrying the connection identity and the owning process. The attempt phase is
Linux-only: on Windows the stream has no attempt phase (windows-v2 design.md
Decision 2, Variant A) — it reports established and close only.

#### Scenario: Attempt then establishment then close
- **WHEN** a process opens a TCP connection and later closes it while a monitor is running
- **THEN** the monitor reports the connection attempt, then the establishment, then the close, in that order

#### Scenario: Failed attempt
- **WHEN** an outbound connection attempt never establishes
- **THEN** the attempt is reported and no establishment event follows for that connection

#### Scenario: Event carries connection identity
- **WHEN** a TCP event is delivered
- **THEN** the event carries the local and remote endpoint, the protocol, and the owning process

#### Scenario: Only outbound connections observed
- **WHEN** a connection is inbound rather than outbound
- **THEN** it is outside the scope of this capability and is not reported as an outbound event

#### Scenario: Repeated establishment is not re-reported
- **WHEN** a connection that is already established is observed to establish again
- **THEN** the monitor does not report a second establishment event for that connection

#### Scenario: Close is always reported
- **WHEN** a close transition is observed for a connection, even after a close for that connection was already reported
- **THEN** the close is reported

### Requirement: Windows stream privilege model
On Windows, the event stream SHALL run under an elevated token; an unelevated
`start_stream()` SHALL report `InsufficientPrivileges` (the existing convention
for "no stream path on this host"), and the library never self-elevates.

#### Scenario: Elevated Windows stream starts
- **WHEN** an elevated process on Windows calls `start_stream()`
- **THEN** a stream source is produced and the stream delivers TCP lifecycle and UDP datagram records

#### Scenario: Unelevated Windows stream reports InsufficientPrivileges
- **WHEN** an unelevated process on Windows calls `start_stream()`
- **THEN** it returns `InsufficientPrivileges` and produces no stream source

### Requirement: Stream completeness under partial attribution
On the Windows event stream, a record whose owning process cannot be attributed
SHALL still be delivered, marked incomplete with a distinguishable reason, and
SHALL NOT be dropped because attribution failed.

#### Scenario: Close delivered after the owning process exits
- **WHEN** a close is observed for a connection whose owning process has exited
- **THEN** the close is still delivered, attributed to the connection's established-time process identity when the connection tuple is known, and marked incomplete otherwise

#### Scenario: Fully unknown close is marked, not dropped
- **WHEN** a close is observed whose connection tuple is untracked and whose process cannot be attributed
- **THEN** the close is still delivered, marked incomplete with a distinguishable reason, and is not dropped
