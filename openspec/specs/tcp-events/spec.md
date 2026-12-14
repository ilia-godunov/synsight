# tcp-events Specification

## Purpose
Ordered live notifications for the TCP connect lifecycle: an outbound connection
attempt, its successful establishment, and its close.

## Requirements

### Requirement: TCP connect lifecycle events
A running monitor SHALL report, for each TCP connection it observes, an outbound
connection attempt, a successful establishment, and a close, in that order, each
carrying the connection identity and the owning process.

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
