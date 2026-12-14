# udp-flows Specification

## Purpose
Outbound UDP datagrams aggregated into flows, announced once, refreshed
silently, and reported expired after a caller-configurable idle timeout.

## Requirements

### Requirement: UDP flow aggregation and expiry
The system SHALL aggregate outbound UDP datagrams into flows keyed by process
instance and the four-tuple, announce a flow once on first activity, refresh it
silently while active, and report it expired after an idle timeout configured by
the caller.

#### Scenario: Announce on first activity
- **WHEN** a process sends the first datagram on a given (process instance, four-tuple) flow
- **THEN** the monitor emits a flow-announced event for that flow

#### Scenario: Silent refresh while active
- **WHEN** the same flow sends further datagrams before the idle timeout elapses
- **THEN** no additional event is emitted for those datagrams

#### Scenario: Expiry after idle timeout
- **WHEN** a flow is idle for the configured idle timeout
- **THEN** a flow-expired event is emitted, timestamped at the deadline (last activity plus the timeout), not at the moment of observation

#### Scenario: Configurable idle timeout
- **WHEN** the caller sets the UDP idle timeout
- **THEN** that value governs when an idle flow is reported expired

#### Scenario: Distinct flows stay distinct
- **WHEN** two processes, or the same process to two different remote endpoints, send datagrams
- **THEN** each is tracked as a separate flow and announced independently

#### Scenario: A refreshed flow is not expired by a stale deadline
- **WHEN** a flow is refreshed by activity after its original deadline was computed
- **THEN** the flow is not reported expired at that original deadline
