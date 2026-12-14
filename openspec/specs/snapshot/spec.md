# snapshot Specification

## Purpose
Point-in-time discovery of TCP connections and connected UDP sockets with their
owning process, available without a running monitoring session and without
elevated privileges.

## Requirements

### Requirement: Snapshot returns the current connection set
The system SHALL return, in a single call, the current set of TCP connections
and connected UDP sockets, each record carrying the local and remote endpoint,
the protocol, the TCP state where applicable, and the owning process.

#### Scenario: Established TCP connection
- **WHEN** a process has an established TCP connection and `take_snapshot()` is called
- **THEN** a record is returned with the local endpoint, the remote endpoint, protocol TCP, the connection state, and the owning process

#### Scenario: Connected UDP socket
- **WHEN** a process has a connected UDP socket
- **THEN** the snapshot returns a record for it with the local and remote endpoint and the owning process

#### Scenario: Snapshot without a monitoring session
- **WHEN** no monitor is running
- **THEN** `take_snapshot()` still returns the current connection set

#### Scenario: IPv6 and IPv4-mapped addresses
- **WHEN** a connection or socket uses IPv6, including an IPv4-mapped IPv6 address
- **THEN** the record carries the correct address family and the addresses are represented without loss

### Requirement: Completeness under partial attribution
The system SHALL return a record even when process attribution fails for it,
marked incomplete with a distinguishable reason, and SHALL NOT drop any record
because enrichment failed.

#### Scenario: Path unreadable
- **WHEN** the caller lacks the rights to resolve a process's executable path
- **THEN** the record is still returned, marked incomplete, with the reason distinguishable as access denied

#### Scenario: Process exited during enumeration
- **WHEN** the owning process exits between socket enumeration and attribution
- **THEN** the record is still returned, marked incomplete, with the reason distinguishable as process exited

#### Scenario: Partial metadata
- **WHEN** only part of the process metadata can be resolved
- **THEN** the record is returned with the fields that resolved, marked incomplete, with a reason distinguishable as partial metadata

#### Scenario: One failure does not drop others
- **WHEN** enrichment fails for one record in a set
- **THEN** the remaining records are unaffected and the failed record is still present
