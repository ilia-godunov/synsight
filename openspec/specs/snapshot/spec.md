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

### Requirement: Windows snapshot privilege model
On Windows, the snapshot SHALL preserve the graceful-degradation promise of
§7 (Privilege model): `take_snapshot()` works without elevation, and an enrichment failure
marks a record incomplete rather than dropping it. The enumerated set is the
full connection table at both elevation levels (ADR-0020); the
unelevated-vs-elevated difference is attribution only.

#### Scenario: Unprivileged Windows snapshot
- **WHEN** an unelevated process on Windows calls `take_snapshot()`
- **THEN** it returns the full connection set — System and foreign PIDs included — with process ownership resolved for the caller's own processes, and each foreign or unopenable row marked incomplete (`AccessDenied`, empty path)

#### Scenario: Elevated Windows snapshot
- **WHEN** an elevated process on Windows calls `take_snapshot()`
- **THEN** it returns the full connection set, with process ownership resolved for the processes the caller is allowed to query

#### Scenario: Windows enrichment failure is marked, not fatal
- **WHEN** a single record's enrichment fails on Windows (unqueryable process, exited process)
- **THEN** the record is returned marked incomplete with a distinguishable reason, and the rest of the set is unaffected

### Requirement: Windows UDP snapshot returns bound endpoints
On Windows, the IP Helper API exposes the bound-UDP endpoint table, not
connected UDP sockets: `MIB_UDPROW_OWNER_PID` / `MIB_UDP6ROW_OWNER_PID` carry
no remote endpoint members. The Windows snapshot SHALL therefore return each
bound UDP endpoint with its local address, local port and owning PID, and a
zero remote endpoint; the connected-vs-unconnected distinction is not
available in user mode on Windows and is not reported.

#### Scenario: Bound UDP endpoint on Windows
- **WHEN** a process binds a UDP socket on Windows and `take_snapshot()` is called
- **THEN** a record is returned with the local endpoint, local port and owning process, and a zero remote endpoint

#### Scenario: No connected-UDP distinction on Windows
- **WHEN** a Windows snapshot enumerates UDP
- **THEN** it reports the bound endpoints as-is without claiming a connected/unconnected distinction, since the API does not expose one
