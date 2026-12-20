## ADDED Requirements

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
