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
