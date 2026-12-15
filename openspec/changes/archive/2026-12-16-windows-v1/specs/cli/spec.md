## Purpose

A diagnostic CLI that exposes the snapshot subsystem on Windows and reports the
stream subsystem as unsupported until it exists (windows-v2).

## ADDED Requirements

### Requirement: Windows command surface
On Windows, `synsight-cli` SHALL expose `check` and `snapshot`; `monitor` and
`sync` SHALL be refused because the event stream does not exist on Windows
(windows-v2).

#### Scenario: Windows check reports per-subsystem truth
- **WHEN** `check` runs on Windows
- **THEN** it reports snapshot supported and stream unsupported (reason InsufficientPrivileges, the agreed stream-absence convention)

#### Scenario: Windows snapshot emits records
- **WHEN** `snapshot` runs on Windows
- **THEN** it emits the current connection set in the same human/JSONL shapes as Linux

#### Scenario: Windows monitor and sync are refused
- **WHEN** `monitor` or `sync` runs on Windows
- **THEN** the command exits with the documented unsupported code (3) and a stderr diagnostic naming the stream absence, without starting a session
