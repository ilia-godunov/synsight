## MODIFIED Requirements

### Requirement: Windows command surface
On Windows, `synsight-cli` SHALL expose `check`, `snapshot`, `monitor` and
`sync`. `monitor` and `sync` run the event stream when the process is elevated
and report the stream absence when it is not (windows-v2).

#### Scenario: Windows check reports per-subsystem truth
- **WHEN** `check` runs on Windows
- **THEN** it reports snapshot supported, and stream supported when elevated or unsupported with reason `InsufficientPrivileges` when not elevated

#### Scenario: Windows snapshot emits records
- **WHEN** `snapshot` runs on Windows
- **THEN** it emits the current connection set in the same human/JSONL shapes as Linux

#### Scenario: Windows monitor and sync are refused
- **WHEN** an unelevated process runs `monitor` or `sync` on Windows
- **THEN** the command exits with the documented unsupported code (3) and a stderr diagnostic naming the stream absence, without starting a session

#### Scenario: Elevated Windows monitor and sync run the stream
- **WHEN** an elevated process runs `monitor` or `sync` on Windows
- **THEN** the command starts the event stream and reports events in the same shapes as Linux
