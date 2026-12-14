# cli Specification

## Purpose
A diagnostic CLI that exposes every subsystem separately, emits machine-readable
output, and reports host and privilege support without starting a monitoring
session.

## Requirements

### Requirement: CLI command set and output contract
The `synsight-cli` SHALL expose `check`, `snapshot`, `monitor` and `sync`,
write data to stdout and diagnostics to stderr, support human-readable and JSONL
output, and return documented exit codes usable from scripts.

#### Scenario: Each command runs its subsystem
- **WHEN** `synsight-cli` is invoked with `check`, `snapshot`, `monitor` or `sync`
- **THEN** the corresponding subsystem runs and reports its result

#### Scenario: Data on stdout, diagnostics on stderr
- **WHEN** the CLI runs
- **THEN** machine data is written to stdout and diagnostics to stderr

#### Scenario: Human-readable and JSONL output
- **WHEN** human-readable or JSONL output is selected
- **THEN** the output matches the selected format, and JSONL is machine-readable

#### Scenario: Documented exit codes
- **WHEN** a command succeeds or fails
- **THEN** the process returns a documented exit code that distinguishes the outcome

### Requirement: Privilege diagnostics without a session
The CLI SHALL report whether the host and the caller's privileges can support
each subsystem, without starting a monitoring session.

#### Scenario: check reports per-subsystem support
- **WHEN** `check` runs
- **THEN** it reports, for each subsystem, whether the host and the caller's privileges can support it

#### Scenario: check does not start monitoring
- **WHEN** `check` runs
- **THEN** no monitoring session is started as a side effect
