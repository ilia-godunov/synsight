# process-attribution Specification

## Purpose
Process attribution that survives PID reuse and does not depend on the process
still being alive when its event is delivered.

## Requirements

### Requirement: Process instance identity
Every event and snapshot record SHALL carry a process instance identifier that
distinguishes two processes which reused the same PID, plus the executable path
where it can be resolved, and a short name. Attribution of short-lived processes
SHALL NOT depend on them still being alive at delivery time.

#### Scenario: PID reuse distinguished
- **WHEN** two processes reuse the same PID at different times
- **THEN** their records carry different process instance identifiers

#### Scenario: Executable path and short name
- **WHEN** attribution succeeds
- **THEN** the record carries the executable path and a short name for the process

#### Scenario: Short-lived process attributed
- **WHEN** a process exits before its event is delivered
- **THEN** the event still carries the process identity, resolved without relying on the process being alive

#### Scenario: Same process, same identifier
- **WHEN** the same process produces multiple events or snapshot records
- **THEN** all of them carry the same process instance identifier
