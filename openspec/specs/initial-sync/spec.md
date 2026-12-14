# initial-sync Specification

## Purpose
Start monitoring and receive a snapshot plus events with neither duplicate
events at the snapshot/stream boundary nor missed transitions that occurred
while the snapshot was being taken.

## Requirements

### Requirement: Initial synchronisation
A caller SHALL be able to start monitoring and receive a snapshot plus events
such that every connection is delivered exactly once at the boundary — no
duplicates and no missed transitions — and the snapshot and stream agree on
process identity.

#### Scenario: No duplicates at the boundary
- **WHEN** a caller starts monitoring with initial synchronisation while connections are already open
- **THEN** a connection present in the snapshot is not reported again as a new event at the boundary

#### Scenario: No missed transitions during the snapshot
- **WHEN** a connection opens or closes while the initial snapshot is being taken
- **THEN** that transition is delivered as an event and is not lost between snapshot and stream

#### Scenario: Snapshot and stream agree on identity
- **WHEN** initial synchronisation completes
- **THEN** the snapshot and the stream agree on the process identity of each connection, so a process is not split into two records

#### Scenario: Every connection delivered exactly once
- **WHEN** monitoring with initial synchronisation runs across a boundary where connections open and close
- **THEN** each connection's lifecycle is delivered exactly once, with no duplicate event and no transition dropped
