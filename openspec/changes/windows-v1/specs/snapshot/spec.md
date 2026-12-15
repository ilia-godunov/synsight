## Purpose

Point-in-time discovery of TCP connections and connected UDP sockets with their
owning process, available without a running monitoring session and without
elevated privileges.

## ADDED Requirements

### Requirement: Windows snapshot privilege model
On Windows, the snapshot SHALL preserve the graceful-degradation promise of
§6.2: `take_snapshot()` works without elevation, and an enrichment failure
marks a record incomplete rather than dropping it. Without elevation the
enumerated set is the caller's own-process connections; with elevation it is
the full connection set.

#### Scenario: Unprivileged Windows snapshot
- **WHEN** an unelevated process on Windows calls `take_snapshot()`
- **THEN** it returns the caller's own TCP connections and connected UDP sockets, each with process ownership resolved

#### Scenario: Elevated Windows snapshot
- **WHEN** an elevated process on Windows calls `take_snapshot()`
- **THEN** it returns the full connection set, with process ownership resolved for the processes the caller is allowed to query

#### Scenario: Windows enrichment failure is marked, not fatal
- **WHEN** a single record's enrichment fails on Windows (unqueryable process, exited process)
- **THEN** the record is returned marked incomplete with a distinguishable reason, and the rest of the set is unaffected
