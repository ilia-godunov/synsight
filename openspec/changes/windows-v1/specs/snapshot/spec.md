## Purpose

Point-in-time discovery of TCP connections and UDP endpoints with their owning
process, available without a running monitoring session and without elevated
privileges.

## ADDED Requirements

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
