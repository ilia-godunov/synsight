# ADR-0010 — The snapshot path uses no eBPF

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0005 (privileges), ADR-0007 (Linux first), ADR-0013 (CO-RE)

## Context

The project promises two scenarios with deliberately different privilege models:

- **Discovery (snapshot)** — "what is open right now". Described in the source
  document as working without elevated rights for one's own processes.
- **Notifications (stream)** — "tell me as it happens". Requires `CAP_BPF` and
  `CAP_PERFMON` on this host's kernel configuration.

That difference is not decorative: it is the graceful-degradation promise in §6.2 —
a host process without capabilities can still take a snapshot (with `AccessDenied`
marks for unreadable paths), and only `start()` fails.

If the snapshot implementation used eBPF, that promise would disappear: no
capabilities would mean no snapshot at all.

There is also a tempting alternative worth naming: `bpf_iter` (`bpf_iter__tcp`,
`bpf_iter__udp`) can enumerate sockets from inside the kernel and would appear to
replace `SOCK_DIAG`.

## Decision

- **The snapshot path uses standard kernel interfaces only**: `NETLINK_INET_DIAG`
  (`SOCK_DIAG`) for the socket table, and `/proc` for the `socket:[inode] → PID`
  mapping and executable paths. No BPF program is loaded, no `CAP_BPF` is required.
- **The snapshot never reads state produced by the stream.** Even when a monitor is
  running and its process cache could resolve a path more cheaply, `take_snapshot()`
  answers from the OS. A snapshot must return the same thing whether or not a monitor
  happens to be running; making it depend on session history makes its output
  unreproducible and untestable.
  - Consequence for the source document's §8.1: the process cache accelerates
    **path resolution**, not the `inode → PID` walk, which is the dominant cost. The
    document's claim that the cache makes the snapshot substantially faster is
    therefore only partly true, and is corrected in the design of the snapshot
    capability.
- **`bpf_iter` is rejected**: it requires a loaded BPF program, yields no socket
  inode for binding to a PID, and the binding would still go through `/proc`. It
  would buy nothing and lose the privilege asymmetry.
- **"No driver" is preserved in both scenarios.** Neither path needs a kernel module
  (`.ko`) or a signed driver. The stream uses eBPF, which the kernel provides
  precisely so that no module is needed; the snapshot uses interfaces that predate
  it. The README states this explicitly, since the question is a natural one.

## Consequences

- Graceful degradation works as specified: no capabilities → snapshot works, stream
  reports `InsufficientPrivileges`.
- The snapshot's cost is dominated by the `/proc` walk (`O(PIDs × FDs)`), which is
  documented as a best-effort cut rather than a precise instant. Mitigations are
  parallel directory traversal and caching directory listings, not BPF.
- Two code paths exist for process attribution (netlink + `/proc` versus BPF event
  context). That duplication is the price of the privilege split and is confined to
  the backend, behind `PlatformBackend`.
- Rejected alternatives: **eBPF for the snapshot** (removes the no-privilege path);
  **`bpf_iter`** (see above); **`/proc/net/tcp` parsing instead of netlink** (no
  state-change information, no IPv6 coverage parity, and a text-parsing surface for
  data the kernel offers structured).
