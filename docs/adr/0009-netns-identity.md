# ADR-0009 — Network namespace identity is two fields, not one

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0003 (clock model), ADR-0007 (Linux first)

## Context

The source document defines one field, `ProcessInfo::netns_id`, described as "inode
or netns cookie". Those are two different numbers produced by two different sources:

- `/proc/[pid]/ns/net` — a **filesystem inode number**, stable while the namespace
  exists, readable without privileges for one's own processes.
- eBPF — `bpf_get_netns_cookie()` and the `netns_cookie` available in socket context:
  a **kernel-assigned cookie**, different in value from the inode, and only available
  to the BPF side.

The snapshot path can only obtain the inode. The stream path can obtain the cookie
(and, with more work, the inode). If both write into one field, the same container
appears as two different namespaces — and the very check the CLI is supposed to
provide ("does `SNAPSHOT` agree with `STREAM` for a container?") fails by
construction.

This is exactly the kind of defect that is cheap now and expensive later: it would
show up as an inexplicable mismatch during the container test round, after the data
model, the JSONL schema and the tests had all been written against one field.

## Decision

- **Two fields**: `netns_inode` and `netns_cookie`, both `uint64_t`, either may be
  zero when unavailable on that path.
- **A stated equivalence rule** for correlating records from the two paths: match on
  the pair; where only one side has a value, match on the value that exists, and mark
  the record's completeness flags accordingly. The rule is written into the capability
  spec, not left to the implementation.
- **`is_container`** is derived from whether the namespace differs from the host's,
  and is independent of which identifier was used to establish it.
- **Windows** carries both as zero, and `is_container` is always false — the fields
  exist in the model so the ABI does not change when a backend is added.

## Consequences

- Snapshot and stream can be compared mechanically for container attribution, which
  is what the CLI's `sync` mode demonstrates and what the PoC's container check
  depends on.
- The public struct grows by one field; the JSONL schema by one key. Cheap now.
- A consumer that only cares about "is this in a container" can ignore both fields;
  one that correlates across sources has a defined key.
- Rejected alternatives: **one field with a "kind" discriminator** (every consumer
  would branch on the kind, and comparisons across sources still need the rule); **a
  single normalised identifier** (the kernel offers no mapping from cookie to inode
  without extra work in the BPF program, and the inode is not available there for all
  socket types); **inode only** (unavailable in the BPF path without walking
  `/proc`, which loses the attribution for short-lived processes — the main reason
  the stream exists).
