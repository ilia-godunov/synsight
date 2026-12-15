# Architecture decision records

Decisions that outlive a single change and constrain future ones. Format and rules:
ADR-0001. A decision is never edited into a new meaning — it is superseded by a
successor, and its status says so.

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-decisions-as-adrs.md) | Record cross-cutting decisions as ADRs | accepted |
| [0002](0002-licensing.md) | Apache-2.0 for user space, GPL-2.0-only for BPF programs | accepted |
| [0003](0003-clock-model.md) | One clock domain: BOOTTIME, 10 ms normalisation, wall anchor | superseded by 0019 |
| [0004](0004-stop-contract.md) | `stop()` is asynchronous, with a synchronous helper | accepted |
| [0005](0005-privileges-via-caps.md) | Privileges via file capabilities applied by a script | accepted |
| [0006](0006-nfr-as-baseline.md) | NFRs are a measurement protocol, not acceptance gates | superseded by 0016 |
| [0007](0007-linux-first.md) | Linux is the implementation target; Windows is an abstraction | accepted |
| [0008](0008-udp-expiry-thread.md) | UDP flow expiry runs in a dedicated timer thread | accepted |
| [0009](0009-netns-identity.md) | Network namespace identity is two fields, not one | accepted |
| [0010](0010-snapshot-without-ebpf.md) | The snapshot path uses no eBPF | accepted |
| [0011](0011-document-layers.md) | Three document layers, and what belongs in each | accepted |
| [0012](0012-windows-backend-deferred.md) | Windows backend deferred; no build targets | superseded by 0018 |
| [0013](0013-core-and-btf.md) | CO-RE: build once, BTF is the contract | accepted |
| [0014](0014-cpp-coding-standard.md) | C++ style: vendored Core Guidelines skill, repository decisions win | superseded by 0017 |
| [0015](0015-observability.md) | Observability: injected diagnostics sink, structured records, bounded tail | accepted |
| [0016](0016-kernel-boundary-loss-tail.md) | Kernel-boundary loss: counted when reported, reconciled when not | accepted |
| [0017](0017-cpp-style-skill-removed.md) | C++ style: vendored skill removed; AGENTS.md and .clang-tidy carry the standard | accepted |
| [0018](0018-windows10-backend.md) | Windows support reopened: the Windows 10 snapshot backend via IP Helper | superseded by 0020 |
| [0019](0019-windows-clock-source.md) | Windows clock source: `QueryInterruptTime` as the monotonic base, not QPC | accepted |
| [0020](0020-windows10-snapshot-privilege-model.md) | Windows snapshot privilege model: the OWNER_PID tables return the full connection set at both elevation levels | accepted |

## Corrections to the source documents

The architecture review and the CLI proposal were written before any measurement.
Where a statement in them is wrong rather than merely underspecified, the correction
is recorded here and applied in the layer that owns it (ADR-0011).

| Source claim | Correction | Recorded in |
| --- | --- | --- |
| §2.3 `netns_id` — "inode or netns cookie" as one field | Two fields with an explicit equivalence rule | ADR-0009 |
| §4.2 `stop()` returns `ErrorCode::InvalidContext` | `stop()` returns `void`; the contract is async | ADR-0004 |
| §2.3 `timestamp_ns` = "CLOCK_BOOTTIME / QPC"; `/proc` start time read as ns | BOOTTIME is used deliberately; `/proc` start time is in 10 ms ticks and is normalised | ADR-0003 |
| §8.1 "the process cache speeds up the snapshot" | It accelerates path resolution only, not the dominant `inode → PID` walk | ADR-0010 |
| §3.3 tracepoint fields include `start_boottime`, `netns_cookie`, `cgroup_id` | These are not tracepoint fields on this kernel; they are obtained from helpers inside the program | ADR-0013 |
| CLI §3.3 "test eBPF loading in dry-run mode" | `bpf()` has no dry-run; the check performs a real minimal load and unload | `cli` capability spec |
