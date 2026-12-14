# ADR-0013 — CO-RE: build once, BTF is the contract

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0002 (GPL-only helper), ADR-0007 (Linux first)

## Context

The BPF programs read kernel structures: `struct sock`, `struct task_struct`, the
socket's address fields. Their layout differs between kernel versions and build
configurations. Two ways to cope exist, and they have opposite delivery models:

- **Compile against the target kernel** — the classical approach. The artefact is
  tied to the kernel it was built for; a new kernel means a new build, and for a
  statically linked library shipped to somebody else it means shipping sources.
- **CO-RE (Compile Once, Run Everywhere)** — types are resolved at load time from the
  running kernel's BTF (`/sys/kernel/btf/vmlinux`), and field offsets are relocated
  on the fly. One artefact, many kernels.

The owner asked the obvious question: does the notification scenario require building
against the target kernel? The answer determines what the project may promise about
delivery, and it decides what happens on a host without BTF.

Measured on the target host: `/sys/kernel/btf/vmlinux` present (6.1 MB),
`CONFIG_DEBUG_INFO_BTF=y`, BPF program types `tracepoint`, `kprobe` and `tracing`
available, and the helpers `bpf_ktime_get_boot_ns`, `bpf_get_current_task_btf` and
`bpf_get_current_cgroup_id` present. So CO-RE is available here, and the whole
declared support range (Ubuntu 24.04+, Debian 12+, RHEL 9+) ships BTF.

## Decision

- **CO-RE is the delivery model.** The BPF object is compiled once, converted to a
  C skeleton with `bpftool gen skeleton`, and embedded in `libsynsight.a`. No runtime
  `.o` file, no compilation on the target host.
- **BTF is the contract.** A kernel without `/sys/kernel/btf/vmlinux` is out of scope
  for v1.0. Detection is explicit: `start()` returns `BtfNotAvailable` rather than
  failing obscurely at load time. There is no on-target rebuild fallback.
- **`vmlinux.h` is pinned in `bpf/`** and the kernel it was dumped from
  (6.8.0-155-generic) is recorded next to it. It fixes the compile-time type context;
  without it two builds of the same commit could see different field sets. CO-RE
  handles offsets at load time, but it cannot invent a field the compilation never
  knew about.
- **Optional fields are probed, not assumed.** The BPF programs use
  `bpf_core_field_exists()` for fields that vary across kernels, so a missing field
  degrades a value to zero rather than failing the load.
- **Attach failures are graded.** `fentry` on `udp_sendmsg` — the IPv6 path
  reaches it through the kernel's `udpv6_sendmsg` wrapper, so one attach point
  covers both families — falls back to `kprobe` by symbol name; if neither
  attaches, TCP monitoring still starts
  and `start()` returns `PartialCapability`. Tracepoints (`sock:inet_sock_set_state`,
  `sched:sched_process_exec`, `sched:sched_process_exit`) use a stable ABI and have
  no equivalent fallback need.
- **GPL-only helpers are used deliberately** (`bpf_get_current_task_btf` for exact
  `start_boottime`), which is why `bpf/` is GPL-2.0-only (ADR-0002). A future
  all-permissive build would have to give up the exact start time, not merely flip a
  licence string.

## Consequences

- One artefact serves the support range; consumers do not compile against their
  kernel, and the static library stays self-contained.
- The pinned `vmlinux.h` is a maintenance item: when the support baseline moves, it is
  regenerated and the change is visible in the diff rather than implicit in the build
  environment.
- Hosts without BTF are refused with a clear code. That is a smaller support surface
  than "any kernel 6.8+", and the SPEC says so (SS-14) rather than leaving it to be
  discovered.
- `kprobe` fallback carries a risk the tracepoints do not: a symbol can be inlined,
  renamed, or rejected by LSM policy. This is why it is a graded degradation
  (`PartialCapability`) rather than a hard requirement.
- Rejected alternatives: **compile against the target kernel** (no distribution model
  for a static library; defeats the delivery goal); **`bpf_iter` for enumeration**
  (see ADR-0010); **`libbpf` in "legacy" mode without CO-RE** (locks the artefact to
  the build kernel and has no advantage here); **`BPF_F_TEST_RND_HI32`-style
  portability hacks** — not relevant to this problem, mentioned only to record that
  they were considered and dismissed.
