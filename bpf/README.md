// SPDX-License-Identifier: GPL-2.0-only

# bpf/ — BPF programs

`bpf/` holds the BPF C programs embedded in `libsynsight.a` (ADR-0002,
ADR-0013). Every file in this directory is GPL-2.0-only and carries an SPDX
line.

## Pinned vmlinux.h

`vmlinux.h` is generated, not hand-written. The pinned copy was dumped from the
host's BTF on kernel **6.8.0-155-generic** (Ubuntu 24.04,
`/sys/kernel/btf/vmlinux` present) with:

```sh
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
# then re-add the SPDX + pinning comment block at the top of the file
```

Regeneration is a visible diff by design (ADR-0013): when the support baseline
moves, regenerate the file and update the kernel named here in the same commit.
CO-RE relocates field offsets at load time, but a field this pinned copy lacks
cannot be invented later.

## Files

| File | Purpose |
| --- | --- |
| `synsight.bpf.c` | the stream programs (poc-v1 task 4.1, design.md Decisions 6/7): `sock:inet_sock_set_state` TCP lifecycle with the SYN_SENT outbound filter, `udp_sendmsg` fentry with kprobe-by-symbol fallback, `sched:sched_process_exec` / `sched:sched_process_exit` exec cache |
| `synsight_bpf.h` | shared wire format between the BPF programs and the user-space consumer: the perf-buffer event, the exec-cache key/value, the constants both sides agree on |
| `vmlinux.h` | pinned kernel type context (see above) |

## Build

CMake compiles every `bpf/*.c` with clang-18 for the `bpf` target
(`-target bpf -g -O2 -D__TARGET_ARCH_x86`), generates the C skeleton with
`bpftool gen skeleton`, and links the skeleton into `libsynsight.a` via a
generated link-anchor TU (design.md Decision 7). `scripts/verify.sh` runs a
standalone `-target bpf` smoke compile of these sources as part of green
(ADR-0013).
