// SPDX-License-Identifier: GPL-2.0-only
// Shared definitions between the BPF programs (synsight.bpf.c) and the
// user-space consumer (src/linux/bpf_stream.cpp): the perf-buffer event wire
// format, the exec-cache key/value, and the constants both sides must agree
// on (design.md Decisions 6/7, ADR-0003).
//
// This header is compiled twice: as C by clang -target bpf, and as C++ by the
// Linux backend. Keep it C-compatible and free of compiler extensions both
// sides cannot parse (no digit separators, no C++-only syntax).
#ifndef SYNSIGHT_BPF_H
#define SYNSIGHT_BPF_H

// On the BPF side vmlinux.h (included first by synsight.bpf.c) provides the
// integer types; in user space the UAPI header does.
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Address families carried in the event — the Linux socket.h values (a
// stable ABI on every kernel of the support range). Named here so the BPF
// side and the user-space decode share one source of truth.
enum {
  SYNSIGHT_FAMILY_INET = 2,   // AF_INET
  SYNSIGHT_FAMILY_INET6 = 10, // AF_INET6
};

enum {
  SYNSIGHT_EXEC_PATH_CAP = 512,
  // The exit grace window: in-flight events of a just-exited process still
  // resolve their path from the cache (SS-5's short-lived-process scenario).
  SYNSIGHT_EXEC_GRACE_NS = 10000000000ull, // 10 s
};

// Event kinds carried in the perf buffer.
enum synsight_event_kind {
  SYNSIGHT_EV_TCP_ATTEMPT = 1,     // SYN_SENT observed (outbound attempt)
  SYNSIGHT_EV_TCP_ESTABLISHED = 2, // ESTABLISHED on a SYN_SENT-marked socket
  SYNSIGHT_EV_TCP_CLOSE = 3,       // teardown transition on a marked socket
  SYNSIGHT_EV_UDP_DATAGRAM = 4,    // one outbound UDP datagram (connected socket)
};

// One perf-buffer sample. Ports are host byte order; address bytes are raw
// network-order bytes (IPv4 uses saddr[0..3], IPv6 all 16 — an IPv4-mapped
// address keeps its canonical ::ffff:a.b.c.d form).
struct synsight_event {
  __u32 kind;
  __u16 family; // AF_INET / AF_INET6
  __u16 sport;  // local port, host byte order
  __u16 dport;  // remote port, host byte order
  __u16 tcp_state; // TCP events: the state the transition enters; 0 otherwise
  __u64 ts_ns; // BOOTTIME (bpf_ktime_get_boot_ns, ADR-0003)
  __u32 pid;   // tgid of the owning process
  __u32 pad;
  __u64 start_boottime_ns; // group leader's start time, BOOTTIME (ADR-0003)
  __u8 saddr[16];
  __u8 daddr[16];
} __attribute__((packed));

// exec-cache key: the process instance identity (design.md Decision 6).
// start_boottime_ns is the exact (unquantised) value — the cache key needs
// exactness so the lookup hits the entry the event context wrote; the
// 10 ms quantisation of the public ProcessInstanceId happens in user space
// (ADR-0003).
struct synsight_process_key {
  __u32 pid; // tgid
  __u64 start_boottime_ns;
};

// exec-cache value: the executable path captured at exec time, plus the exit
// mark for the grace window (design.md Decision 6).
struct synsight_exec_entry {
  __u64 exited_at_ns; // BOOTTIME of the exit observation; 0 = not exited
  __u8 truncated;     // the path was longer than the cap
  char path[SYNSIGHT_EXEC_PATH_CAP];
};

#ifdef __cplusplus
} // extern "C"
#endif

#endif // SYNSIGHT_BPF_H
