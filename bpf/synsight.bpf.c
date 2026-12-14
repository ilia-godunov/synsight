// SPDX-License-Identifier: GPL-2.0-only
// The stream programs (poc-v1 task 4.1, design.md Decisions 6/7, ADR-0013):
//
// - sock:inet_sock_set_state tracepoint -> the TCP lifecycle: an outbound
//   attempt, establishment at ESTABLISHED, and close at the first teardown
//   transition. The tcp_outbound map marks sockets observed in SYN_SENT
//   (the only state connect() produces), so inbound connections
//   (SYN_RECV -> ESTABLISHED, never marked) are outside the capability's
//   scope (tcp-events spec, Decision 7's outbound filter). The attempt
//   event is deferred to the first later transition of the marked socket:
//   the kernel stores SYN_SENT before the local port is assigned
//   (inet_hash_connect runs after the state store on the support range),
//   so at SYN_SENT the event would carry sport == 0 and lack its local
//   endpoint; by ESTABLISHED (or the teardown of a failed attempt) the
//   port exists. The mark keeps the attempt timestamp, and the delivered
//   order is attempt -> its successor. Closing states are FIN_WAIT1 /
//   CLOSING / CLOSE_WAIT / LAST_ACK / TCP_CLOSE: the graceful close path
//   (FIN_WAIT1 -> FIN_WAIT2 -> TIME_WAIT -> freed) never reaches TCP_CLOSE,
//   so TCP_CLOSE alone would miss the spec's "opens a connection and
//   later closes it" scenario. The mark is deleted on the first close, so
//   one connection yields one close event.
// - fentry on udp_sendmsg (kprobe fallback by symbol) -> one event per
//   datagram on a connected socket; flows are aggregated in user space
//   (Decision 8). Only sends fire it: outbound by construction. v6 sends
//   reach udp_sendmsg through udpv6_sendmsg on every kernel of the support
//   range, so the one attach point covers both families without
//   double-counting.
// - sched:sched_process_exec / sched:sched_process_exit tracepoints -> the
//   exec-cache: the path captured at exec, entries marked on exit and reaped
//   in user space after a grace window (Decision 6).
//
// Every event carries (pid, start_boottime) of the owning process from
// bpf_get_current_task_btf (ADR-0002, ADR-0003): the identity is
// self-contained in the event, and keying the exec cache by it is what makes
// PID reuse harmless (Decision 6).
#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "synsight_bpf.h"

char LICENSE[] SEC("license") = "GPL";

// The shared perf buffer (Decision 7: perf buffer, not ring buffer — its
// lost-sample counter is the dropped_os_buffer source, SS-9).
struct {
  __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
  __uint(key_size, sizeof(__u32));
  __uint(value_size, sizeof(__u32));
  __uint(max_entries, 64); // enough for any CPU count on the support target
} events SEC(".maps");

// Sockets observed passing through SYN_SENT (keyed by struct sock*): the
// outbound filter. pending marks an attempt whose event is deferred until
// the next transition carries the assigned local port (see the file
// header); attempt_ts is the BOOTTIME captured at SYN_SENT. The entry
// lives until the first close transition.
struct tcp_mark {
  __u8 pending;
  __u64 attempt_ts;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1 << 16);
  __uint(key_size, sizeof(__u64));
  __uint(value_size, sizeof(struct tcp_mark));
} tcp_outbound SEC(".maps");

// The per-process exec cache (Decision 6): keyed by ProcessInstanceId,
// written at exec, marked at exit, reaped in user space after the grace
// window.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1 << 14);
  __uint(key_size, sizeof(struct synsight_process_key));
  __uint(value_size, sizeof(struct synsight_exec_entry));
} exec_cache SEC(".maps");

// The process instance identity: (tgid, group leader's start time). The
// group leader's start_boottime (not the current task's) is what makes every
// thread of one process carry one identifier — task->start_boottime is set
// per thread at fork. start_boottime is the BOOTTIME-domain value (ADR-0003);
// real_start_time is the MONOTONIC fallback for kernels that predate it
// (ADR-0013: optional fields are probed, not assumed).
static __always_inline int
synsight_process_identity(struct task_struct *task, __u32 *tgid,
                          __u64 *start_boottime) {
  struct task_struct *leader = NULL;
  __u64 start = 0;
  __u32 pid = 0;

  if (bpf_core_read(&leader, sizeof(leader), &task->group_leader))
    return -1;
  if (bpf_core_field_exists(struct task_struct, start_boottime)) {
    if (bpf_core_read(&start, sizeof(start), &leader->start_boottime))
      return -1;
  } else {
    if (bpf_core_read(&start, sizeof(start), &leader->start_time))
      return -1;
  }
  if (bpf_core_read(&pid, sizeof(pid), &task->tgid))
    return -1;
  *tgid = pid;
  *start_boottime = start;
  return 0;
}

// Common identity + timestamp fill. On failure the fields stay zero: the
// record is delivered, and the attribution path marks it incomplete
// (SS-2's rule on the stream path, Decision 6). The locals keep packed
// members from being addressed directly.
static __always_inline void
synsight_fill_identity(struct synsight_event *ev) {
  struct task_struct *task = bpf_get_current_task_btf();
  __u32 pid = 0;
  __u64 start_boottime = 0;

  ev->ts_ns = bpf_ktime_get_boot_ns();
  if (task == NULL ||
      synsight_process_identity(task, &pid, &start_boottime) != 0) {
    pid = 0;
    start_boottime = 0;
  }
  ev->pid = pid;
  ev->start_boottime_ns = start_boottime;
}

static __always_inline void
synsight_emit(void *ctx, struct synsight_event *ev) {
  bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, ev, sizeof(*ev));
}

// --- TCP lifecycle ------------------------------------------------------------

SEC("tracepoint/sock/inet_sock_set_state")
int tcp_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
  struct synsight_event ev = {};
  struct tcp_mark *mark = NULL;
  // The map helpers take the key as a pointer to a stack or map-value
  // buffer, never a pointer into ctx memory — the verifier rejects
  // "&ctx->skaddr" as "type=ctx expected=fp, ...". Copy the socket pointer
  // into a stack key first.
  __u64 skaddr = (__u64)ctx->skaddr;

  switch (ctx->newstate) {
  case TCP_SYN_SENT: {
    // The state only connect() produces; marks the socket outbound. The
    // attempt event is deliberately NOT emitted here: the kernel stores
    // SYN_SENT before the local port is assigned (inet_hash_connect runs
    // after the state store), so ctx->sport is still zero and the event
    // would lack its local endpoint (tcp-events spec). The mark records
    // the attempt timestamp; the first later transition of this socket —
    // by then the port exists — emits the attempt. A repeated attempt
    // (connect retry on the same socket) re-marks — the core tracker
    // drops the duplicate attempt.
    struct tcp_mark m = {};
    m.pending = 1;
    m.attempt_ts = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&tcp_outbound, &skaddr, &m, BPF_ANY);
    return 0;
  }
  case TCP_ESTABLISHED:
    mark = bpf_map_lookup_elem(&tcp_outbound, &skaddr);
    if (mark == NULL)
      return 0; // inbound (SYN_RECV -> ESTABLISHED): outside the scope
    ev.kind = SYNSIGHT_EV_TCP_ESTABLISHED;
    break;
  case TCP_FIN_WAIT1:
  case TCP_CLOSING:
  case TCP_CLOSE_WAIT:
  case TCP_LAST_ACK:
  case TCP_CLOSE:
    // The first teardown transition is the close. Deleting the mark makes
    // one connection yield exactly one close event; the graceful path's
    // later transitions (FIN_WAIT2, TIME_WAIT) are internal TCP mechanics,
    // not additional closes. A direct SYN_SENT -> teardown is the failed
    // attempt: the pending attempt goes out here, so the spec's
    // "attempt reported, no establishment follows" holds.
    mark = bpf_map_lookup_elem(&tcp_outbound, &skaddr);
    bpf_map_delete_elem(&tcp_outbound, &skaddr);
    if (mark == NULL)
      return 0; // never outbound-marked (inbound or pre-existing)
    ev.kind = SYNSIGHT_EV_TCP_CLOSE;
    break;
  default:
    return 0;
  }

  // The tracepoint carries sport/dport in host byte order and the address
  // bytes in network order (the canonical form the snapshot also uses). The
  // entered state distinguishes how the close happened (FIN_WAIT1 vs
  // TCP_CLOSE) in the projected record.
  ev.family = ctx->family;
  ev.tcp_state = ctx->newstate;
  ev.sport = ctx->sport;
  ev.dport = ctx->dport;
  if (ctx->family == SYNSIGHT_FAMILY_INET) {
    __builtin_memcpy(ev.saddr, ctx->saddr, 4);
    __builtin_memcpy(ev.daddr, ctx->daddr, 4);
  } else {
    // The 16-byte ctx copies lower to byte loads through a ctx register
    // with a non-zero offset, which the verifier rejects ("dereference of
    // modified ctx ptr"). Read them into stack locals with
    // bpf_probe_read_kernel — a helper call accepts a ctx-derived source
    // pointer, and sched_exec below uses the same approach — then copy
    // stack-to-stack. On read failure the locals stay zeroed: the fields
    // degrade to zero, never a wrong value.
    __u64 saddr_v6[2] = {};
    __u64 daddr_v6[2] = {};
    bpf_probe_read_kernel(saddr_v6, sizeof(saddr_v6), ctx->saddr_v6);
    bpf_probe_read_kernel(daddr_v6, sizeof(daddr_v6), ctx->daddr_v6);
    __builtin_memcpy(ev.saddr, saddr_v6, 16);
    __builtin_memcpy(ev.daddr, daddr_v6, 16);
  }
  synsight_fill_identity(&ev);

  // A deferred attempt goes out first, carrying the timestamp captured at
  // SYN_SENT and the SYN_SENT state (the tuple is the one the successor
  // transition now carries — the port exists by then), so the delivered
  // order is always attempt -> its successor.
  if (mark->pending) {
    struct synsight_event attempt = ev;
    attempt.kind = SYNSIGHT_EV_TCP_ATTEMPT;
    attempt.tcp_state = TCP_SYN_SENT;
    attempt.ts_ns = mark->attempt_ts;
    synsight_emit(ctx, &attempt);
    mark->pending = 0;
  }
  synsight_emit(ctx, &ev);
  return 0;
}

// --- UDP sends ----------------------------------------------------------------

static __always_inline int
synsight_daddr_is_zero(const struct synsight_event *ev) {
  const int width = ev->family == SYNSIGHT_FAMILY_INET ? 4 : 16;
  for (int i = 0; i < width; ++i) {
    if (ev->daddr[i] != 0)
      return 0;
  }
  return 1;
}

// Reads the four-tuple from the socket. skc_num is the local port in host
// byte order; skc_dport is the remote port in network byte order.
static __always_inline void
synsight_udp_fill(struct synsight_event *ev, struct sock *sk) {
  __u16 family = 0;
  __u16 sport = 0;
  __u16 dport = 0;
  __u32 addr[4] = {};

  bpf_core_read(&family, sizeof(family), &sk->__sk_common.skc_family);
  if (family != SYNSIGHT_FAMILY_INET && family != SYNSIGHT_FAMILY_INET6)
    return; // not an Internet socket we model
  bpf_core_read(&sport, sizeof(sport), &sk->__sk_common.skc_num);
  bpf_core_read(&dport, sizeof(dport), &sk->__sk_common.skc_dport);
  dport = bpf_ntohs(dport);
  if (family == SYNSIGHT_FAMILY_INET) {
    bpf_core_read(&addr[0], 4, &sk->__sk_common.skc_rcv_saddr);
    bpf_core_read(&addr[1], 4, &sk->__sk_common.skc_daddr);
  } else {
    bpf_core_read(&addr[0], 16, &sk->__sk_common.skc_v6_rcv_saddr);
    bpf_core_read(&addr[2], 16, &sk->__sk_common.skc_v6_daddr);
  }

  ev->family = family;
  ev->sport = sport;
  ev->dport = dport;
  if (family == SYNSIGHT_FAMILY_INET) {
    __builtin_memcpy(ev->saddr, &addr[0], 4);
    __builtin_memcpy(ev->daddr, &addr[1], 4);
  } else {
    __builtin_memcpy(ev->saddr, &addr[0], 16);
    __builtin_memcpy(ev->daddr, &addr[2], 16);
  }
}

static __always_inline int
synsight_udp_common(void *ctx, struct synsight_event *ev) {
  if (ev->dport == 0 && synsight_daddr_is_zero(ev))
    return 0; // unconnected socket: no remote endpoint (Decision 4's selection)
  synsight_fill_identity(ev);
  synsight_emit(ctx, ev);
  return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(udp_sendmsg_fentry, struct sock *sk, struct msghdr *msg, size_t len) {
  struct synsight_event ev = {};
  ev.kind = SYNSIGHT_EV_UDP_DATAGRAM;
  synsight_udp_fill(&ev, sk);
  return synsight_udp_common(ctx, &ev);
}

// The kprobe-by-symbol fallback (ADR-0013's graded attach).
SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(udp_sendmsg_kprobe, struct sock *sk, struct msghdr *msg, size_t len) {
  struct synsight_event ev = {};
  ev.kind = SYNSIGHT_EV_UDP_DATAGRAM;
  synsight_udp_fill(&ev, sk);
  return synsight_udp_common(ctx, &ev);
}

// --- Attribution cache ---------------------------------------------------------

// The exec entry is larger than the BPF stack budget (512 bytes), so it is
// staged in a per-CPU array (pre-allocated and zeroed by the kernel) and
// copied into the hash map from there — no large stack variable.
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __uint(key_size, sizeof(__u32));
  __uint(value_size, sizeof(struct synsight_exec_entry));
} exec_scratch SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int sched_exec(struct trace_event_raw_sched_process_exec *ctx) {
  struct task_struct *task = bpf_get_current_task_btf();
  struct synsight_process_key key = {};
  struct synsight_exec_entry *entry;
  const __u32 zero = 0;
  const __u32 data_loc = ctx->__data_loc_filename;
  // __data_loc: the low 16 bits are the string's byte offset within the
  // tracepoint record, the high 16 bits its length (the kernel's
  // __get_dynamic_array / __get_dynamic_array_len convention).
  const __u32 offset = data_loc & 0xffff;
  const __u32 length = data_loc >> 16;

  if (task == NULL ||
      synsight_process_identity(task, &key.pid, &key.start_boottime_ns) != 0)
    return 0;
  entry = bpf_map_lookup_elem(&exec_scratch, &zero);
  if (entry == NULL)
    return 0;
  // Reset the slot: it may hold the previous exec's leftovers (the path is
  // NUL-terminated by the copy below, so only the two flags matter).
  entry->exited_at_ns = 0;
  entry->truncated = 0;

  // The filename lives in the tracepoint record itself at the __data_loc
  // offset. The bounded copy caps the entry; a longer path degrades to the
  // PartialMetadata mark in user space, never a wrong value.
  if (length >= SYNSIGHT_EXEC_PATH_CAP)
    entry->truncated = 1;
  bpf_probe_read_kernel_str(entry->path, sizeof(entry->path),
                            (char *)ctx + offset);
  bpf_map_update_elem(&exec_cache, &key, entry, BPF_ANY);
  return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int sched_exit(struct trace_event_raw_sched_process_template *ctx) {
  struct task_struct *task = bpf_get_current_task_btf();
  struct synsight_process_key key = {};
  struct synsight_exec_entry *entry;

  if (task == NULL ||
      synsight_process_identity(task, &key.pid, &key.start_boottime_ns) != 0)
    return 0;
  entry = bpf_map_lookup_elem(&exec_cache, &key);
  if (entry == NULL)
    return 0; // no exec observed: nothing to mark
  // The mark starts the grace window: in-flight events of the just-exited
  // process still resolve their path; user space reaps the entry afterwards
  // (Decision 6).
  entry->exited_at_ns = bpf_ktime_get_boot_ns();
  return 0;
}
