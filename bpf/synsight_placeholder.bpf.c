// SPDX-License-Identifier: GPL-2.0-only
// Minimal placeholder BPF program (poc-v1 task 1.1): proves the build
// pipeline end to end — clang-18 -target bpf, bpftool gen skeleton, link into
// libsynsight.a (design.md Decision 7). The real programs arrive with task 4.1
// and replace this file.
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

SEC("tracepoint/syscalls/sys_enter_openat")
int synsight_placeholder_openat(struct trace_event_raw_sys_enter* ctx) {
  // Trivial: observe and discard. Present only to exercise the pipeline.
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
