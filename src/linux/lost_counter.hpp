// SPDX-License-Identifier: Apache-2.0
#pragma once

// The perf-buffer lost-sample accounting (SS-9, design.md Decisions 3/7).
//
// The kernel's PERF_RECORD_LOST records — consumed through libbpf's lost_cb
// — each carry the number of samples dropped since the previous such record:
// perf_output_begin swaps the ring buffer's lost counter to zero when it
// writes one, so a record is a fresh delta, never a cumulative total.
// Reporting the absolute would count one dropped event on every record.
//
// Note on the mechanism: this support target (kernel 6.8.0-155-generic,
// pinned in bpf/vmlinux.h) has NO lost member in perf_event_mmap_page — the
// BTF dump shows __u8 __reserved[928] where later kernels grew the field, and
// the installed UAPI header agrees — so the page is not a source of the
// counter here. The LOST records are the exposed mechanism on the whole
// declared support range (6.1+), and the same one libbpf's lost_cb feeds.
//
// Single-threaded by design: only the collector sweeps (the callback fires
// from perf_buffer__consume inside next()). The lifetime total is forwarded
// into a backend-owned atomic by the caller (BpfStreamSource), which is what
// stats() reads from any thread.

#include <cstdint>

namespace synsight::linux {

class LostCounterSet {
 public:
  // Records one kernel-reported delta (one PERF_RECORD_LOST record). Each
  // record carries a fresh delta, so each lost event is added exactly once —
  // the SS-9 "counted exactly once, never twice" property holds by
  // construction.
  void record(std::uint64_t lost_delta) {
    pending_ += lost_delta;
    total_ += lost_delta;
  }

  // The events lost since the previous take_pending(): what the backend adds
  // to dropped_os_buffer for this sweep. Idempotent: a sweep with no records
  // takes zero.
  std::uint64_t take_pending() {
    const std::uint64_t delta = pending_;
    pending_ = 0;
    return delta;
  }

  // Lifetime total of lost samples reported to this set.
  std::uint64_t total() const { return total_; }

 private:
  std::uint64_t pending_{0};
  std::uint64_t total_{0};
};

}  // namespace synsight::linux
