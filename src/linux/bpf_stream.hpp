// SPDX-License-Identifier: Apache-2.0
#pragma once

// The libbpf stream consumer (design.md Decision 7, task 4.2): a perf buffer
// over the skeleton's event map, pumped on the collector thread (the seam's
// blocking next()), the lost-sample delta (SS-9), and the exec-cache reaping
// with the exit grace window (Decision 6).
//
// The skeleton (loaded and attached by bpf_loader.cpp) is owned here; its
// destruction in the destructor is the detach at session teardown
// (design.md Decision 12's "linux" trace point).

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <vector>

#include <linux/types.h>  // __u32/__u64: the libbpf callback signatures

#include "lost_counter.hpp"
#include "platform_backend.hpp"

struct synsight_skel;          // the generated skeleton (synsight.skel.h)
struct perf_buffer;            // libbpf

namespace synsight::detail {
struct DiagnosticsContext;
}

namespace synsight::linux {

class StreamAttributor;

class BpfStreamSource final : public synsight::detail::StreamSource {
 public:
  // Attaches the perf buffer to the loaded skeleton and takes ownership of
  // it. dropped_total (owned by the backend) accumulates the lost-sample
  // deltas; diagnostics is the monitor's context (non-owning, outlives the
  // source) for the "linux" trace points. Returns nullptr (and destroys the
  // skeleton) when the perf buffer cannot be created.
  static std::unique_ptr<BpfStreamSource> create(
      synsight_skel* skeleton, std::unique_ptr<StreamAttributor> attributor,
      std::atomic<std::uint64_t>* dropped_total,
      const synsight::detail::DiagnosticsContext* diagnostics);

  ~BpfStreamSource() override;

  BpfStreamSource(const BpfStreamSource&) = delete;
  BpfStreamSource& operator=(const BpfStreamSource&) = delete;

  // Blocks until a record is available. Returns false when the source is
  // closed and drained.
  bool next(synsight::detail::BackendRecord& record) override;

  // Idempotent; wakes a blocked next() promptly.
  void close() override;

 private:
  BpfStreamSource(synsight_skel* skeleton, std::unique_ptr<StreamAttributor> attributor,
                  std::atomic<std::uint64_t>* dropped_total,
                  const synsight::detail::DiagnosticsContext* diagnostics);

  // libbpf's callbacks — static members so the C function pointers can reach
  // the private handlers. Both fire from perf_buffer__consume, inside next()
  // on the collector thread.
  static void perf_sample_callback(void* ctx, int cpu, void* data, __u32 size);
  static void perf_lost_callback(void* ctx, int cpu, __u64 count);
  void on_sample(const void* data, std::uint32_t size);
  void on_lost(std::uint64_t count);
  void sweep_lost();       // report the lost-sample deltas of this sweep
  void reap_exec_cache();  // entries past the grace window

  synsight_skel* skeleton_;               // owned; destroy() detaches
  perf_buffer* perf_buffer_{nullptr};
  std::unique_ptr<StreamAttributor> attributor_;
  std::atomic<std::uint64_t>* dropped_total_;  // backend-owned
  const synsight::detail::DiagnosticsContext* diagnostics_{nullptr};

  // All touched only on the collector thread (the sole next() caller).
  std::deque<synsight::detail::BackendRecord> pending_;
  std::unique_ptr<LostCounterSet> lost_set_;  // the PERF_RECORD_LOST deltas
  std::uint64_t last_reap_ns_{0};

  // close() may arrive from any thread.
  std::atomic<bool> closed_{false};
  int eventfd_{-1};
  int epoll_fd_{-1};
};

}  // namespace synsight::linux
