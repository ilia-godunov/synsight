// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Windows 10 ETW stream source (design.md "The pipeline", tasks.md
// 3.1-3.3): the seam's StreamSource over one real-time ETW session. It owns
// the EtwTransport (the session and the collector thread blocked in
// ProcessTrace), the 1 s housekeeping thread (tombstone reaping, periodic and
// resume re-anchoring), the EtwPipeline, and the pending deque that next()
// drains.
//
// Platform-free declarations (the iphlp_transport.hpp pattern): no Windows
// header; the Win32 event handles are void* slots. The definitions live in
// etw_stream_source.cpp, compiled only under CMake WIN32 and wrapped in
// _WIN32 so the TU is empty on Linux (clock_win32.cpp precedent).
//
// Threading contract:
//   * the collector thread runs ProcessTrace and enters the EtwRecordSink
//     callbacks (decode -> pipeline ingest -> push to the pending deque);
//   * the housekeeping thread reads the clock, re-anchors and reaps tombstones;
//   * one mutex serializes EtwPipeline access between the two (EtwPipeline is
//     not internally synchronized);
//   * next() blocks on a condition variable (never a sleep) and drains the
//     deque; close() stops the session so ProcessTrace unblocks, joins both
//     threads, then lets next() drain and return false (the BpfStreamSource
//     contract). The destructor closes and joins if the owner drops the source
//     without stop_stream().

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include "etw_layout_plan.hpp"
#include "etw_pipeline.hpp"
#include "etw_transport.hpp"
#include "platform_backend.hpp"

namespace synsight::detail {
struct DiagnosticsContext;
}

namespace synsight::windows10 {

class EtwStreamSource final : public synsight::detail::StreamSource,
                              public EtwRecordSink {
 public:
  // Takes ownership of a started transport (StartTrace succeeded); the
  // backend enables the providers and seeds the pipeline between set_anchor()
  // and start(). `dropped_total` is backend-owned and accumulates EventsLost
  // deltas and per-event TDH plan-compile failures (`on_decode_failure`);
  // `diagnostics` is the monitor's context (non-owning, outlives the source)
  // for the "windows10" trace points; `qpf` is QueryPerformanceFrequency
  // (counts/s), the same value the anchor uses.
  EtwStreamSource(std::unique_ptr<EtwTransport> transport,
                  std::atomic<std::uint64_t>* dropped_total,
                  const synsight::detail::DiagnosticsContext* diagnostics,
                  std::uint64_t qpf);
  ~EtwStreamSource() override;

  EtwStreamSource(const EtwStreamSource&) = delete;
  EtwStreamSource& operator=(const EtwStreamSource&) = delete;

  // Installs the session-start anchor (design.md Decision 1) into the
  // pipeline — which also sets qpf and fixes the session-start QPC as the
  // seeded entries' lower bound (EtwPipeline::set_anchor) — and records it as
  // the housekeeping re-anchor baseline. Call once before start().
  void set_anchor(std::uint64_t qpc0, std::uint64_t interrupt_time0_ns);

  // Delegates to the transport: EnableTraceEx2 for both providers, with the
  // hollow-session guard on failure (design.md Decision 5). Call between
  // set_anchor() and the seed.
  std::uint32_t enable_providers();

  // The pipeline, for the SystemProcessInformation seed (the backend calls
  // seed_system_processes(pipeline()) between enable_providers() and start()).
  EtwPipeline& pipeline() { return pipeline_; }

  // Opens the trace consumer and spawns the collector and housekeeping
  // threads. Returns false on failure, having already stopped the session and
  // cleaned up (no leaked threads, no hollow session; the cause is traced).
  // Call once, after the pipeline is configured.
  bool start();

  // StreamSource: blocks until a record is available. After close() the
  // remaining records drain first, then returns false.
  bool next(synsight::detail::BackendRecord& record) override;

  // EtwRecordSink: invoked on the collector thread from the ETW callback.
  void on_process_event(const ProcessEvent& event, std::uint64_t qpc) override;
  void on_network_event(const NetworkTaskEvent& event,
                        std::uint64_t qpc) override;
  void on_events_lost(std::uint64_t delta) override;
  void on_decode_failure(const EventLayoutPlanKey& key) override;

  // Stops the session (unblocking ProcessTrace), joins the collector and
  // housekeeping threads, then marks the source closed so next() drains and
  // returns false. Idempotent; also runs from the destructor.
  void close() override;

 private:
  void collector_loop();
  void housekeeping_loop();
  void push_records(std::vector<synsight::detail::BackendRecord>& records);

  std::unique_ptr<EtwTransport> transport_;
  std::atomic<std::uint64_t>* dropped_total_{nullptr};
  const synsight::detail::DiagnosticsContext* diagnostics_{nullptr};
  std::uint64_t qpf_{0};
  // Keys that have already been traced by on_decode_failure: touched only on
  // the collector thread (the same thread as the other sink callbacks), so no
  // mutex guards it.
  std::set<EventLayoutPlanKey> seen_decode_failures_;

  EtwPipeline pipeline_;
  // Serializes EtwPipeline access between the collector callback thread and
  // the housekeeping thread (EtwPipeline is not internally synchronized).
  std::mutex pipeline_mutex_;

  std::deque<synsight::detail::BackendRecord> pending_;
  std::mutex pending_mutex_;
  std::condition_variable pending_cv_;
  bool closed_{false};  // guarded by pending_mutex_

  // close() is serialized; close_done_ is guarded by close_mutex_.
  std::mutex close_mutex_;
  bool close_done_{false};

  std::thread collector_thread_;
  std::thread housekeeping_thread_;

  // The housekeeping thread's re-anchor baseline (set by set_anchor() before
  // start(), then owned by the housekeeping thread).
  std::uint64_t anchor_qpc_{0};
  std::uint64_t anchor_interrupt_time_ns_{0};
  bool anchor_valid_{false};

  // Win32 event handles, stored as void* (HANDLE): auto-reset events that
  // wake the housekeeping thread on close() and on the resume notification.
  void* stop_event_{nullptr};
  void* resume_event_{nullptr};
  std::atomic<bool> session_closing_{false};
};

}  // namespace synsight::windows10
