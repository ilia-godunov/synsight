// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "address_classifier.hpp"
#include "bounded_event_queue.hpp"
#include "diagnostics_ring.hpp"
#include "diagnostics_trace.hpp"
#include "dispatcher.hpp"
#include "platform_backend.hpp"
#include "sync_merge.hpp"
#include "synsight/monitor.hpp"
#include "tracker.hpp"
#include "udp_expiry_timer.hpp"

namespace synsight::detail {

// The monitor session behind the public Monitor: three threads per session —
// collector (backend event pump), dispatcher (queue → user callbacks), timer
// (UDP expiry) — all owned by this object's lifecycle and covered by the stop
// contract (ADR-0004, design.md Decision 3).
//
// The public Monitor class has no private state (the slice-1 header is
// frozen), so each Monitor instance is paired with its MonitorImpl through a
// process-wide registry in monitor.cpp; the impl outlives in-flight calls
// through shared ownership.
class MonitorImpl {
 public:
  MonitorImpl(MonitorConfig config, std::unique_ptr<PlatformBackend> backend);
  ~MonitorImpl();

  MonitorImpl(const MonitorImpl&) = delete;
  MonitorImpl& operator=(const MonitorImpl&) = delete;

  // Starts the stream only (design.md Decision 2).
  ErrorCode start();

  // Starts the stream with the initial-synchronisation handshake (SS-6,
  // design.md Decision 5): attach → walk → stage in a grow-only buffer →
  // state-based suppression → gate open. Returns the snapshot synchronously.
  ErrorCode start_sync(Snapshot& snapshot);

  // Snapshot enumeration: consults only the backend, never session state, so
  // it is valid at any point in the lifecycle (ADR-0010).
  ErrorCode take_snapshot(Snapshot& snapshot);

  // Always asynchronous; idempotent; safe from any thread, including the
  // dispatcher thread (ADR-0004).
  void request_stop() noexcept;

  // True while a session is started and has not finished stopping.
  [[nodiscard]] bool is_running() const noexcept;

  // Synchronous helpers (ADR-0004). InvalidContext means only "called from
  // the dispatcher thread". stop() waits without bound.
  ErrorCode stop(std::chrono::milliseconds timeout);
  ErrorCode stop();

  // Monotonic counters (ADR-0006, SS-8, SS-9). Totals are folded from the
  // per-session components at reap, so they never decrease across sessions.
  [[nodiscard]] Stats stats() const noexcept;

  // The bounded diagnostics tail (ADR-0015, design.md Decision 12): a
  // chronological snapshot, empty when diagnostics are disabled. Safe from
  // any thread.
  [[nodiscard]] std::vector<DiagnosticsRecord> diagnostics() const;

 private:
  enum class State : std::uint8_t {
    Idle,      // no session; nothing to join
    Starting,  // attach in progress (or the sync walk)
    Running,   // streaming
    Stopping,  // stop requested; threads winding down
    Stopped,   // all three threads finished; awaiting reap
    Reaping,   // the reap (joins + fold + reset) is in progress outside mutex_
  };

  // Session bookkeeping -------------------------------------------------------

  bool begin_session();
  void create_session_objects();
  void spawn_collector();
  void spawn_dispatcher_and_timer();
  void abort_session_start();
  void abort_sync_walk();
  void reap_if_stopped();
  // Joins the three session threads (each join traced), folds the per-session
  // counters into the monotonic totals, and drops the session objects. Runs
  // without mutex_ held — the join trace points must not invoke the sink
  // under the monitor mutex (design.md Decision 12) — and only the thread
  // that claimed the session by flipping Stopped → Reaping may run it.
  void reap_finished_session();
  void join_session_threads();
  void reset_session_objects();
  void on_thread_finished();
  bool on_dispatcher_thread() const;

  // Collector -----------------------------------------------------------------

  void collector_run();
  void classify_record(BackendRecord& record);
  // from_walk: the record was read while the initial-synchronisation walk was
  // still in progress (the phase is stamped before the read), so it must pass
  // the suppression pass even if it is routed after the merge (SS-6).
  void route_event(NetworkEvent event, bool from_walk);

  MonitorConfig config_;
  // The diagnostics tail (design.md Decision 12): allocated once when
  // enabled, persistent across sessions — it is the crash artifact, so a
  // reap never touches it. Declared before backend_ so the context pointer
  // handed to the backend outlives it.
  std::unique_ptr<DiagnosticsRing> diagnostics_ring_;
  DiagnosticsContext trace_context_;
  std::unique_ptr<PlatformBackend> backend_;
  AddressClassifier classifier_;

  mutable std::mutex mutex_;
  std::condition_variable state_cv_;
  State state_{State::Idle};
  std::thread::id dispatcher_thread_id_;
  std::atomic<int> threads_remaining_{0};

  // Per-session objects (recreated on each start; reset at reap).
  std::unique_ptr<StreamSource> source_;
  std::unique_ptr<BoundedEventQueue> queue_;
  std::unique_ptr<Tracker> tracker_;
  std::unique_ptr<Dispatcher> dispatcher_;
  std::unique_ptr<UdpExpiryTimer> timer_;
  std::thread collector_;

  // Initial-synchronisation staging (design.md Decision 5): the grow-only
  // buffer the collector fills while the delivery gate is closed.
  std::mutex staging_mutex_;
  std::condition_variable staging_cv_;
  bool gate_open_{false};
  bool merge_complete_{false};
  std::vector<NetworkEvent> staged_;
  // True once the walk has finished (set with the gate open, before any
  // record can route through it). The collector stamps each record with the
  // value observed before reading it.
  std::atomic<bool> walk_done_{false};
  // The snapshot-derived suppression index of the current sync handshake
  // (null outside start_sync sessions): late walk-window records consult it.
  std::unique_ptr<SyncIndex> sync_index_;

  // Monotonic totals folded at reap (ADR-0006).
  std::atomic<std::uint64_t> dropped_internal_total_{0};
  std::atomic<std::uint64_t> callback_exception_total_{0};
  std::array<std::atomic<std::uint64_t>, 5> delivered_total_{};
};

}  // namespace synsight::detail
