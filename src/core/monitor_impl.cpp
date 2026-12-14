// SPDX-License-Identifier: Apache-2.0
#include "monitor_impl.hpp"

#include <cassert>
#include <utility>
#include <variant>

#include "sync_merge.hpp"

namespace synsight::detail {

namespace {

// Collector, dispatcher, timer — the three session threads of design.md
// Decision 3, all covered by the stop contract (ADR-0004).
constexpr int threads_per_session = 3;

// The boundary result's name, for the lifecycle outcome records
// (design.md Decision 12: the outcome carries the code as a readable string).
const char* error_code_name(ErrorCode code) {
  switch (code) {
    case ErrorCode::Ok:
      return "Ok";
    case ErrorCode::InvalidContext:
      return "InvalidContext";
    case ErrorCode::Timeout:
      return "Timeout";
    case ErrorCode::BtfNotAvailable:
      return "BtfNotAvailable";
    case ErrorCode::InsufficientPrivileges:
      return "InsufficientPrivileges";
    case ErrorCode::PartialCapability:
      return "PartialCapability";
  }
  return "unknown";
}

}  // namespace

MonitorImpl::MonitorImpl(MonitorConfig config, std::unique_ptr<PlatformBackend> backend)
    : config_(std::move(config)), backend_(std::move(backend)),
      classifier_(config_.classification_rules) {
  // The three levers (design.md Decision 12): the config fields are captured
  // by value here, so the runtime gate is one branch on the cached bool. The
  // ring is allocated once, when enabled, and survives every session.
  trace_context_.enabled = config_.diagnostics_enabled;
  trace_context_.min_level = config_.min_level;
  trace_context_.sink = config_.diagnostics_sink;
  if (trace_context_.enabled) {
    diagnostics_ring_ = std::make_unique<DiagnosticsRing>(default_diagnostics_ring_capacity);
    trace_context_.ring = diagnostics_ring_.get();
  }
  // The "linux" module reaches the same ring and sink through the seam.
  backend_->set_diagnostics_context(&trace_context_);
}

MonitorImpl::~MonitorImpl() {
  // Destroying from inside a callback violates the documented precondition
  // (ADR-0004); debug builds trace the failure (error) and then assert.
  SYNSIGHT_DEBUG_ASSERT(&trace_context_, !on_dispatcher_thread(),
                        "destroying a monitor from inside a callback violates the "
                        "documented precondition");
  request_stop();
  join_session_threads();
}

// --- Session bookkeeping -----------------------------------------------------

bool MonitorImpl::begin_session() {
  std::unique_lock<std::mutex> lock(mutex_);
  for (;;) {
    switch (state_) {
      case State::Idle:
        state_ = State::Starting;
        return true;
      case State::Stopped: {
        // A finished session that was never reaped (nobody called stop()):
        // claim it (Stopped → Reaping) and reap outside the lock, because
        // the join trace points must not invoke the sink under mutex_
        // (design.md Decision 12).
        state_ = State::Reaping;
        lock.unlock();
        reap_finished_session();
        lock.lock();
        state_ = State::Starting;
        return true;
      }
      case State::Reaping:
        // Another thread is mid-reap (stop() on a concurrent thread); wait
        // for it to reach Idle, then take the normal path.
        state_cv_.wait(lock, [&] { return state_ != State::Reaping; });
        continue;
      default:
        // start() while a session is starting, running or stopping is outside
        // the documented API; debug builds catch the misuse.
        SYNSIGHT_DEBUG_ASSERT(&trace_context_, false,
                              "start() while a session is active or stopping");
        return false;
    }
  }
}

void MonitorImpl::create_session_objects() {
  threads_remaining_.store(threads_per_session, std::memory_order_relaxed);
  queue_ = std::make_unique<BoundedEventQueue>(config_.queue_capacity, &trace_context_);
  tracker_ = std::make_unique<Tracker>(config_.udp_idle_timeout);
  dispatcher_ = std::make_unique<Dispatcher>(*queue_, config_.event_callback,
                                             [this] { on_thread_finished(); });
  timer_ = std::make_unique<UdpExpiryTimer>(*tracker_, *queue_, UdpExpiryTimer::ClockNow{},
                                            [this] { on_thread_finished(); });
  gate_open_ = false;
  merge_complete_ = false;
  staged_.clear();
  walk_done_.store(false, std::memory_order_relaxed);
  sync_index_.reset();
}

void MonitorImpl::spawn_collector() {
  collector_ = std::thread([this] {
    collector_run();
    on_thread_finished();
  });
}

void MonitorImpl::spawn_dispatcher_and_timer() {
  dispatcher_->start();
  dispatcher_thread_id_ = dispatcher_->thread_id();
  timer_->start();
}

void MonitorImpl::abort_session_start() {
  // Attach failed: no threads were spawned.
  std::lock_guard<std::mutex> lock(mutex_);
  reset_session_objects();
  state_ = State::Idle;
}

void MonitorImpl::abort_sync_walk() {
  // The walk failed: unblock the collector, join it, discard the staged
  // events (no session opened — nothing was delivered), and return to Idle.
  {
    std::lock_guard<std::mutex> lock(mutex_);
    backend_->stop_stream();
  }
  // Outside the lock: the collector may touch mutex_. Only the collector was
  // started (the dispatcher and timer spawn after the walk), so this joins
  // just it.
  join_session_threads();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    reset_session_objects();
    state_ = State::Idle;
  }
}

void MonitorImpl::reap_if_stopped() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::Stopped) {
      return;
    }
    // Claim the reap: only this thread may touch the session objects from
    // here on, and a concurrent begin_session() waits on the Reaping state.
    state_ = State::Reaping;
  }
  reap_finished_session();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    state_ = State::Idle;
  }
  state_cv_.notify_all();
}

void MonitorImpl::reap_finished_session() {
  // All three threads have finished (on_thread_finished flipped the state
  // under the lock before the claim), so the joins return immediately. Runs
  // without mutex_ held: the join trace points must not invoke the sink
  // under the monitor mutex (design.md Decision 12).
  join_session_threads();
  if (queue_) {
    dropped_internal_total_.fetch_add(queue_->dropped(), std::memory_order_relaxed);
  }
  if (dispatcher_) {
    callback_exception_total_.fetch_add(dispatcher_->callback_exceptions(),
                                        std::memory_order_relaxed);
    for (std::size_t i = 0; i < delivered_total_.size(); ++i) {
      delivered_total_[i].fetch_add(dispatcher_->delivered(i), std::memory_order_relaxed);
    }
  }
  reset_session_objects();
}

void MonitorImpl::join_session_threads() {
  // One record per actually-started thread; the joinable guards keep a
  // never-started thread (abort_sync_walk joins only the collector) from
  // producing a lying "joined" record.
  if (collector_.joinable()) {
    collector_.join();
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                   "MonitorImpl::join_session_threads", "collector thread joined");
  }
  if (dispatcher_ && dispatcher_->joinable()) {
    dispatcher_->join();
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                   "MonitorImpl::join_session_threads", "dispatcher thread joined");
  }
  if (timer_ && timer_->joinable()) {
    timer_->join();
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                   "MonitorImpl::join_session_threads", "timer thread joined");
  }
}

void MonitorImpl::reset_session_objects() {
  collector_ = std::thread{};
  source_.reset();
  queue_.reset();
  tracker_.reset();
  dispatcher_.reset();
  timer_.reset();
  staged_.clear();
  sync_index_.reset();
  dispatcher_thread_id_ = std::thread::id{};
}

void MonitorImpl::on_thread_finished() {
  // The last finishing thread flips the state to Stopped; stop() waits on it.
  if (threads_remaining_.fetch_sub(1, std::memory_order_acq_rel) == 1) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      state_ = State::Stopped;
    }
    state_cv_.notify_all();
  }
}

bool MonitorImpl::on_dispatcher_thread() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return dispatcher_thread_id_ != std::thread::id{} &&
         std::this_thread::get_id() == dispatcher_thread_id_;
}

// --- Collector ---------------------------------------------------------------

void MonitorImpl::collector_run() {
  StreamSource* source = source_.get();
  for (;;) {
    // Stamp the walk phase before reading: a record read while the walk was
    // in progress must pass the suppression pass even when it is routed after
    // the merge — the collector may still be holding it when the walk returns
    // (SS-6: no duplicates at the boundary).
    const bool from_walk = !walk_done_.load(std::memory_order_acquire);
    BackendRecord record;
    if (!source->next(record)) {
      break;  // stream ended (or stop was requested)
    }
    classify_record(record);
    const bool is_udp = std::holds_alternative<UdpDatagram>(record);
    std::optional<NetworkEvent> event = tracker_->on_record(record);
    if (is_udp) {
      timer_->notify();  // deadlines may have moved
    }
    if (event) {
      route_event(std::move(*event), from_walk);
    }
  }
  // Wind the session down: stop the timer (no flush) and close the queue so
  // the dispatcher drains what was already enqueued.
  timer_->request_stop();
  queue_->close();
}

void MonitorImpl::classify_record(BackendRecord& record) {
  std::visit(
      [this](auto& item) {
        item.connection.is_external = classifier_.is_external(item.connection.remote.address);
      },
      record);
}

void MonitorImpl::route_event(NetworkEvent event, bool from_walk) {
  std::unique_lock<std::mutex> lock(staging_mutex_);
  if (!gate_open_) {
    // The delivery gate is closed: stage in the grow-only sync buffer
    // (design.md Decision 5). It is bounded by (walk duration × event rate)
    // and torn down at gate-open.
    staged_.push_back(std::move(event));
    return;
  }
  if (from_walk && sync_index_) {
    // A record read while the walk was in progress, routed after the merge
    // (the collector was still holding it when the walk returned). It must
    // pass the same state-based suppression pass as the staged batch — a
    // suppressed event is a duplicate the snapshot already reflects — and it
    // must land after the sorted survivors, so it waits for the merge to
    // complete before entering the queue (SS-6).
    staging_cv_.wait(lock, [this] { return merge_complete_; });
    if (!sync_index_->is_suppressed(event)) {
      queue_->try_push(std::move(event));  // dropped and counted (SS-9)
    }
    return;
  }
  queue_->try_push(std::move(event));  // drops counted by the queue (SS-9)
}

// --- Session API -------------------------------------------------------------

ErrorCode MonitorImpl::start() {
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start",
                 "start begin");
  if (!begin_session()) {
    return ErrorCode::Ok;  // misuse caught by the assert in debug builds
  }
  create_session_objects();

  std::unique_ptr<StreamSource> source;
  ErrorCode code = backend_->start_stream(source);
  if (code != ErrorCode::Ok && code != ErrorCode::PartialCapability) {
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start",
                   std::string("start outcome: ") + error_code_name(code));
    abort_session_start();
    return code;
  }
  source_ = std::move(source);

  {
    // gate_open_ is owned by staging_mutex_ (see route_event); the collector
    // is spawned after the gate is open, so plain start() never stages.
    std::lock_guard<std::mutex> gate_lock(staging_mutex_);
    walk_done_.store(true, std::memory_order_release);
    gate_open_ = true;
  }
  // Thread-start records (design.md Decision 12). The traces fire outside the
  // locked block so the sink is never invoked under mutex_.
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_collector", "starting collector thread");
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_dispatcher_and_timer", "starting dispatcher thread");
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_dispatcher_and_timer", "starting timer thread");
  {
    std::lock_guard<std::mutex> lock(mutex_);
    spawn_collector();
    spawn_dispatcher_and_timer();
    if (state_ == State::Starting) {
      state_ = State::Running;
    }
  }
  // PartialCapability means the session runs, degraded (ADR-0013): the code
  // is the outcome, the source is live, and the caller decides.
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start",
                 std::string("start outcome: ") + error_code_name(code));
  return code;
}

ErrorCode MonitorImpl::start_sync(Snapshot& snapshot) {
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start_sync",
                 "start_sync begin");
  if (!begin_session()) {
    return ErrorCode::Ok;
  }
  create_session_objects();

  // Phase 1: register buffers, then attach (design.md Decision 5) — the
  // stream starts before the walk, so no transition can be lost between
  // attach and staging.
  std::unique_ptr<StreamSource> source;
  ErrorCode code = backend_->start_stream(source);
  if (code != ErrorCode::Ok && code != ErrorCode::PartialCapability) {
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start_sync",
                   std::string("start_sync outcome: ") + error_code_name(code));
    abort_session_start();
    return code;
  }
  source_ = std::move(source);

  // Phase 2: walk. Stream events arriving during the walk are staged by the
  // collector; the delivery gate stays closed. The walk's outcome is
  // reported in its own variable: `code` still carries the stream's grade
  // (PartialCapability must reach the caller, ADR-0013).
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_collector", "starting collector thread");
  spawn_collector();
  const ErrorCode walk_code = backend_->take_snapshot(snapshot);
  if (walk_code != ErrorCode::Ok) {
    SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start_sync",
                   std::string("start_sync outcome: ") + error_code_name(walk_code));
    abort_sync_walk();
    return walk_code;
  }
  for (ConnectionInfo& record : snapshot) {
    record.is_external = classifier_.is_external(record.remote.address);
  }

  // Phase 3: merge. Take the staged events, suppress what the snapshot
  // already reflects, and enqueue the survivors in timestamp order; then the
  // gate opens (dispatcher and timer start). The suppression index is
  // installed before the gate opens, so a record the collector read during
  // the walk but routed after the swap is suppressed by the same rule instead
  // of bypassing the merge (SS-6).
  std::vector<NetworkEvent> staged;
  {
    std::lock_guard<std::mutex> lock(staging_mutex_);
    sync_index_ = std::make_unique<SyncIndex>(snapshot);
    walk_done_.store(true, std::memory_order_release);
    gate_open_ = true;  // the collector now routes to the queue
    staged.swap(staged_);
  }
  std::vector<NetworkEvent> survivors = merge_staged(std::move(staged), *sync_index_);
  for (NetworkEvent& event : survivors) {
    queue_->try_push(std::move(event));  // drops counted by the queue (SS-9)
  }
  {
    // Late walk-window records wait for this before entering the queue, so
    // they land after the sorted survivors (timestamp order preserved).
    std::lock_guard<std::mutex> lock(staging_mutex_);
    merge_complete_ = true;
  }
  staging_cv_.notify_all();

  // Thread-start records; outside the locked block so the sink is never
  // invoked under mutex_ (design.md Decision 12).
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_dispatcher_and_timer", "starting dispatcher thread");
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "MonitorImpl::spawn_dispatcher_and_timer", "starting timer thread");
  {
    std::lock_guard<std::mutex> lock(mutex_);
    spawn_dispatcher_and_timer();
    if (state_ == State::Starting) {
      state_ = State::Running;
    }
  }
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::start_sync",
                 std::string("start_sync outcome: ") + error_code_name(code));
  return code;
}

ErrorCode MonitorImpl::take_snapshot(Snapshot& snapshot) {
  ErrorCode code = backend_->take_snapshot(snapshot);
  for (ConnectionInfo& record : snapshot) {
    record.is_external = classifier_.is_external(record.remote.address);
  }
  return code;
}

void MonitorImpl::request_stop() noexcept {
  // Traced at entry, before the lock: the sink is never invoked under mutex_
  // (design.md Decision 12), and a stop requested from the dispatcher thread
  // is a legitimate call the trace must survive.
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core",
                 "Monitor::request_stop", "stop requested");
  std::lock_guard<std::mutex> lock(mutex_);
  if (state_ != State::Starting && state_ != State::Running) {
    return;  // idempotent: a second (or later) request is a no-op
  }
  state_ = State::Stopping;
  backend_->stop_stream();     // the collector winds down and closes the queue
  if (timer_) {
    timer_->request_stop();    // the timer exits; no flush (ADR-0008)
  }
}

bool MonitorImpl::is_running() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_ == State::Starting || state_ == State::Running || state_ == State::Stopping;
}

ErrorCode MonitorImpl::stop(std::chrono::milliseconds timeout) {
  if (on_dispatcher_thread()) {
    return ErrorCode::InvalidContext;  // its single meaning (ADR-0004)
  }
  request_stop();
  std::unique_lock<std::mutex> lock(mutex_);
  const bool finished = state_cv_.wait_for(
      lock, timeout, [&] { return state_ == State::Idle || state_ == State::Stopped; });
  if (!finished) {
    // A normal outcome, not an error: the monitor stays in "stopping"
    // (ADR-0004).
    return ErrorCode::Timeout;
  }
  lock.unlock();
  reap_if_stopped();
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::stop",
                 "stop completed; session threads joined");
  return ErrorCode::Ok;
}

ErrorCode MonitorImpl::stop() {
  if (on_dispatcher_thread()) {
    return ErrorCode::InvalidContext;
  }
  request_stop();
  std::unique_lock<std::mutex> lock(mutex_);
  state_cv_.wait(lock, [&] { return state_ == State::Idle || state_ == State::Stopped; });
  lock.unlock();
  reap_if_stopped();
  SYNSIGHT_TRACE(&trace_context_, DiagnosticsSeverity::Info, "core", "Monitor::stop",
                 "stop completed; session threads joined");
  return ErrorCode::Ok;
}

std::vector<DiagnosticsRecord> MonitorImpl::diagnostics() const {
  if (!diagnostics_ring_) {
    return {};  // disabled: the empty tail (design.md Decision 12)
  }
  return diagnostics_ring_->snapshot();
}

Stats MonitorImpl::stats() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  Stats result;
  result.dropped_os_buffer = backend_->dropped_os_buffer();
  result.dropped_internal_queue = dropped_internal_total_.load(std::memory_order_relaxed);
  if (queue_) {
    result.dropped_internal_queue += queue_->dropped();
  }
  result.callback_exceptions = callback_exception_total_.load(std::memory_order_relaxed);
  result.tcp_connect_attempt_delivered = delivered_total_[0].load(std::memory_order_relaxed);
  result.tcp_established_delivered = delivered_total_[1].load(std::memory_order_relaxed);
  result.tcp_close_delivered = delivered_total_[2].load(std::memory_order_relaxed);
  result.udp_flow_announced_delivered = delivered_total_[3].load(std::memory_order_relaxed);
  result.udp_flow_expired_delivered = delivered_total_[4].load(std::memory_order_relaxed);
  if (dispatcher_) {
    result.callback_exceptions += dispatcher_->callback_exceptions();
    result.tcp_connect_attempt_delivered += dispatcher_->delivered(0);
    result.tcp_established_delivered += dispatcher_->delivered(1);
    result.tcp_close_delivered += dispatcher_->delivered(2);
    result.udp_flow_announced_delivered += dispatcher_->delivered(3);
    result.udp_flow_expired_delivered += dispatcher_->delivered(4);
  }
  return result;
}

}  // namespace synsight::detail
