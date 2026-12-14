// SPDX-License-Identifier: Apache-2.0
#include "bounded_event_queue.hpp"

#include <utility>

#include "diagnostics_trace.hpp"

namespace synsight::detail {

BoundedEventQueue::BoundedEventQueue(std::size_t capacity,
                                     const DiagnosticsContext* diagnostics)
    : capacity_(capacity), diagnostics_(diagnostics) {}

bool BoundedEventQueue::try_push(NetworkEvent event) {
  bool dropped = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || queue_.size() >= capacity_) {
      // Counted exactly once, at the discard (SS-9, design.md Decision 3).
      dropped_.fetch_add(1, std::memory_order_relaxed);
      dropped = true;
    } else {
      queue_.push_back(std::move(event));
    }
  }
  if (dropped) {
    // The trace point fires beside the counter increment, on the same path,
    // so the two can never disagree (design.md Decision 12). One record per
    // discard, carrying the delta. The sink is invoked outside the queue
    // mutex.
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "core",
                   "BoundedEventQueue::try_push",
                   "event dropped from the internal queue (delta 1)");
    return false;
  }
  ready_cv_.notify_one();
  return true;
}

bool BoundedEventQueue::pop(NetworkEvent& out) {
  std::unique_lock<std::mutex> lock(mutex_);
  ready_cv_.wait(lock, [&] { return !queue_.empty() || closed_; });
  if (queue_.empty()) {
    return false;  // closed and drained
  }
  out = std::move(queue_.front());
  queue_.pop_front();
  return true;
}

void BoundedEventQueue::close() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    closed_ = true;
  }
  ready_cv_.notify_all();
}

bool BoundedEventQueue::is_closed() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return closed_;
}

std::uint64_t BoundedEventQueue::dropped() const noexcept {
  return dropped_.load(std::memory_order_relaxed);
}

std::size_t BoundedEventQueue::size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return queue_.size();
}

std::size_t BoundedEventQueue::capacity() const noexcept {
  return capacity_;
}

}  // namespace synsight::detail
