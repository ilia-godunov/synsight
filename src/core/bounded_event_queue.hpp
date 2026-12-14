// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>

#include "synsight/network_event.hpp"

namespace synsight::detail {

struct DiagnosticsContext;

// The single bounded FIFO of a session (design.md Decision 3): producers are
// the collector and the UDP expiry timer, the consumer is the dispatcher.
//
// Bounded because ADR-0006's "no unbounded RSS growth" invariant forbids an
// unbounded one. Loss is counted at the discard, and only there (SS-9): a
// failed enqueue increments the dropped counter exactly once, so every
// dropped event is counted and none is counted twice. The discard is also
// where the dropped_internal_queue trace point fires (design.md Decision 12),
// so the counter and the trace can never disagree.
class BoundedEventQueue {
 public:
  explicit BoundedEventQueue(std::size_t capacity,
                             const DiagnosticsContext* diagnostics = nullptr);

  BoundedEventQueue(const BoundedEventQueue&) = delete;
  BoundedEventQueue& operator=(const BoundedEventQueue&) = delete;

  // Producer side. Returns false when the event was dropped — the drop is
  // counted before returning. Thread-safe; a slow consumer never blocks a
  // producer (SS-8).
  bool try_push(NetworkEvent event);

  // Consumer side. Blocks until an event is available or the queue is closed
  // and drained; returns false only in the latter case (the dispatcher exits).
  bool pop(NetworkEvent& out);

  // No further pushes: try_push fails (and counts) from now on, and the
  // consumer drains what remains before pop returns false.
  void close();

  [[nodiscard]] bool is_closed() const noexcept;

  // Events dropped at enqueue — dropped_internal_queue (SS-9). Monotonic.
  [[nodiscard]] std::uint64_t dropped() const noexcept;

  [[nodiscard]] std::size_t size() const noexcept;
  [[nodiscard]] std::size_t capacity() const noexcept;

 private:
  std::size_t capacity_;
  const DiagnosticsContext* diagnostics_;  // nullable; the discard trace point
  mutable std::mutex mutex_;
  std::condition_variable ready_cv_;
  std::deque<NetworkEvent> queue_;
  bool closed_{false};
  std::atomic<std::uint64_t> dropped_{0};
};

}  // namespace synsight::detail
