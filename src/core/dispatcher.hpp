// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <thread>

#include "bounded_event_queue.hpp"
#include "synsight/monitor_config.hpp"

namespace synsight::detail {

// Delivery side of the queue: a single callback thread that pops events and
// invokes the caller's callback (design.md Decision 3, SS-11). The callback
// is invoked ONLY on this thread, which is what makes "stop from inside a
// callback" and the destroy precondition well-defined.
//
// Caller-code isolation (SS-8): an exception thrown by the callback is caught
// on this thread, counted, and the session continues — collection is never
// blocked by the callback, because the producers drop (and count) rather than
// stall when the queue is full.
class Dispatcher {
 public:
  Dispatcher(BoundedEventQueue& queue, EventCallback callback,
             std::function<void()> on_exit = {});

  Dispatcher(const Dispatcher&) = delete;
  Dispatcher& operator=(const Dispatcher&) = delete;

  // Spawns the delivery thread. It runs until the queue is closed and
  // drained, then invokes on_exit as its final act.
  void start();

  // Blocks until the delivery thread has finished. Only call after start().
  void join();

  // True once the delivery thread has been started and has not been joined.
  [[nodiscard]] bool joinable() const noexcept;

  [[nodiscard]] std::thread::id thread_id() const noexcept;

  // Callback exceptions caught and contained (SS-8). Monotonic.
  [[nodiscard]] std::uint64_t callback_exceptions() const noexcept;

  // Events handed to the callback, by NetworkEvent variant index
  // (network_event.hpp order: attempt, established, close, announced,
  // expired). Monotonic.
  [[nodiscard]] std::uint64_t delivered(std::size_t kind) const noexcept;

 private:
  void run();

  BoundedEventQueue& queue_;
  EventCallback callback_;
  std::function<void()> on_exit_;
  std::thread thread_;
  std::atomic<std::uint64_t> callback_exceptions_{0};
  std::array<std::atomic<std::uint64_t>, 5> delivered_{};
};

}  // namespace synsight::detail
