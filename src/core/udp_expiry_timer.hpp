// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>

#include "bounded_event_queue.hpp"
#include "clock.hpp"
#include "tracker.hpp"

namespace synsight::detail {

// The dedicated UDP expiry thread (ADR-0008): owns the wake scheduling over
// the tracker's min-heap of BOOTTIME deadlines. It sleeps until the earliest
// deadline, wakes, and moves every expired flow into the same bounded queue
// as kernel events — it never calls user code.
//
// - Expiry events are timestamped at the deadline (last activity plus the
//   idle timeout), not at the moment of observation (ADR-0008).
// - No flush on stop: a stop request ends the thread without emitting
//   expiries; flows still alive when monitoring ends are simply dropped.
// - All deadlines are read through the injectable clock, which defaults to
//   CLOCK_BOOTTIME (ADR-0003); tests drive a fake clock instead, so the
//   hermetic suite never sleeps on real time.
class UdpExpiryTimer {
 public:
  using ClockNow = std::function<std::uint64_t()>;

  UdpExpiryTimer(Tracker& tracker, BoundedEventQueue& queue, ClockNow now = {},
                 std::function<void()> on_exit = {});

  UdpExpiryTimer(const UdpExpiryTimer&) = delete;
  UdpExpiryTimer& operator=(const UdpExpiryTimer&) = delete;

  // Spawns the timer thread. Safe to call after request_stop(); the thread
  // then exits immediately without flushing.
  void start();

  // Wakes the thread early: deadlines may have moved (a flow was announced
  // or refreshed). Safe from any thread.
  void notify();

  // Requests shutdown; the thread exits without emitting expiries
  // (ADR-0008). Idempotent, safe before start().
  void request_stop();

  // Blocks until the timer thread has finished.
  void join();

  // True once the timer thread has been started and has not been joined.
  [[nodiscard]] bool joinable() const noexcept;

 private:
  void run();

  Tracker& tracker_;
  BoundedEventQueue& queue_;
  ClockNow now_;
  std::function<void()> on_exit_;
  std::thread thread_;
  std::mutex mutex_;
  std::condition_variable cv_;
  bool stop_requested_{false};
};

}  // namespace synsight::detail
