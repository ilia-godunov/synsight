// SPDX-License-Identifier: Apache-2.0
#include "udp_expiry_timer.hpp"

#include <algorithm>
#include <utility>
#include <vector>

namespace synsight::detail {

namespace {

// With an injected clock, the deadline distance is not meaningful in real
// time (tests drive the clock and call notify()); the cap bounds the thread's
// poll rate in that mode and is harmless against the real clock.
constexpr std::uint64_t max_wait_ns = 100'000'000;  // 100 ms

}  // namespace

UdpExpiryTimer::UdpExpiryTimer(Tracker& tracker, BoundedEventQueue& queue, ClockNow now,
                               std::function<void()> on_exit)
    : tracker_(tracker),
      queue_(queue),
      now_(now ? std::move(now) : ClockNow{[] { return boottime_now_ns(); }}),
      on_exit_(std::move(on_exit)) {}

void UdpExpiryTimer::start() {
  thread_ = std::thread([this] { run(); });
}

void UdpExpiryTimer::notify() {
  // The thread holds mutex_ from its deadline check through the entry of its
  // wait, so notifying under the same mutex makes the wake-up loss-proof:
  // either it fires before the check (the new state is seen) or after the
  // wait has begun (the thread is woken). A lost wake-up would delay or, on
  // the no-deadline branch, suppress an expiry (ADR-0008).
  std::lock_guard<std::mutex> lock(mutex_);
  cv_.notify_one();
}

void UdpExpiryTimer::request_stop() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    stop_requested_ = true;
  }
  cv_.notify_all();
}

void UdpExpiryTimer::run() {
  std::unique_lock<std::mutex> lock(mutex_);
  for (;;) {
    if (stop_requested_) {
      break;  // no flush on stop (ADR-0008)
    }
    const std::uint64_t now = now_();
    std::vector<ExpiredFlow> expired = tracker_.pop_expired(now);
    if (!expired.empty()) {
      lock.unlock();
      for (ExpiredFlow& flow : expired) {
        UdpFlowExpired event;
        event.ts_ns = flow.deadline_ns;  // the deadline, not the wake time
        event.connection = std::move(flow.connection);
        queue_.try_push(std::move(event));  // dropped and counted under backpressure (SS-9)
      }
      lock.lock();
      continue;
    }
    const std::uint64_t deadline = tracker_.min_deadline_ns();
    if (deadline == Tracker::no_deadline) {
      cv_.wait(lock);
      continue;
    }
    const std::uint64_t sleep_ns = deadline > now ? deadline - now : 0;
    cv_.wait_for(lock, std::chrono::nanoseconds(std::min(sleep_ns, max_wait_ns)));
  }
  lock.unlock();
  if (on_exit_) {
    on_exit_();
  }
}

void UdpExpiryTimer::join() {
  if (thread_.joinable()) {
    thread_.join();
  }
}

bool UdpExpiryTimer::joinable() const noexcept {
  return thread_.joinable();
}

}  // namespace synsight::detail
