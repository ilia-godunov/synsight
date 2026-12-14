// SPDX-License-Identifier: Apache-2.0
// Task 2.6: UDP expiry timer thread — a min-heap of BOOTTIME deadlines;
// expiry timestamped at the deadline; no flush on stop (SS-4, ADR-0008).
#include <atomic>
#include <chrono>
#include <cstdint>
#include <vector>

#include "test_util.hpp"
#include "tracker.hpp"
#include "udp_expiry_timer.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ConnectionInfo;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::detail::BoundedEventQueue;
using synsight::detail::Tracker;
using synsight::detail::UdpDatagram;
using synsight::detail::UdpExpiryTimer;
using test_util::event_kind;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;

constexpr std::uint64_t idle_timeout_ns = 1'000'000'000;  // 1 s in the fake clock

ConnectionInfo udp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port) {
  return make_connection(pid, start_ns, Protocol::Udp, ipv4(10, 0, 0, 1), 40001,
                         ipv4(8, 8, 8, 8), remote_port);
}

// The fake BOOTTIME clock: the test drives time; the timer thread reads it.
class FakeClock {
 public:
  explicit FakeClock(std::uint64_t now_ns) : now_ns_(now_ns) {}

  std::uint64_t now() const { return now_ns_.load(std::memory_order_relaxed); }
  void set(std::uint64_t now_ns) { now_ns_.store(now_ns, std::memory_order_relaxed); }

 private:
  std::atomic<std::uint64_t> now_ns_;
};

void test_expired_flow_delivered_with_deadline_timestamp() {
  FakeClock clock(1'000'000'000);
  Tracker tracker(std::chrono::milliseconds{1000});
  BoundedEventQueue queue(16);
  UdpExpiryTimer timer(tracker, queue, [&clock] { return clock.now(); });
  timer.start();

  const ConnectionInfo connection = udp_connection(9, 2000, 53);
  tracker.on_record(UdpDatagram{1'000'000'000, connection});
  timer.notify();

  // Still active shortly before the deadline: nothing is emitted.
  clock.set(1'999'000'000);
  timer.notify();
  CHECK(queue.size() == 0);

  // The deadline passes; the timer thread wakes late (at 2.5 s) — the event
  // must still carry the deadline (2.0 s), not the observation (ADR-0008).
  clock.set(2'500'000'000);
  timer.notify();

  NetworkEvent event;
  CHECK(queue.pop(event));  // waits on the observable
  CHECK(event_kind(event) == 4);  // UdpFlowExpired
  CHECK(event_ts(event) == 2'000'000'000);

  timer.request_stop();
  timer.join();
}

void test_still_active_flow_not_emitted_on_stop() {
  FakeClock clock(1'000'000'000);
  Tracker tracker(std::chrono::milliseconds{1000});
  BoundedEventQueue queue(16);
  UdpExpiryTimer timer(tracker, queue, [&clock] { return clock.now(); });
  timer.start();

  // One flow, still alive when stop is requested: the clock is still ahead
  // of its deadline (2 s). Stop wins — a flow that is still active when
  // monitoring ends is dropped without an expiry (ADR-0008: no flush on
  // stop). (A flow whose deadline has already passed when the timer wakes is
  // legitimately expired — that outcome depends on thread scheduling and is
  // covered by the expiry tests above, not asserted here.)
  const ConnectionInfo alive = udp_connection(9, 2000, 53);
  tracker.on_record(UdpDatagram{1'000'000'000, alive});
  timer.notify();

  clock.set(1'500'000'000);  // still before the deadline: the flow is alive
  timer.request_stop();      // stop wins: nothing is flushed (ADR-0008)
  timer.join();

  // Drain the queue: no expiry may have been emitted for the still-active
  // flow.
  CHECK(queue.size() == 0);
  queue.close();
  NetworkEvent event;
  while (queue.pop(event)) {
    CHECK(event_kind(event) != 4);  // no expiry was emitted
  }
}

void test_multiple_deadlines_expire_in_deadline_order() {
  FakeClock clock(1'000'000'000);
  Tracker tracker(std::chrono::milliseconds{1000});
  BoundedEventQueue queue(16);
  UdpExpiryTimer timer(tracker, queue, [&clock] { return clock.now(); });
  timer.start();

  // Three flows with distinct deadlines.
  tracker.on_record(UdpDatagram{1'000'000'000, udp_connection(9, 2000, 53)});
  tracker.on_record(UdpDatagram{1'500'000'000, udp_connection(9, 2000, 5353)});
  tracker.on_record(UdpDatagram{2'000'000'000, udp_connection(10, 2000, 53)});
  timer.notify();

  // One wake handles the whole burst (ADR-0008); the heap pops in deadline
  // order.
  clock.set(3'500'000'000);
  timer.notify();

  std::vector<std::uint64_t> timestamps;
  NetworkEvent event;
  while (timestamps.size() < 3 && queue.pop(event)) {
    CHECK(event_kind(event) == 4);
    timestamps.push_back(event_ts(event));
  }
  CHECK(timestamps.size() == 3);
  CHECK(timestamps[0] == 2'000'000'000);
  CHECK(timestamps[1] == 2'500'000'000);
  CHECK(timestamps[2] == 3'000'000'000);

  timer.request_stop();
  timer.join();
}

void test_stop_before_start_is_no_flush() {
  FakeClock clock(1'000'000'000);
  Tracker tracker(std::chrono::milliseconds{1000});
  BoundedEventQueue queue(16);
  UdpExpiryTimer timer(tracker, queue, [&clock] { return clock.now(); });

  const ConnectionInfo connection = udp_connection(9, 2000, 53);
  tracker.on_record(UdpDatagram{1'000'000'000, connection});

  // Stop before start: the thread exits immediately, emitting nothing.
  timer.request_stop();
  timer.start();
  timer.join();
  CHECK(queue.size() == 0);
}

}  // namespace

int main() {
  test_expired_flow_delivered_with_deadline_timestamp();
  test_still_active_flow_not_emitted_on_stop();
  test_multiple_deadlines_expire_in_deadline_order();
  test_stop_before_start_is_no_flush();
  return 0;
}
