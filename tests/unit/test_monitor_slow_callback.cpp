// SPDX-License-Identifier: Apache-2.0
// SS-8 (core-engine spec, "Slow callback does not block collection"): the
// bounded queue decouples the collector from the dispatcher, so a callback
// stuck in user code cannot stall collection from the operating system — the
// collector keeps consuming, fills the queue, and counts the overflow
// (design.md Decision 3, SS-9).
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>

#include "clock.hpp"
#include "fake_backend.hpp"
#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::TcpState;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::boottime_now_ns;
using test_util::ipv4;
using test_util::make_connection;

// The session's bounded queue (design.md Decision 3): while the dispatcher is
// stuck inside the slow callback, the queue absorbs exactly its capacity and
// everything beyond that is dropped at enqueue and counted — collection does
// not stop, and loss is never silent (SS-9).
constexpr std::size_t queue_capacity = 4;
constexpr std::uint64_t events_while_blocked = 15;
// 15 records arrive while the dispatcher is stuck: 4 fit in the queue, 11 are
// dropped. Plus the one in flight inside the callback = 16 total.
constexpr std::uint64_t dropped_expected = events_while_blocked - queue_capacity;
constexpr std::uint64_t delivered_expected = queue_capacity + 1;
constexpr std::uint64_t total_events = delivered_expected + dropped_expected;

struct Fixture {
  std::shared_ptr<test_util::FakeChannel> channel = std::make_shared<test_util::FakeChannel>();
  std::shared_ptr<test_util::FakeBackendState> state =
      std::make_shared<test_util::FakeBackendState>();
  test_util::EventSink sink;

  Fixture() {
    synsight::detail::set_backend_factory(
        [channel = channel, state = state] {
          return std::make_unique<test_util::FakeBackend>(channel, state);
        });
  }

  ~Fixture() { synsight::detail::set_backend_factory({}); }

  ConnectionInfo connection(std::int32_t pid, std::uint16_t remote_port) {
    ConnectionInfo info = make_connection(pid, 1000, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                          ipv4(8, 8, 8, 8), remote_port);
    info.tcp_state = TcpState::SynSent;
    return info;
  }

  // Distinct remote ports: each record is a distinct connection, so every one
  // produces an attempt event (a repeated attempt on a tracked connection is
  // silently dropped by the tracker).
  void emit_attempt(std::uint64_t ts_ns, std::int32_t pid, std::uint16_t remote_port) {
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, ts_ns, connection(pid, remote_port)});
  }
};

void test_slow_callback_does_not_block_collection() {
  Fixture fixture;

  // The gate the test holds: the first callback invocation blocks inside user
  // code until the test releases it. Every invocation is recorded in the sink
  // first, so the sink is the observable of what the dispatcher delivered.
  std::atomic<int> invocations{0};
  std::mutex gate_mutex;
  std::condition_variable gate_cv;
  bool release_gate{false};

  MonitorConfig config = MonitorConfig([&](const NetworkEvent& event) {
    fixture.sink.on_event(event);
    const int n = invocations.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n == 1) {
      std::unique_lock<std::mutex> lock(gate_mutex);
      gate_cv.wait(lock, [&] { return release_gate; });
    }
  });
  config.queue_capacity = queue_capacity;

  Monitor monitor(std::move(config));
  CHECK(monitor.start() == ErrorCode::Ok);

  // The first event reaches the dispatcher, which enters the callback and
  // blocks on the gate.
  fixture.emit_attempt(boottime_now_ns(), 1, 443);
  CHECK(fixture.sink.wait_for(1, 5s));

  // While the callback is stuck: more records keep arriving from the OS side.
  for (std::uint64_t i = 0; i < events_while_blocked; ++i) {
    fixture.emit_attempt(boottime_now_ns() + i, 2, static_cast<std::uint16_t>(5000 + i));
  }

  // The observable: the channel drains — the collector consumed and routed
  // every record and is back inside next() — while the callback is still
  // blocked. A collector stalled on the slow callback would never satisfy
  // this predicate, and the bounded wait would fail the CHECK.
  bool drained = false;
  {
    std::unique_lock<std::mutex> lock(fixture.channel->mutex);
    drained = fixture.channel->cv.wait_for(lock, 5s, [&] {
      return fixture.channel->records.empty() && fixture.channel->waiting;
    });
  }
  CHECK(drained);

  // While the callback is still blocked, exactly one event has been delivered
  // (the one in flight inside the callback) and the queue has absorbed its
  // capacity; the remaining 11 were dropped at enqueue and counted (SS-9).
  const synsight::Stats blocked_stats = monitor.stats();
  CHECK(blocked_stats.tcp_connect_attempt_delivered == 1);
  CHECK(blocked_stats.dropped_internal_queue == dropped_expected);
  CHECK(fixture.sink.events().size() == 1);

  // Release the callback; the dispatcher drains the four queued events.
  {
    std::lock_guard<std::mutex> lock(gate_mutex);
    release_gate = true;
  }
  gate_cv.notify_all();
  CHECK(fixture.sink.wait_for(static_cast<std::size_t>(delivered_expected), 5s));

  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  // Every event is accounted for exactly once (ADR-0006, SS-9): 5 delivered +
  // 11 dropped = 16 emitted.
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.tcp_connect_attempt_delivered == delivered_expected);
  CHECK(stats.dropped_internal_queue == dropped_expected);
  CHECK(stats.tcp_connect_attempt_delivered + stats.dropped_internal_queue == total_events);
  CHECK(fixture.sink.events().size() == delivered_expected);
}

}  // namespace

int main() {
  test_slow_callback_does_not_block_collection();
  return 0;
}
