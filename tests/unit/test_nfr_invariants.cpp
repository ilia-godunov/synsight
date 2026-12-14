// SPDX-License-Identifier: Apache-2.0
// Task 6.1: the ADR-0006 functional-invariant suite. The PoC is accepted on
// properties, not numbers (ADR-0006, SS-17); this file runs the four core
// invariants through the fake backend with no privileges (SS-15, ADR-0007):
//   (a) no unbounded RSS growth under sustained load;
//   (b) loss counted exactly once — delivered + dropped == emitted;
//   (c) take_snapshot() always terminates and yields a coherent record set;
//   (d) no duplicate and no missed transition across initial synchronisation.
// The fifth invariant — the load generator's own count reconciling with
// delivered + dropped — belongs to bench/ (task 7.1) and runs privileged.
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <sys/resource.h>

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
using synsight::Snapshot;
using synsight::TcpState;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::UdpDatagram;
using synsight::detail::boottime_now_ns;
using test_util::event_connection;
using test_util::event_kind;
using test_util::ipv4;
using test_util::make_connection;

constexpr std::size_t attempt_kind = 0;
constexpr std::size_t established_kind = 1;
constexpr std::size_t close_kind = 2;
constexpr std::size_t announced_kind = 3;

// ru_maxrss in KiB on Linux (getrusage(2)).
std::uint64_t maxrss_kib() {
  struct rusage usage {};
  const int rc = getrusage(RUSAGE_SELF, &usage);
  CHECK(rc == 0);
  return static_cast<std::uint64_t>(usage.ru_maxrss);
}

ConnectionInfo tcp_record(std::int32_t pid, std::uint64_t start_ns, std::uint16_t local_port,
                          std::uint16_t remote_port, TcpState tcp_state) {
  ConnectionInfo info = make_connection(pid, start_ns, Protocol::Tcp, ipv4(127, 0, 0, 1),
                                        local_port, ipv4(127, 0, 0, 1), remote_port);
  info.tcp_state = tcp_state;
  return info;
}

// A counting sink that retains nothing: the invariant suite must not grow its
// own memory while measuring the library's (invariant (a)).
class CountingSink {
 public:
  void on_event(const synsight::NetworkEvent& /*event*/) {
    std::lock_guard<std::mutex> lock(mutex_);
    ++count_;
  }

  std::uint64_t count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return count_;
  }

 private:
  mutable std::mutex mutex_;
  std::uint64_t count_{0};
};

// (a) No unbounded RSS growth under sustained load. Four batches of 40 000
// full TCP cycles (attempt → established → close, so tracker entries are
// freed as they close) run through the real core pipeline; ru_maxrss is
// sampled after each batch and must plateau — growth is bounded by the
// library's per-event allocations, and a per-record leak would grow linearly
// with the 480 000 records pushed.
void test_no_unbounded_rss_under_sustained_load() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });

  CountingSink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));
  CHECK(monitor.start() == ErrorCode::Ok);

  constexpr std::size_t batches = 4;
  constexpr std::size_t cycles_per_batch = 40000;
  constexpr std::size_t chunk = 2000;  // emitted between drain waits, so the
                                       // test-side channel stays bounded too
  std::uint64_t maxrss_after[batches]{};

  const std::uint64_t base = boottime_now_ns();
  for (std::size_t batch = 0; batch < batches; ++batch) {
    for (std::size_t cycle = 0; cycle < cycles_per_batch; cycle += chunk) {
      for (std::size_t c = cycle; c < cycle + chunk; ++c) {
        // Every cycle gets a distinct ProcessInstanceId (varying pid and the
        // quantised start time) so the tracker treats each as a fresh
        // connection and frees it at close — the flow of state through the
        // tracker is what the RSS bound measures.
        const std::int32_t pid = 1000 + static_cast<std::int32_t>((batch * cycles_per_batch + c) % 900);
        const std::uint64_t start_ns = base + ((batch * cycles_per_batch + c) / 900) * 10'000'000ULL;
        const std::uint16_t port = 20000 + static_cast<std::uint16_t>(c % 2000);
        channel->emit(TcpTransition{TcpTransitionKind::Attempt, base + 1, tcp_record(pid, start_ns, port, 30000, TcpState::SynSent)});
        channel->emit(TcpTransition{TcpTransitionKind::Established, base + 2, tcp_record(pid, start_ns, port, 30000, TcpState::Established)});
        channel->emit(TcpTransition{TcpTransitionKind::Close, base + 3, tcp_record(pid, start_ns, port, 30000, TcpState::Closed)});
      }
      channel->wait_until_drained();  // the collector consumed the chunk
    }
    maxrss_after[batch] = maxrss_kib();
  }

  // The accounting still balances exactly once at scale (invariant (b) as a
  // cross-check): everything emitted was either delivered or dropped. Wait on
  // the observable — the reconciliation of the two counters — with a deadline,
  // because wait_until_drained() only guarantees the *collector* consumed the
  // chunk; records still in flight to the dispatcher are counted by neither
  // counter yet.
  const std::uint64_t total = batches * cycles_per_batch * 3;
  const auto balance_deadline = std::chrono::steady_clock::now() + 5s;
  for (;;) {
    const auto stats = monitor.stats();
    const std::uint64_t delivered = stats.tcp_connect_attempt_delivered +
                                    stats.tcp_established_delivered +
                                    stats.tcp_close_delivered;
    if (delivered + stats.dropped_internal_queue == total) {
      const auto sink_deadline = std::chrono::steady_clock::now() + 5s;
      while (sink.count() < delivered) {
        CHECK(std::chrono::steady_clock::now() < sink_deadline);
        std::this_thread::sleep_for(1ms);
      }
      CHECK(sink.count() == delivered);
      break;
    }
    CHECK(std::chrono::steady_clock::now() < balance_deadline);
    std::this_thread::sleep_for(1ms);
  }

  // The plateau: RSS after the last batch is within 8 MiB of the first. The
  // 360 000 records after batch 0 turn a per-record leak of ~24 bytes or
  // more into more than 8 MiB of growth, so the check catches unbounded
  // growth while leaving room for allocator noise (the freed per-event
  // allocations sit in thread arenas; the check is a bound, not a measurement).
  const std::int64_t growth =
      static_cast<std::int64_t>(maxrss_after[batches - 1] - maxrss_after[0]);
  CHECK(growth <= 8 * 1024);

  CHECK(monitor.stop(5s) == ErrorCode::Ok);
  synsight::detail::set_backend_factory({});
}

// (b) Loss counted exactly once at the session level: a gated (blocked)
// callback fills the bounded queue; every overflow increments
// dropped_internal_queue at the discard and nothing is counted twice —
// delivered + dropped == emitted, and the counters are monotonic.
void test_loss_counted_exactly_once() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });

  // A callback that blocks the dispatcher in the first invocation until the
  // test releases it — the slow-consumer shape of SS-8.
  struct Gate {
    std::mutex mutex;
    std::condition_variable cv;
    bool released{false};
  };
  Gate gate;
  CountingSink sink;
  MonitorConfig config([&gate, &sink](const NetworkEvent& event) {
    std::unique_lock<std::mutex> lock(gate.mutex);
    gate.cv.wait(lock, [&gate] { return gate.released; });
    sink.on_event(event);
  });
  config.queue_capacity = 64;
  Monitor monitor(std::move(config));
  CHECK(monitor.start() == ErrorCode::Ok);

  constexpr std::size_t emitted = 300;  // attempt records
  const std::uint64_t base = boottime_now_ns();
  for (std::size_t i = 0; i < emitted; ++i) {
    const ConnectionInfo info = tcp_record(7, 500, 20000 + static_cast<std::uint16_t>(i), 30001,
                                           TcpState::SynSent);
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, base + i, info});
  }
  // The dispatcher is blocked in the first callback, the queue (capacity 64)
  // fills, and the collector drops and counts the overflow. At most one event
  // sits in the callback (the dispatcher may not have pulled it yet) and the
  // rest overflow: 0 or 1 held, capacity in the queue; everything else is
  // dropped — counted exactly once at the discard.
  constexpr std::size_t capacity = 64;
  // The exact dropped count depends on whether the dispatcher pulled its first
  // event into the callback before the collector overflowed the queue (it
  // holds 0 or 1 events), so do NOT assert it exactly. Assert only the bounds:
  // overflow happened (at least emitted - capacity - 1) and never exceeded the
  // queue's whole capacity (emitted - capacity), and the dispatcher delivered
  // nothing while held.
  const auto deadline = std::chrono::steady_clock::now() + 5s;
  while (monitor.stats().dropped_internal_queue < emitted - capacity - 1) {
    CHECK(std::chrono::steady_clock::now() < deadline);
    std::this_thread::sleep_for(1ms);
  }
  CHECK(monitor.stats().dropped_internal_queue <= emitted - capacity);
  CHECK(sink.count() == 0);  // nothing counted while the dispatcher is held

  // Release the dispatcher: the survivors drain to the sink. The survivor
  // count is capacity + (0 or 1), so wait on the invariant itself —
  // delivered + dropped == emitted — not on a fixed delivered count.
  {
    std::lock_guard<std::mutex> lock(gate.mutex);
    gate.released = true;
  }
  gate.cv.notify_all();

  const auto balance_deadline = std::chrono::steady_clock::now() + 5s;
  std::uint64_t delivered = 0;
  std::uint64_t dropped = 0;
  for (;;) {
    const auto stats = monitor.stats();
    delivered = stats.tcp_connect_attempt_delivered;
    dropped = stats.dropped_internal_queue;
    if (delivered + dropped == emitted) {
      break;
    }
    CHECK(std::chrono::steady_clock::now() < balance_deadline);
    std::this_thread::sleep_for(1ms);
  }

  const auto stats = monitor.stats();
  CHECK(stats.dropped_os_buffer == 0);
  CHECK(stats.tcp_connect_attempt_delivered + stats.dropped_internal_queue == emitted);
  const auto sink_deadline = std::chrono::steady_clock::now() + 5s;
  while (sink.count() < delivered) {
    CHECK(std::chrono::steady_clock::now() < sink_deadline);
    std::this_thread::sleep_for(1ms);
  }
  CHECK(sink.count() == delivered);

  // Monotonic: a second snapshot never regresses.
  const auto later = monitor.stats();
  CHECK(later.dropped_internal_queue >= stats.dropped_internal_queue);
  CHECK(later.tcp_connect_attempt_delivered >= stats.tcp_connect_attempt_delivered);

  CHECK(monitor.stop(5s) == ErrorCode::Ok);
  const auto after_stop = monitor.stats();
  CHECK(after_stop.dropped_internal_queue == dropped);              // stop adds nothing
  CHECK(after_stop.tcp_connect_attempt_delivered == delivered);
  synsight::detail::set_backend_factory({});
}

// Field-by-field coherence of two records (ConnectionInfo has no operator==).
bool coherent(const ConnectionInfo& lhs, const ConnectionInfo& rhs) {
  return lhs.protocol == rhs.protocol && lhs.tcp_state == rhs.tcp_state &&
         lhs.local.port == rhs.local.port && lhs.remote.port == rhs.remote.port &&
         lhs.local.address.family == rhs.local.address.family &&
         lhs.local.address.bytes == rhs.local.address.bytes &&
         lhs.remote.address.family == rhs.remote.address.family &&
         lhs.remote.address.bytes == rhs.remote.address.bytes &&
         lhs.process.instance == rhs.process.instance && lhs.process.exe_path == rhs.process.exe_path &&
         lhs.process.short_name == rhs.process.short_name &&
         lhs.completeness == rhs.completeness && lhs.netns_inode == rhs.netns_inode &&
         lhs.netns_cookie == rhs.netns_cookie && lhs.is_container == rhs.is_container &&
         lhs.is_external == rhs.is_external;
}

// (c) take_snapshot() always terminates and yields a coherent record set: a
// large table with every completeness reason present, a walk script emitting
// mid-walk, and identical output across repeated calls and across session
// states — no record dropped because enrichment failed (SS-2).
void test_snapshot_terminates_and_yields_coherent_set() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });

  constexpr std::size_t table_size = 20000;
  state->snapshot.reserve(table_size);
  for (std::size_t i = 0; i < table_size; ++i) {
    ConnectionInfo info =
        tcp_record(100 + static_cast<std::int32_t>(i % 500), 9000 + i,
                   20000 + static_cast<std::uint16_t>(i % 30000), 30002, TcpState::Established);
    if (i % 5 == 0) info.completeness = synsight::Completeness::AccessDenied;
    if (i % 7 == 0) info.completeness = synsight::Completeness::ProcessExited;
    if (i % 11 == 0) info.completeness = synsight::Completeness::PartialMetadata;
    if (i % 13 == 0) info.completeness = synsight::Completeness::NetnsUnavailable;
    state->snapshot.push_back(std::move(info));
  }
  state->on_walk = [](test_util::FakeBackend& backend) {
    // Mid-walk churn: the walk script emits records while the snapshot is
    // being taken. The snapshot path consults only the enumeration, never the
    // stream (ADR-0010), so the churn must not disturb the returned set. (No
    // drain wait here: without a running session there is no collector to
    // drain, and the stale records flowing out once a session starts are
    // harmless to this test's assertions.)
    const std::uint64_t base = boottime_now_ns();
    for (int i = 0; i < 5; ++i) {
      backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + i,
                                           tcp_record(9, 700, 20001 + i, 30003, TcpState::SynSent)});
    }
  };

  Monitor monitor(MonitorConfig([](const NetworkEvent&) {}));

  // Repeated calls before any session: same size, same records.
  Snapshot first;
  CHECK(monitor.take_snapshot(first) == ErrorCode::Ok);
  CHECK(first.size() == table_size);
  for (int repetition = 0; repetition < 2; ++repetition) {
    Snapshot again;
    CHECK(monitor.take_snapshot(again) == ErrorCode::Ok);
    CHECK(again.size() == table_size);
    for (std::size_t i = 0; i < table_size; ++i) {
      CHECK(coherent(first[i], again[i]));
    }
  }
  // Completeness marks survive the walk untouched (SS-2 reasons, spot check
  // at indices where exactly one condition holds: 5 % 5, 7 % 7, 11 % 11,
  // 13 % 13 — index 0 matches all four, so the last write wins there).
  CHECK(first[5].completeness == synsight::Completeness::AccessDenied);
  CHECK(first[7].completeness == synsight::Completeness::ProcessExited);
  CHECK(first[11].completeness == synsight::Completeness::PartialMetadata);
  CHECK(first[13].completeness == synsight::Completeness::NetnsUnavailable);
  CHECK(first[1].completeness == synsight::Completeness::Complete);

  // Identical during a session (the stream is live, the snapshot path is not).
  CHECK(monitor.start() == ErrorCode::Ok);
  CHECK(monitor.is_running());
  Snapshot during;
  CHECK(monitor.take_snapshot(during) == ErrorCode::Ok);
  CHECK(during.size() == table_size);
  for (std::size_t i = 0; i < table_size; ++i) {
    CHECK(coherent(first[i], during[i]));
  }
  CHECK(monitor.stop(5s) == ErrorCode::Ok);
  synsight::detail::set_backend_factory({});
}

// (d) No duplicate and no missed transition across initial synchronisation:
// the compact form of the SS-6 boundary script — snapshot-established A,
// attempted-only C, a connection that opens and closes inside the walk, and
// PID reuse at the boundary.
void test_sync_no_duplicate_no_missed() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });

  const std::uint64_t base = boottime_now_ns();
  const ConnectionInfo a = tcp_record(42, 1000, 20000, 30000, TcpState::Established);
  const ConnectionInfo c = tcp_record(7, 500, 20001, 30001, TcpState::SynSent);
  const ConnectionInfo b = tcp_record(9, 700, 20002, 30002, TcpState::SynSent);
  const ConnectionInfo ua = make_connection(42, 1000, Protocol::Udp, ipv4(127, 0, 0, 1), 20003,
                                            ipv4(127, 0, 0, 1), 30003);
  const ConnectionInfo ua_reused = make_connection(42, 2000, Protocol::Udp, ipv4(127, 0, 0, 1),
                                                   20004, ipv4(127, 0, 0, 1), 30004);

  state->snapshot = {a, c, ua};
  state->on_walk = [&](test_util::FakeBackend& backend) {
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + 10, a});       // suppressed
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 11, a});   // suppressed
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 12, c});   // survives
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + 13, b});       // survives
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 14, b});   // survives
    backend.channel_->emit(TcpTransition{TcpTransitionKind::Close, base + 15, b});         // survives
    backend.channel_->emit(UdpDatagram{base + 16, ua});         // suppressed (flow in snapshot)
    backend.channel_->emit(UdpDatagram{base + 17, ua_reused});  // survives: PID reuse
    backend.channel_->wait_until_drained();
  };

  test_util::EventSink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));

  Snapshot snapshot;
  CHECK(monitor.start_sync(snapshot) == ErrorCode::Ok);
  CHECK(snapshot.size() == 3);

  // Exactly five survivors, in timestamp order: C established, B attempt,
  // B established, B close, UA-reused announce. A duplicate would be a sixth
  // event; a missed transition would leave a gap.
  CHECK(sink.wait_for(5, 5s));
  CHECK(sink.events().size() == 5);
  CHECK(event_kind(sink.events()[0]) == established_kind);
  CHECK(event_connection(sink.events()[0]).process.instance.pid == 7);
  CHECK(event_kind(sink.events()[1]) == attempt_kind);
  CHECK(event_kind(sink.events()[2]) == established_kind);
  CHECK(event_kind(sink.events()[3]) == close_kind);
  CHECK(event_kind(sink.events()[4]) == announced_kind);
  CHECK(event_connection(sink.events()[4]).process.instance.start_time_ns == 2000);

  CHECK(monitor.stop(5s) == ErrorCode::Ok);
  synsight::detail::set_backend_factory({});
}

}  // namespace

int main() {
  test_no_unbounded_rss_under_sustained_load();
  test_loss_counted_exactly_once();
  test_snapshot_terminates_and_yields_coherent_set();
  test_sync_no_duplicate_no_missed();
  return 0;
}
