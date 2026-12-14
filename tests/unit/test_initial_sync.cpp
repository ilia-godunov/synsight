// SPDX-License-Identifier: Apache-2.0
// Task 2.8: Initial-synchronisation merge — attach → walk → stage in a
// grow-only buffer → state-based suppression keyed on instance identity →
// gate open (SS-6, design.md Decision 5). The fake backend scripts
// open/close during the walk and PID reuse at the boundary: no duplicate, no
// missed transition.
#include <chrono>
#include <cstdint>
#include <memory>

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
using test_util::EventSink;
using test_util::event_connection;
using test_util::event_kind;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;

// Kind indices of the NetworkEvent variant (network_event.hpp order).
constexpr std::size_t attempt_kind = 0;
constexpr std::size_t established_kind = 1;
constexpr std::size_t close_kind = 2;
constexpr std::size_t announced_kind = 3;
constexpr std::size_t expired_kind = 4;

ConnectionInfo tcp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port, TcpState tcp_state) {
  ConnectionInfo info = make_connection(pid, start_ns, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                        ipv4(8, 8, 8, 8), remote_port);
  info.tcp_state = tcp_state;
  return info;
}

ConnectionInfo udp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port) {
  return make_connection(pid, start_ns, Protocol::Udp, ipv4(10, 0, 0, 1), 40001,
                         ipv4(8, 8, 8, 8), remote_port);
}

// The scripted boundary: a pre-existing established connection A, an
// attempted-only connection C, and a pre-existing UDP flow UA — then, DURING
// the walk: A's attempt and established are replayed (both suppressed), C's
// attempt is replayed (suppressed: any state) but C's established survives
// (the snapshot shows it only attempted), B opens and closes entirely inside
// the walk (all three transitions survive), UA's announce is replayed
// (suppressed), and the same pid with a different start time announces a
// fresh UDP flow (PID reuse at the boundary — survives).
void script_boundary(test_util::FakeBackend& backend) {
  const std::uint64_t base = boottime_now_ns();
  const ConnectionInfo a = tcp_connection(42, 1000, 443, TcpState::Established);
  const ConnectionInfo c = tcp_connection(7, 500, 8443, TcpState::SynSent);
  const ConnectionInfo b = tcp_connection(9, 700, 993, TcpState::SynSent);
  const ConnectionInfo ua = udp_connection(42, 1000, 53);
  const ConnectionInfo ua_reused = udp_connection(42, 2000, 53);

  backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + 10, a});       // suppressed
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 11, a});   // suppressed
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + 12, c});       // suppressed
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 13, c});   // SURVIVES
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Attempt, base + 14, b});       // survives
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Established, base + 15, b});   // survives
  backend.channel_->emit(TcpTransition{TcpTransitionKind::Close, base + 16, b});         // survives
  backend.channel_->emit(UdpDatagram{base + 17, ua});                                    // suppressed
  backend.channel_->emit(UdpDatagram{base + 18, ua_reused});                             // SURVIVES
  backend.channel_->wait_until_drained();  // everything is staged before the walk returns
}

void test_no_duplicate_no_missed_transition() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });

  // The snapshot the walk returns: A established, C attempted, UA.
  state->snapshot = {tcp_connection(42, 1000, 443, TcpState::Established),
                     tcp_connection(7, 500, 8443, TcpState::SynSent),
                     udp_connection(42, 1000, 53)};
  state->on_walk = [](test_util::FakeBackend& backend) { script_boundary(backend); };

  EventSink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));

  Snapshot snapshot;
  CHECK(monitor.start_sync(snapshot) == ErrorCode::Ok);

  // The snapshot is returned synchronously, with identity intact.
  CHECK(snapshot.size() == 3);
  CHECK(snapshot[0].process.instance.pid == 42);
  CHECK(snapshot[0].tcp_state == TcpState::Established);
  CHECK(snapshot[2].protocol == Protocol::Udp);

  // Exactly five survivors: C established, B attempt, B established, B close,
  // UA-reused announce — in timestamp order. Any duplicate would be a sixth
  // event; any missed transition would leave a gap.
  CHECK(sink.wait_for(5, 5s));
  CHECK(sink.events().size() == 5);
  CHECK(event_kind(sink.events()[0]) == established_kind);
  CHECK(event_connection(sink.events()[0]).process.instance.pid == 7);
  CHECK(event_kind(sink.events()[1]) == attempt_kind);
  CHECK(event_kind(sink.events()[2]) == established_kind);
  CHECK(event_kind(sink.events()[3]) == close_kind);
  CHECK(event_connection(sink.events()[3]).remote.port == 993);  // B
  CHECK(event_kind(sink.events()[4]) == announced_kind);
  CHECK(event_connection(sink.events()[4]).process.instance.pid == 42);
  CHECK(event_connection(sink.events()[4]).process.instance.start_time_ns == 2000);  // reused

  // The B lifecycle arrives in order: attempt < established < close.
  CHECK(event_ts(sink.events()[1]) < event_ts(sink.events()[2]));
  CHECK(event_ts(sink.events()[2]) < event_ts(sink.events()[3]));

  // After the gate opens, the stream flows normally and nothing extra leaks
  // out of the merge.
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(sink.events().size() == 5);
  synsight::detail::set_backend_factory({});
}

void test_snapshot_identical_with_and_without_session() {
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  synsight::detail::set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });
  state->snapshot = {tcp_connection(42, 1000, 443, TcpState::Established)};

  EventSink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));

  Snapshot before;
  CHECK(monitor.take_snapshot(before) == ErrorCode::Ok);

  Snapshot during;
  CHECK(monitor.start_sync(during) == ErrorCode::Ok);
  CHECK(monitor.is_running());
  Snapshot mid;
  CHECK(monitor.take_snapshot(mid) == ErrorCode::Ok);

  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  Snapshot after;
  CHECK(monitor.take_snapshot(after) == ErrorCode::Ok);

  // Identical output regardless of session state (ADR-0010, SS-1).
  for (const Snapshot& candidate : {before, during, mid, after}) {
    CHECK(candidate.size() == 1);
    CHECK(candidate[0].process.instance == before[0].process.instance);
    CHECK(candidate[0].remote.port == 443);
  }
  synsight::detail::set_backend_factory({});
}

}  // namespace

int main() {
  test_no_duplicate_no_missed_transition();
  test_snapshot_identical_with_and_without_session();
  return 0;
}
