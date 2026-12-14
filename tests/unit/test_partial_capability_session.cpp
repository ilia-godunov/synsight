// SPDX-License-Identifier: Apache-2.0
// Task 4.3 (unit): the graded-attach outcomes at the session boundary. The
// pure grading decision lives in test_bpf_grade; this file pins what the
// session does with each code. A PartialCapability start RUNS — the source
// is live, TCP monitoring continues, the caller gets the code as the
// outcome (ADR-0013, SPEC §7). BtfNotAvailable and InsufficientPrivileges
// refuse the start: no session runs, the sync walk is skipped, and the same
// monitor restarts cleanly once the condition clears. The backend's
// stream_code scripts the attach outcome — the same grading function the
// real loader feeds in src/linux/bpf_loader.cpp.
#include <chrono>
#include <memory>
#include <vector>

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
using test_util::ipv4;
using test_util::make_connection;

struct Fixture {
  std::shared_ptr<test_util::FakeChannel> channel = std::make_shared<test_util::FakeChannel>();
  std::shared_ptr<test_util::FakeBackendState> state =
      std::make_shared<test_util::FakeBackendState>();
  EventSink sink;

  Fixture() {
    synsight::detail::set_backend_factory(
        [channel = channel, state = state] {
          return std::make_unique<test_util::FakeBackend>(channel, state);
        });
  }

  ~Fixture() { synsight::detail::set_backend_factory({}); }

  MonitorConfig make_config() {
    return MonitorConfig([sink = &sink](const NetworkEvent& event) { sink->on_event(event); });
  }

  ConnectionInfo connection(std::int32_t pid) {
    ConnectionInfo info = make_connection(pid, 1000, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                          ipv4(8, 8, 8, 8), 443);
    info.tcp_state = TcpState::SynSent;
    return info;
  }

  ConnectionInfo udp_connection(std::int32_t pid) {
    ConnectionInfo info = make_connection(pid, 1000, Protocol::Udp, ipv4(10, 0, 0, 1), 53000,
                                          ipv4(8, 8, 8, 8), 53);
    return info;
  }

  void emit_attempt(std::uint64_t ts_ns, std::int32_t pid = 1) {
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, ts_ns, connection(pid)});
  }

  void emit_established(std::uint64_t ts_ns, std::int32_t pid = 1) {
    channel->emit(TcpTransition{TcpTransitionKind::Established, ts_ns, connection(pid)});
  }

  void emit_udp(std::uint64_t ts_ns, std::int32_t pid = 1) {
    UdpDatagram datagram;
    datagram.ts_ns = ts_ns;
    datagram.connection = udp_connection(pid);
    channel->emit(datagram);
  }
};

void test_partial_capability_start_runs_degraded() {
  Fixture fixture;
  fixture.state->stream_code = ErrorCode::PartialCapability;  // UDP attach degraded

  Monitor monitor(fixture.make_config());
  CHECK(monitor.start() == ErrorCode::PartialCapability);
  CHECK(monitor.is_running());  // the source is live: the session RUNS (ADR-0013)

  // The degradation costs the UDP attach, not the session: TCP events flow,
  // and a datagram record would still be processed if one arrived.
  fixture.emit_attempt(boottime_now_ns());
  fixture.emit_established(boottime_now_ns());
  fixture.emit_udp(boottime_now_ns());
  CHECK(fixture.sink.wait_for(3, 5s));

  const std::vector<NetworkEvent> events = fixture.sink.events();
  CHECK(test_util::event_kind(events[0]) == 0);  // TcpConnectAttempt
  CHECK(test_util::event_kind(events[1]) == 1);  // TcpEstablished
  CHECK(test_util::event_kind(events[2]) == 3);  // UdpFlowAnnounced

  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.tcp_connect_attempt_delivered == 1);
  CHECK(stats.tcp_established_delivered == 1);
  CHECK(stats.udp_flow_announced_delivered == 1);
  CHECK(stats.dropped_internal_queue == 0);
}

void test_partial_capability_start_sync_runs_degraded() {
  Fixture fixture;
  fixture.state->stream_code = ErrorCode::PartialCapability;
  fixture.state->snapshot = {fixture.connection(7)};

  Monitor monitor(fixture.make_config());
  Snapshot snapshot;
  CHECK(monitor.start_sync(snapshot) == ErrorCode::PartialCapability);
  CHECK(monitor.is_running());
  // The handshake completed despite the degraded attach: the snapshot is
  // returned synchronously ...
  CHECK(snapshot.size() == 1);
  CHECK(snapshot[0].process.instance.pid == 7);

  // ... and stream events flow through the callback afterwards. The pid-8
  // attempt is not in the snapshot, so the suppression pass lets it through.
  fixture.emit_attempt(boottime_now_ns(), 8);
  CHECK(fixture.sink.wait_for(1, 5s));
  CHECK(test_util::event_connection(fixture.sink.events()[0]).process.instance.pid == 8);

  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());
}

// One refusal shape for both codes: the start is refused, no session runs,
// the sync walk is skipped, and the monitor restarts once the condition
// clears.
void test_refused_start_leaves_monitor_idle_and_restartable(ErrorCode refusal) {
  Fixture fixture;
  fixture.state->stream_code = refusal;
  fixture.state->snapshot = {fixture.connection(1)};

  Monitor monitor(fixture.make_config());
  // start(): the attach is refused and no session runs.
  CHECK(monitor.start() == refusal);
  CHECK(!monitor.is_running());

  // start_sync(): the refusal short-circuits before the snapshot walk — the
  // caller's container is left untouched, and no session runs.
  Snapshot snapshot;
  CHECK(monitor.start_sync(snapshot) == refusal);
  CHECK(snapshot.empty());  // the walk never ran
  CHECK(!monitor.is_running());

  // The condition clears: the same monitor starts and delivers.
  fixture.state->stream_code = ErrorCode::Ok;
  CHECK(monitor.start() == ErrorCode::Ok);
  CHECK(monitor.is_running());
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.sink.wait_for(1, 5s));
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());
}

void test_btf_not_available_refuses_start() {
  test_refused_start_leaves_monitor_idle_and_restartable(ErrorCode::BtfNotAvailable);
}

void test_insufficient_privileges_refuses_start() {
  test_refused_start_leaves_monitor_idle_and_restartable(ErrorCode::InsufficientPrivileges);
}

}  // namespace

int main() {
  test_partial_capability_start_runs_degraded();
  test_partial_capability_start_sync_runs_degraded();
  test_btf_not_available_refuses_start();
  test_insufficient_privileges_refuses_start();
  return 0;
}
