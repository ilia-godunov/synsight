// SPDX-License-Identifier: Apache-2.0
// Task 2.3: TCP lifecycle tracker and UDP flow table (SS-3, SS-4,
// design.md Decision 8): flow key (ProcessInstanceId, family, local, remote),
// announce once, silent refresh, PID reuse producing a distinct flow.
#include <chrono>
#include <cstdint>

#include "test_util.hpp"
#include "tracker.hpp"

namespace {

using synsight::ConnectionInfo;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::detail::TcpTransitionKind;
using synsight::detail::BackendRecord;
using synsight::detail::Tracker;
using synsight::detail::TcpTransition;
using synsight::detail::UdpDatagram;
using test_util::event_kind;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;

constexpr std::uint64_t timeout_ns = 60'000'000'000;  // 60 s

ConnectionInfo tcp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port) {
  return make_connection(pid, start_ns, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                         ipv4(8, 8, 8, 8), remote_port);
}

ConnectionInfo udp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port) {
  return make_connection(pid, start_ns, Protocol::Udp, ipv4(10, 0, 0, 1), 40001,
                         ipv4(8, 8, 8, 8), remote_port);
}

void test_tcp_lifecycle_in_order() {
  Tracker tracker(std::chrono::seconds{60});
  const ConnectionInfo connection = tcp_connection(7, 1000, 443);

  // Attempt → established → close, in that order (SS-3).
  const NetworkEvent attempt_event =
      *tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Attempt, 1, connection}});
  CHECK(event_kind(attempt_event) == 0);  // TcpConnectAttempt
  CHECK(event_ts(attempt_event) == 1);

  const NetworkEvent established_event =
      *tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Established, 2, connection}});
  CHECK(event_kind(established_event) == 1);  // TcpEstablished
  CHECK(event_ts(established_event) == 2);

  // A repeated established transition is not re-reported.
  CHECK(!tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Established, 3, connection}}));

  const NetworkEvent close_event =
      *tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Close, 4, connection}});
  CHECK(event_kind(close_event) == 2);  // TcpClose
  CHECK(event_ts(close_event) == 4);

  // The lifecycle ended: the connection is no longer tracked, and a close is
  // always an event (design.md Decision 5).
  CHECK(tracker.tcp_connection_count() == 0);
  CHECK(tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Close, 5, connection}}).has_value());

  // A failed attempt: the attempt is reported and no establishment follows.
  const ConnectionInfo failed = tcp_connection(7, 1000, 8443);
  const NetworkEvent failed_attempt =
      *tracker.on_record(BackendRecord{TcpTransition{TcpTransitionKind::Attempt, 6, failed}});
  CHECK(event_kind(failed_attempt) == 0);
  CHECK(tracker.tcp_connection_count() == 1);
}

void test_udp_announce_once_and_silent_refresh() {
  Tracker tracker(std::chrono::seconds{60});
  const ConnectionInfo connection = udp_connection(9, 2000, 53);

  // First datagram: announce (SS-4).
  const NetworkEvent announced =
      *tracker.on_record(BackendRecord{UdpDatagram{100, connection}});
  CHECK(event_kind(announced) == 3);  // UdpFlowAnnounced
  CHECK(event_ts(announced) == 100);
  CHECK(tracker.udp_flow_count() == 1);

  // Further datagrams: silent refresh, no event (SS-4).
  CHECK(!tracker.on_record(BackendRecord{UdpDatagram{200, connection}}));
  CHECK(!tracker.on_record(BackendRecord{UdpDatagram{300, connection}}));
  CHECK(tracker.udp_flow_count() == 1);

  // The deadline follows the last activity.
  CHECK(tracker.min_deadline_ns() == 300 + timeout_ns);

  // Expiry at (or after) the deadline; the entry carries the deadline itself.
  const std::vector<synsight::detail::ExpiredFlow> expired = tracker.pop_expired(300 + timeout_ns);
  CHECK(expired.size() == 1);
  CHECK(expired[0].deadline_ns == 300 + timeout_ns);
  CHECK(tracker.udp_flow_count() == 0);
  CHECK(tracker.min_deadline_ns() == Tracker::no_deadline);

  // Nothing expires before the deadline.
  tracker.on_record(BackendRecord{UdpDatagram{400, connection}});
  CHECK(tracker.pop_expired(400 + timeout_ns - 1).empty());
  CHECK(tracker.udp_flow_count() == 1);
}

void test_distinct_flows_and_pid_reuse() {
  Tracker tracker(std::chrono::seconds{60});

  // PID reuse: same pid, different start time → a distinct flow (SS-5).
  const ConnectionInfo first = udp_connection(9, 2000, 53);
  const ConnectionInfo reused = udp_connection(9, 9999, 53);
  CHECK(tracker.on_record(BackendRecord{UdpDatagram{100, first}}).has_value());
  CHECK(tracker.on_record(BackendRecord{UdpDatagram{110, reused}}).has_value());
  CHECK(tracker.udp_flow_count() == 2);

  // Same process, different remote endpoint → distinct flow (SS-4).
  const ConnectionInfo other_remote = udp_connection(9, 2000, 5353);
  CHECK(tracker.on_record(BackendRecord{UdpDatagram{120, other_remote}}).has_value());
  CHECK(tracker.udp_flow_count() == 3);

  // Different process → distinct flow.
  const ConnectionInfo other_process = udp_connection(10, 2000, 53);
  CHECK(tracker.on_record(BackendRecord{UdpDatagram{130, other_process}}).has_value());
  CHECK(tracker.udp_flow_count() == 4);

  // Each flow announces independently and refreshes silently.
  CHECK(!tracker.on_record(BackendRecord{UdpDatagram{140, first}}));
  CHECK(!tracker.on_record(BackendRecord{UdpDatagram{150, other_remote}}));
  CHECK(tracker.udp_flow_count() == 4);

  // The min-heap pops in deadline order (ADR-0008): the refreshed flows hold
  // their latest deadlines (first at 140, other_remote at 150).
  const std::vector<synsight::detail::ExpiredFlow> expired =
      tracker.pop_expired(150 + timeout_ns);
  CHECK(expired.size() == 4);
  CHECK(expired[0].deadline_ns == 110 + timeout_ns);  // reused pid
  CHECK(expired[1].deadline_ns == 130 + timeout_ns);  // other process
  CHECK(expired[2].deadline_ns == 140 + timeout_ns);  // first flow, refreshed
  CHECK(expired[3].deadline_ns == 150 + timeout_ns);  // other_remote, refreshed
  CHECK(tracker.udp_flow_count() == 0);
}

void test_refresh_moves_deadline() {
  Tracker tracker(std::chrono::seconds{60});
  const ConnectionInfo connection = udp_connection(11, 3000, 53);

  tracker.on_record(BackendRecord{UdpDatagram{1000, connection}});
  // Refresh after the original deadline would have passed: the flow is still
  // alive at its new deadline.
  tracker.on_record(BackendRecord{UdpDatagram{1000 + timeout_ns + 5000, connection}});
  CHECK(tracker.min_deadline_ns() == 1000 + 2 * timeout_ns + 5000);

  // The stale deadline (1000 + timeout) must not expire the flow.
  const std::vector<synsight::detail::ExpiredFlow> expired =
      tracker.pop_expired(1000 + timeout_ns);
  CHECK(expired.empty());
  CHECK(tracker.udp_flow_count() == 1);
}

}  // namespace

int main() {
  test_tcp_lifecycle_in_order();
  test_udp_announce_once_and_silent_refresh();
  test_distinct_flows_and_pid_reuse();
  test_refresh_moves_deadline();
  return 0;
}
