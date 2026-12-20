// SPDX-License-Identifier: Apache-2.0
// Task 2.1: the connection state machine, unit-tested with injected records
// (Variant A, design.md Decisions 2/3): full lifecycle (12 -> Established, 13
// -> Close), failed connect (no 12, no entry), repeated establish swallowed,
// close-reset re-establishment, reconnect shape, duplicate close still
// reported, family as part of the key, data events consumed, UDP sends one
// record per event, EventsLost flush and rebuild, and the two-tier bounded-
// table eviction order with its counters.
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "etw_state_machine.hpp"
#include "test_util.hpp"

namespace {

using synsight::Completeness;
using synsight::Endpoint;
using synsight::IpAddress;
using synsight::Protocol;
using synsight::TcpState;
using synsight::detail::BackendRecord;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::UdpDatagram;
using synsight::windows10::ConnectionStateMachine;
using synsight::windows10::NetworkTaskEvent;
using synsight::windows10::NetworkTaskOpcode;
using synsight::windows10::ProcessAttribution;
using synsight::windows10::unattributed_attribution;

const IpAddress local_v4 = test_util::ipv4(10, 0, 0, 5);
const IpAddress remote_v4 = test_util::ipv4(93, 184, 216, 34);

Endpoint make_endpoint(const IpAddress& address, std::uint16_t port) {
  Endpoint endpoint;
  endpoint.address = address;
  endpoint.port = port;
  return endpoint;
}

NetworkTaskEvent tcp_event(NetworkTaskOpcode opcode, std::int32_t pid,
                           const Endpoint& local, const Endpoint& remote) {
  NetworkTaskEvent event;
  event.opcode = opcode;
  event.protocol = Protocol::Tcp;
  event.pid = pid;
  event.local = local;
  event.remote = remote;
  return event;
}

NetworkTaskEvent udp_event(NetworkTaskOpcode opcode, std::int32_t pid,
                           const Endpoint& local, const Endpoint& remote) {
  NetworkTaskEvent event;
  event.opcode = opcode;
  event.protocol = Protocol::Udp;
  event.pid = pid;
  event.local = local;
  event.remote = remote;
  return event;
}

ProcessAttribution resolved_attr(std::int32_t pid, std::uint64_t start_ns,
                                 const std::string& exe) {
  ProcessAttribution attribution;
  attribution.process.instance.pid = pid;
  attribution.process.instance.start_time_ns = start_ns;
  attribution.process.exe_path = exe;
  const std::size_t separator = exe.find_last_of("\\/");
  attribution.process.short_name =
      separator == std::string::npos ? exe : exe.substr(separator + 1);
  attribution.completeness = Completeness::Complete;
  attribution.resolved = true;
  return attribution;
}

// Feeds one event and returns the number of records appended (0 or 1).
std::size_t emit(ConnectionStateMachine& machine, const NetworkTaskEvent& event,
                 std::uint64_t qpc, std::uint64_t ts_ns,
                 const ProcessAttribution& attribution,
                 std::vector<BackendRecord>& out) {
  const std::size_t before = out.size();
  machine.handle(event, qpc, ts_ns, attribution, out);
  return out.size() - before;
}

const TcpTransition& as_tcp(const BackendRecord& record) {
  return std::get<TcpTransition>(record);
}

const UdpDatagram& as_udp(const BackendRecord& record) {
  return std::get<UdpDatagram>(record);
}

void test_full_lifecycle() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40000);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr =
      resolved_attr(1234, 7'000'000'000ULL, "\\Device\\HarddiskVolume3\\curl.exe");

  // Variant A: opcode 12 is the client-side established signal and opens the
  // lifecycle; there is no attempt step.
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 1234, local,
                       remote),
             100, 1000, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 1234, local, remote),
             300, 1200, attr, out) == 1);
  CHECK(out.size() == 2);

  const TcpTransition& established = as_tcp(out[0]);
  CHECK(established.kind == TcpTransitionKind::Established);
  CHECK(established.ts_ns == 1000);
  CHECK(established.connection.tcp_state == TcpState::Established);
  CHECK(established.connection.protocol == Protocol::Tcp);
  CHECK(established.connection.local.port == 40000);
  CHECK(established.connection.remote.port == 443);
  CHECK(test_util::same_endpoint(established.connection.local, local));
  CHECK(test_util::same_endpoint(established.connection.remote, remote));
  CHECK(established.connection.process.instance.pid == 1234);
  CHECK(established.connection.process.instance.start_time_ns == 7'000'000'000ULL);
  CHECK(established.connection.process.exe_path ==
        "\\Device\\HarddiskVolume3\\curl.exe");
  CHECK(established.connection.process.short_name == "curl.exe");
  CHECK(established.connection.completeness == Completeness::Complete);

  const TcpTransition& close = as_tcp(out[1]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.ts_ns == 1200);
  CHECK(close.connection.tcp_state == TcpState::Closed);
  // The entry is retained across close (duplicate closes still find it).
  CHECK(machine.entry_count() == 1);
}

void test_failed_connect_no_entry() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40001);
  const Endpoint remote = make_endpoint(remote_v4, 81);
  const ProcessAttribution attr = resolved_attr(42, 1000, "app.exe");

  // A failed connect emits no opcode 12 (Decision 2, Variant A): no entry is
  // created and data-path events produce no record.
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DataSent, 42, local, remote),
             10, 10, attr, out) == 0);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DataReceived, 42, local, remote),
             20, 20, attr, out) == 0);
  CHECK(machine.entry_count() == 0);
  CHECK(out.empty());

  // An untracked close is still emitted (never-drop).
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 42, local, remote),
             30, 30, attr, out) == 1);
  CHECK(out.size() == 1);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Close);
  CHECK(machine.entry_count() == 0);
}

void test_repeated_establish_swallowed() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40002);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(7, 1000, "app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 7, local, remote),
             100, 100, attr, out) == 1);
  // A second 12 with no intervening close: repeated establishment is
  // swallowed.
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 7, local, remote),
             200, 200, attr, out) == 0);
  CHECK(out.size() == 1);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
}

void test_close_resets_establishment() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40003);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(7, 1000, "app.exe");
  const ProcessAttribution refreshed = resolved_attr(7, 2000, "fresh.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 7, local, remote),
             100, 100, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 7, local, remote),
             200, 200, attr, out) == 1);
  // The close reset established_reported: a fresh 12 after the close
  // re-reports Established and refreshes the stored attribution.
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 7, local, remote),
             300, 300, refreshed, out) == 1);
  CHECK(out.size() == 3);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Close);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[2]).connection.tcp_state == TcpState::Established);
  CHECK(as_tcp(out[2]).connection.process.short_name == "fresh.exe");
  const auto tracked = machine.established_attribution_for(local, remote);
  CHECK(tracked.has_value());
  CHECK(tracked->process.short_name == "fresh.exe");
}

void test_reconnect_reopens_lifecycle() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40004);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(8, 1000, "app.exe");

  // Reconnect shape (Variant A): a retry after the previous lifecycle closed
  // arrives as a fresh ConnectionEstablished (12) — there is no
  // ReconnectAttempted member, and opcode 16 is consumed with no record
  // (untested here per design.md's opcode-16 note).
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 8, local, remote),
             100, 100, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 8, local, remote),
             200, 200, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 8, local, remote),
             300, 300, attr, out) == 1);
  // The re-opened lifecycle dedups its own repeated establishment.
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 8, local, remote),
             400, 400, attr, out) == 0);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 8, local, remote),
             500, 500, attr, out) == 1);

  CHECK(out.size() == 4);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Close);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[2]).connection.tcp_state == TcpState::Established);
  CHECK(as_tcp(out[3]).kind == TcpTransitionKind::Close);
}

void test_duplicate_close_still_reported() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40005);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(9, 1000, "app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 9, local, remote),
             100, 100, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 9, local, remote),
             200, 200, attr, out) == 1);
  // The close did not evict the entry, so the duplicate close is still
  // reported (no close-dedup flag).
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 9, local, remote),
             300, 300, attr, out) == 1);
  CHECK(out.size() == 3);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Close);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Close);
}

void test_family_is_part_of_key() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40006);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  // A v4-mapped-v6 address is its own key: it does not match the IPv4 tuple.
  const Endpoint mapped_local =
      make_endpoint(test_util::ipv4_mapped(10, 0, 0, 5), 40006);
  const Endpoint mapped_remote =
      make_endpoint(test_util::ipv4_mapped(93, 184, 216, 34), 443);
  const ProcessAttribution attr = resolved_attr(12, 1000, "app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 12, local,
                       remote),
             200, 200, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 12, mapped_local,
                       mapped_remote),
             210, 210, attr, out) == 1);
  CHECK(machine.entry_count() == 2);

  // A close on the v4 tuple matches only the v4 entry: the v4-mapped entry
  // stays active (a repeated 12 on it is still swallowed), while the v4
  // entry's close reset its flag (a fresh 12 re-reports Established).
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 12, local, remote),
             220, 220, attr, out) == 1);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 12, mapped_local,
                       mapped_remote),
             230, 230, attr, out) == 0);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 12, local,
                       remote),
             240, 240, attr, out) == 1);
  CHECK(out.size() == 4);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Close);
  CHECK(as_tcp(out[3]).kind == TcpTransitionKind::Established);
}

void test_data_and_udp_receive_consumed() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40007);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(13, 1000, "app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DataSent, 13, local, remote),
             10, 10, attr, out) == 0);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DataReceived, 13, local, remote),
             20, 20, attr, out) == 0);
  CHECK(emit(machine,
             udp_event(NetworkTaskOpcode::UdpDataReceived, 13, local, remote),
             30, 30, attr, out) == 0);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::Unknown, 13, local, remote),
             40, 40, attr, out) == 0);
  CHECK(out.empty());
  CHECK(machine.entry_count() == 0);
}

void test_udp_send_one_record_per_event() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 45000);
  const Endpoint remote = make_endpoint(remote_v4, 53);
  const ProcessAttribution attr = resolved_attr(777, 9'000'000'000ULL,
                                                "C:\\Windows\\System32\\svchost.exe");

  CHECK(emit(machine,
             udp_event(NetworkTaskOpcode::UdpDataSent, 777, local, remote),
             100, 5000, attr, out) == 1);
  // A received datagram in between is consumed and emits nothing.
  CHECK(emit(machine,
             udp_event(NetworkTaskOpcode::UdpDataReceived, 777, local, remote),
             150, 5100, attr, out) == 0);
  CHECK(emit(machine,
             udp_event(NetworkTaskOpcode::UdpDataSent, 777, local, remote),
             200, 5200, attr, out) == 1);
  CHECK(out.size() == 2);

  const UdpDatagram& first = as_udp(out[0]);
  CHECK(first.ts_ns == 5000);
  CHECK(first.connection.protocol == Protocol::Udp);
  CHECK(first.connection.tcp_state == TcpState::Unknown);
  CHECK(first.connection.local.port == 45000);
  CHECK(first.connection.remote.port == 53);
  CHECK(test_util::same_endpoint(first.connection.local, local));
  CHECK(test_util::same_endpoint(first.connection.remote, remote));
  CHECK(first.connection.process.instance.pid == 777);
  CHECK(first.connection.process.instance.start_time_ns == 9'000'000'000ULL);
  CHECK(first.connection.process.short_name == "svchost.exe");
  CHECK(first.connection.completeness == Completeness::Complete);
  CHECK(as_udp(out[1]).ts_ns == 5200);
  // UDP datagrams do not enter the connection table.
  CHECK(machine.entry_count() == 0);
}

void test_events_lost_flush() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40008);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr = resolved_attr(14, 1000, "app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 14, local,
                       remote),
             100, 100, attr, out) == 1);
  CHECK(machine.entry_count() == 1);
  machine.on_events_lost();
  CHECK(machine.entry_count() == 0);
  // A post-loss 12 rebuilds the entry and re-reports Established (the flag
  // state was flushed).
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 14, local,
                       remote),
             200, 200, attr, out) == 1);
  CHECK(machine.entry_count() == 1);
  // A post-loss close on an untracked tuple still emits (never-drop).
  const Endpoint other_local = make_endpoint(local_v4, 40011);
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::DisconnectIssued, 14, other_local,
                       remote),
             250, 250, attr, out) == 1);
  CHECK(out.size() == 3);
  CHECK(as_tcp(out[0]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Established);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Close);
}

void test_eviction_order_and_counters() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  CHECK(ConnectionStateMachine::capacity == 16'384);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution attr =
      resolved_attr(4242, 123'000'000ULL, "filler.exe");

  auto tuple_event = [&](NetworkTaskOpcode opcode, std::uint16_t local_port) {
    return tcp_event(opcode, 4242, make_endpoint(local_v4, local_port), remote);
  };
  auto lookup = [&](std::uint16_t local_port) {
    return machine.established_attribution_for(
        make_endpoint(local_v4, local_port), remote);
  };
  auto emit_quiet = [&](const NetworkTaskEvent& event, std::uint64_t qpc) {
    const std::size_t before = out.size();
    machine.handle(event, qpc, qpc, attr, out);
    return out.size() - before;
  };

  // Two closed entries (12 + 13; ordering timestamp = the close's QPC), newer
  // than the two active entries below so the tier priority is observable
  // independently of age.
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 1), 20) == 1);
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::DisconnectIssued, 1), 30) == 1);
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 2), 21) == 1);
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::DisconnectIssued, 2), 31) == 1);
  // Two active entries (12 only), older than the closed ones (10/11 vs 30/31).
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 3), 10) == 1);
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 4), 11) == 1);

  // Fill the remaining capacity with active entries (12 only), ports 5..16 384,
  // increasing ordering timestamps starting at 1000.
  const std::size_t fillers = ConnectionStateMachine::capacity - 4;
  for (std::size_t i = 0; i < fillers; ++i) {
    const auto port = static_cast<std::uint16_t>(5 + i);
    const std::uint64_t t = 1000 + i;
    CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, port), t) == 1);
  }
  out.clear();
  CHECK(machine.entry_count() == ConnectionStateMachine::capacity);
  CHECK(machine.eviction_counters().evicted_closed == 0);
  CHECK(machine.eviction_counters().evicted_active == 0);

  // 1) Closed entries are evicted first, oldest first — even though the active
  // entries 3/4 are older (10/11 vs 30/31).
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 20001), 90000) == 1);
  CHECK(machine.eviction_counters().evicted_closed == 1);
  CHECK(machine.eviction_counters().evicted_active == 0);
  CHECK(!lookup(1).has_value());
  CHECK(lookup(2).has_value());
  CHECK(machine.entry_count() == ConnectionStateMachine::capacity);

  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 20002), 90001) == 1);
  CHECK(machine.eviction_counters().evicted_closed == 2);
  CHECK(machine.eviction_counters().evicted_active == 0);
  CHECK(!lookup(2).has_value());

  // 2) No closed entries left: the oldest active entries go next, starting
  // with port 3 (ordering 10), then port 4 (ordering 11), then the oldest
  // filler (port 5, ordering 1000).
  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 20003), 90002) == 1);
  CHECK(machine.eviction_counters().evicted_active == 1);
  CHECK(machine.eviction_counters().evicted_closed == 2);
  CHECK(!lookup(3).has_value());
  CHECK(lookup(4).has_value());

  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 20004), 90003) == 1);
  CHECK(machine.eviction_counters().evicted_active == 2);
  CHECK(!lookup(4).has_value());
  CHECK(lookup(5).has_value());

  CHECK(emit_quiet(tuple_event(NetworkTaskOpcode::ConnectionEstablished, 20005), 90004) == 1);
  CHECK(machine.eviction_counters().evicted_active == 3);
  CHECK(machine.eviction_counters().evicted_closed == 2);
  CHECK(!lookup(5).has_value());
  CHECK(lookup(6).has_value());
  CHECK(machine.entry_count() == ConnectionStateMachine::capacity);
}

void test_established_attribution_lookup() {
  ConnectionStateMachine machine;
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(local_v4, 40009);
  const Endpoint remote = make_endpoint(remote_v4, 443);
  const ProcessAttribution first_attr =
      resolved_attr(78, 5'000'000'000ULL, "\\Device\\HarddiskVolume1\\app.exe");

  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 78, local, remote),
             100, 100, first_attr, out) == 1);
  // The stored established-time attribution is readable by the four-tuple even
  // for a lookup with a different PID (socket-outlives-process fallback).
  const auto tracked = machine.established_attribution_for(local, remote);
  CHECK(tracked.has_value());
  CHECK(tracked->resolved);
  CHECK(tracked->process.instance.pid == 78);
  CHECK(tracked->process.instance.start_time_ns == 5'000'000'000ULL);
  CHECK(tracked->process.exe_path == "\\Device\\HarddiskVolume1\\app.exe");
  CHECK(tracked->process.short_name == "app.exe");

  // PID reuse of a tuple: a second establish with a different PID on the same
  // four-tuple; the later establish's attribution wins. The second PID (77) is
  // smaller than the first (78), so map iteration order (PID ascending) does
  // not coincide with latest-QPC order: only the QPC tie-break yields 77.
  const ProcessAttribution second_attr =
      resolved_attr(77, 6'000'000'000ULL, "\\Device\\HarddiskVolume1\\next.exe");
  CHECK(emit(machine,
             tcp_event(NetworkTaskOpcode::ConnectionEstablished, 77, local, remote),
             200, 200, second_attr, out) == 1);
  const auto latest = machine.established_attribution_for(local, remote);
  CHECK(latest.has_value());
  CHECK(latest->resolved);
  CHECK(latest->process.instance.pid == 77);
  CHECK(latest->process.instance.start_time_ns == 6'000'000'000ULL);
  CHECK(latest->process.exe_path == "\\Device\\HarddiskVolume1\\next.exe");
  CHECK(latest->process.short_name == "next.exe");

  CHECK(!machine
             .established_attribution_for(make_endpoint(local_v4, 40010), remote)
             .has_value());
}

void test_unattributed_attribution_shape() {
  const ProcessAttribution unattributed = unattributed_attribution();
  CHECK(!unattributed.resolved);
  CHECK(unattributed.completeness == Completeness::ProcessExited);
  CHECK(unattributed.process.instance.pid == 0);
  CHECK(unattributed.process.instance.start_time_ns == 0);
  CHECK(unattributed.process.exe_path.empty());
  CHECK(unattributed.process.short_name.empty());
}

}  // namespace

int main() {
  test_full_lifecycle();
  test_failed_connect_no_entry();
  test_repeated_establish_swallowed();
  test_close_resets_establishment();
  test_reconnect_reopens_lifecycle();
  test_duplicate_close_still_reported();
  test_family_is_part_of_key();
  test_data_and_udp_receive_consumed();
  test_udp_send_one_record_per_event();
  test_events_lost_flush();
  test_eviction_order_and_counters();
  test_established_attribution_lookup();
  test_unattributed_attribution_shape();
  return 0;
}
