// SPDX-License-Identifier: Apache-2.0
// Task 2.3: attribution output + socket-outlives-process fallback. Covers the
// shared quantise_creation_time exact values, basename short_name, the three
// close-fallback branches (cache hit, tuple-correlation, pid-0 ProcessExited),
// unresolvable attempt/accept/UDP records (never dropped), QPC ->
// QueryInterruptTime ts translation through the injected anchor, the
// monotonic clamp, re-anchoring, and the pipeline's process-event /
// EventsLost / housekeeping wiring.
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "etw_pipeline.hpp"
#include "process_identity.hpp"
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
using synsight::windows10::EtwPipeline;
using synsight::windows10::NetworkTaskEvent;
using synsight::windows10::NetworkTaskOpcode;
using synsight::windows10::ProcessEvent;
using synsight::windows10::quantise_creation_time;
using synsight::windows10::start_time_quantum_ns;

constexpr std::uint64_t ten_mhz = 10'000'000ULL;
constexpr std::uint64_t qpc0 = 1'000'000'000ULL;
constexpr std::uint64_t it0 = 5'000'000'000ULL;
// Provisional W = 15 s at 10 MHz.
constexpr std::uint64_t window_ticks = 15ULL * ten_mhz;

// The spike exp-4 FILETIME (findings.md): 2026-12-17 00:25:44.315154800Z,
// quantised to the 10 ms quantum.
constexpr std::uint64_t spike_create_time = 134419407443151548ULL;
constexpr std::uint64_t spike_start_ns = 1'797'467'144'310'000'000ULL;
const std::string curl_image = "\\Device\\HarddiskVolume3\\curl.exe";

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

ProcessEvent process_event(std::uint32_t event_id, std::int32_t pid,
                           std::uint64_t sequence_number,
                           std::uint64_t create_time_100ns,
                           const std::string& image_name) {
  ProcessEvent event;
  event.event_id = event_id;
  event.pid = pid;
  event.process_sequence_number = sequence_number;
  event.create_time_100ns = create_time_100ns;
  event.image_name = image_name;
  return event;
}

const TcpTransition& as_tcp(const BackendRecord& record) {
  return std::get<TcpTransition>(record);
}

const UdpDatagram& as_udp(const BackendRecord& record) {
  return std::get<UdpDatagram>(record);
}

void test_quantise_creation_time_values() {
  CHECK(start_time_quantum_ns == 10'000'000ULL);
  // The 1601 -> 1970 FILETIME offset maps to Unix epoch 0 (quantised 0).
  CHECK(quantise_creation_time(116444736000000000ULL) == 0);
  CHECK(quantise_creation_time(116444736000000001ULL) == 0);

  // Quantised-down boundary: the finest FILETIME step below 10 ms
  // (unix ns 9 999 900) floors to 0; the exact 10 ms boundary is unchanged.
  CHECK(quantise_creation_time(116444736000099999ULL) == 0);
  CHECK(quantise_creation_time(116444736000100000ULL) == 10'000'000ULL);
  CHECK(quantise_creation_time(116444736000100001ULL) == 10'000'000ULL);
  CHECK(quantise_creation_time(116444736000199999ULL) == 10'000'000ULL);

  // Values already on a quantum boundary pass through unchanged.
  CHECK(quantise_creation_time(116444736001000000ULL) == 100'000'000ULL);
  CHECK(quantise_creation_time(116444736009999999ULL) == 990'000'000ULL);

  // The spike exp-4 FILETIME.
  CHECK(quantise_creation_time(spike_create_time) == spike_start_ns);
}

void test_close_cache_hit_attribution() {
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  // Attempt before the process is known: emitted with the pid-0 mark (never
  // dropped), and the state-machine entry stores that attempt-time mark.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 1234, local, remote), qpc0,
      out);
  CHECK(out.size() == 1);
  const TcpTransition& attempt = as_tcp(out[0]);
  CHECK(attempt.kind == TcpTransitionKind::Attempt);
  CHECK(attempt.ts_ns == it0);
  CHECK(attempt.connection.process.instance.pid == 0);
  CHECK(attempt.connection.process.instance.start_time_ns == 0);
  CHECK(attempt.connection.process.exe_path.empty());
  CHECK(attempt.connection.process.short_name.empty());
  CHECK(attempt.connection.completeness == Completeness::ProcessExited);

  // Now the process becomes known (seed lower bound = session-start qpc0).
  // Branch (a): the close's payload PID resolves in the cache at the close's
  // QPC, so normal attribution wins over the attempt-time pid-0 mark.
  pipeline.seed_process(1234, spike_create_time, curl_image);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 1234, local, remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 2);
  const TcpTransition& close = as_tcp(out[1]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.connection.tcp_state == TcpState::Closed);
  CHECK(close.connection.process.instance.pid == 1234);
  CHECK(close.connection.process.instance.start_time_ns == spike_start_ns);
  CHECK(close.connection.process.exe_path == curl_image);
  CHECK(close.connection.process.short_name == "curl.exe");
  CHECK(close.connection.completeness == Completeness::Complete);
  CHECK(close.ts_ns == it0 + 100'000'000ULL);
}

void test_close_tuple_correlation_fallback() {
  // Branch (b), same payload PID: the cache no longer contains the close's
  // QPC (past Stop + W), but the tuple's state-machine entry carries the
  // attempt-time attribution, and the close is emitted with it.
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  pipeline.seed_process(4242, spike_create_time, curl_image);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 4242, local, remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 1);
  const TcpTransition& attempt = as_tcp(out[0]);
  CHECK(attempt.connection.process.instance.pid == 4242);
  CHECK(attempt.connection.process.instance.start_time_ns == spike_start_ns);
  CHECK(attempt.connection.process.exe_path == curl_image);
  CHECK(attempt.connection.process.short_name == "curl.exe");

  pipeline.ingest_process_event(
      process_event(2, 4242, 1, spike_create_time, curl_image),
      qpc0 + 2'000'000ULL);
  const std::uint64_t close_qpc = qpc0 + 2'000'000ULL + window_ticks + 1;
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 4242, local, remote),
      close_qpc, out);
  CHECK(out.size() == 2);
  const TcpTransition& close = as_tcp(out[1]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.connection.process.instance.pid == 4242);
  CHECK(close.connection.process.instance.start_time_ns == spike_start_ns);
  CHECK(close.connection.process.exe_path == curl_image);
  CHECK(close.connection.process.short_name == "curl.exe");
  CHECK(close.connection.completeness == Completeness::Complete);
  // delta = 152 000 001 ticks at 10 MHz = 15.2000001 s in ns.
  CHECK(close.ts_ns == it0 + 15'200'000'100ULL);

  // Branch (b) with an unresolvable payload PID (0): the five-tuple lookup
  // would miss, but four-tuple correlation finds the tracked attempt.
  EtwPipeline pipeline_zero_pid;
  pipeline_zero_pid.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out_zero;
  const Endpoint local2 = make_endpoint(test_util::ipv4(10, 0, 0, 6), 40001);
  const Endpoint remote2 = make_endpoint(test_util::ipv4(198, 51, 100, 7), 8443);
  const std::string tool_image = "\\Device\\HarddiskVolume1\\tool.exe";

  pipeline_zero_pid.seed_process(777, spike_create_time, tool_image);
  pipeline_zero_pid.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 777, local2, remote2),
      qpc0 + 1'000'000ULL, out_zero);
  pipeline_zero_pid.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 0, local2, remote2),
      qpc0 + 2'000'000ULL, out_zero);
  CHECK(out_zero.size() == 2);
  const TcpTransition& close_zero = as_tcp(out_zero[1]);
  CHECK(close_zero.kind == TcpTransitionKind::Close);
  CHECK(close_zero.connection.process.instance.pid == 777);
  CHECK(close_zero.connection.process.instance.start_time_ns == spike_start_ns);
  CHECK(close_zero.connection.process.exe_path == tool_image);
  CHECK(close_zero.connection.process.short_name == "tool.exe");
  CHECK(close_zero.connection.completeness == Completeness::Complete);
}

void test_close_unattributed_fallback() {
  // Branch (c): PID unresolvable and the tuple untracked -> emitted with pid 0
  // + ProcessExited, record still emitted (never dropped), marked not guessed.
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 9999, local, remote),
      qpc0 + 2'000'000ULL, out);
  CHECK(out.size() == 1);
  const TcpTransition& close = as_tcp(out[0]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.connection.tcp_state == TcpState::Closed);
  CHECK(close.connection.process.instance.pid == 0);
  CHECK(close.connection.process.instance.start_time_ns == 0);
  CHECK(close.connection.process.exe_path.empty());
  CHECK(close.connection.process.short_name.empty());
  CHECK(close.connection.completeness == Completeness::ProcessExited);
  CHECK(close.ts_ns == it0 + 200'000'000ULL);
}

void test_unresolvable_attempt_accept_udp() {
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  // Unresolvable attempt: emitted with the pid-0 mark, never dropped.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 555, local, remote), qpc0,
      out);
  CHECK(out.size() == 1);
  const TcpTransition& attempt = as_tcp(out[0]);
  CHECK(attempt.kind == TcpTransitionKind::Attempt);
  CHECK(attempt.connection.tcp_state == TcpState::SynSent);
  CHECK(attempt.connection.process.instance.pid == 0);
  CHECK(attempt.connection.process.instance.start_time_ns == 0);
  CHECK(attempt.connection.process.exe_path.empty());
  CHECK(attempt.connection.process.short_name.empty());
  CHECK(attempt.connection.completeness == Completeness::ProcessExited);
  CHECK(attempt.ts_ns == it0);

  // The accept is still annotated by the attempt's payload PID (the key is
  // the payload PID, not the attributed pid 0); unresolvable -> pid-0 mark.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAccepted, 555, local, remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 2);
  const TcpTransition& established = as_tcp(out[1]);
  CHECK(established.kind == TcpTransitionKind::Established);
  CHECK(established.connection.process.instance.pid == 0);
  CHECK(established.connection.completeness == Completeness::ProcessExited);
  CHECK(established.ts_ns == it0 + 100'000'000ULL);

  // Unresolvable UDP send: emitted marked, one datagram record.
  const Endpoint udp_local = make_endpoint(test_util::ipv4(10, 0, 0, 9), 53000);
  const Endpoint udp_remote = make_endpoint(test_util::ipv4(8, 8, 8, 8), 53);
  pipeline.ingest_network_event(
      udp_event(NetworkTaskOpcode::UdpDataSent, 556, udp_local, udp_remote),
      qpc0 + 1'500'000ULL, out);
  CHECK(out.size() == 3);
  const UdpDatagram& datagram = as_udp(out[2]);
  CHECK(datagram.connection.protocol == Protocol::Udp);
  CHECK(datagram.connection.tcp_state == TcpState::Unknown);
  CHECK(datagram.connection.process.instance.pid == 0);
  CHECK(datagram.connection.process.instance.start_time_ns == 0);
  CHECK(datagram.connection.process.exe_path.empty());
  CHECK(datagram.connection.process.short_name.empty());
  CHECK(datagram.connection.completeness == Completeness::ProcessExited);
  CHECK(datagram.ts_ns == it0 + 150'000'000ULL);

  // Close of the tracked-but-unattributed tuple: tuple fallback yields the
  // attempt-time pid-0 mark and the close is still emitted.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 555, local, remote),
      qpc0 + 2'000'000ULL, out);
  CHECK(out.size() == 4);
  const TcpTransition& close = as_tcp(out[3]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.connection.process.instance.pid == 0);
  CHECK(close.connection.completeness == Completeness::ProcessExited);
}

void test_pid0_payload_never_resolves_via_cache() {
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint tracked_local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  // A PID-0 seed entry is present (System Idle is normally in
  // SystemProcessInformation), plus the real tracked process.
  pipeline.seed_process(0, 116444736000000000ULL, "System Idle Process");
  pipeline.seed_process(1234, spike_create_time, curl_image);

  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 1234, tracked_local,
                remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 1);
  CHECK(as_tcp(out[0]).connection.process.instance.pid == 1234);

  // Close with payload PID 0 on the tracked tuple: payload PID 0 never
  // resolves via the cache, so tuple-correlation supplies the attempt-time
  // 1234 attribution — not the PID-0 seed's identity.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 0, tracked_local, remote),
      qpc0 + 2'000'000ULL, out);
  CHECK(out.size() == 2);
  const TcpTransition& close = as_tcp(out[1]);
  CHECK(close.kind == TcpTransitionKind::Close);
  CHECK(close.connection.process.instance.pid == 1234);
  CHECK(close.connection.process.instance.start_time_ns == spike_start_ns);
  CHECK(close.connection.process.exe_path == curl_image);
  CHECK(close.connection.process.short_name == "curl.exe");
  CHECK(close.connection.completeness == Completeness::Complete);

  // Attempt / accept / UDP with payload PID 0 get the pid-0 mark, not the
  // PID-0 seed's identity.
  const Endpoint zero_local = make_endpoint(test_util::ipv4(10, 0, 0, 7), 40002);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 0, zero_local, remote),
      qpc0 + 3'000'000ULL, out);
  CHECK(out.size() == 3);
  const TcpTransition& zero_attempt = as_tcp(out[2]);
  CHECK(zero_attempt.kind == TcpTransitionKind::Attempt);
  CHECK(zero_attempt.connection.process.instance.pid == 0);
  CHECK(zero_attempt.connection.process.instance.start_time_ns == 0);
  CHECK(zero_attempt.connection.process.exe_path.empty());
  CHECK(zero_attempt.connection.process.short_name.empty());
  CHECK(zero_attempt.connection.completeness == Completeness::ProcessExited);

  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAccepted, 0, zero_local, remote),
      qpc0 + 4'000'000ULL, out);
  CHECK(out.size() == 4);
  const TcpTransition& zero_established = as_tcp(out[3]);
  CHECK(zero_established.kind == TcpTransitionKind::Established);
  CHECK(zero_established.connection.process.instance.pid == 0);
  CHECK(zero_established.connection.process.instance.start_time_ns == 0);
  CHECK(zero_established.connection.process.exe_path.empty());
  CHECK(zero_established.connection.process.short_name.empty());
  CHECK(zero_established.connection.completeness == Completeness::ProcessExited);

  const Endpoint udp_local = make_endpoint(test_util::ipv4(10, 0, 0, 8), 53001);
  pipeline.ingest_network_event(
      udp_event(NetworkTaskOpcode::UdpDataSent, 0, udp_local, remote),
      qpc0 + 5'000'000ULL, out);
  CHECK(out.size() == 5);
  const UdpDatagram& zero_udp = as_udp(out[4]);
  CHECK(zero_udp.connection.process.instance.pid == 0);
  CHECK(zero_udp.connection.process.instance.start_time_ns == 0);
  CHECK(zero_udp.connection.process.exe_path.empty());
  CHECK(zero_udp.connection.process.short_name.empty());
  CHECK(zero_udp.connection.completeness == Completeness::ProcessExited);
}

void test_ts_translation_clamp_and_reanchor() {
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  // Attempt at delta 0 -> IT0.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 1, local, remote), qpc0,
      out);
  CHECK(out.size() == 1);
  CHECK(as_tcp(out[0]).ts_ns == it0);

  // A consumed event at delta 0.5 s does not emit and must not advance
  // last_emitted (0.5 s at 10 MHz = 5 000 000 ticks).
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DataSent, 1, local, remote),
      qpc0 + 5'000'000ULL, out);
  CHECK(out.size() == 1);

  // Accept at delta 0.2 s -> IT0 + 200 ms (not clamped to the consumed 0.5 s).
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAccepted, 1, local, remote),
      qpc0 + 2'000'000ULL, out);
  CHECK(out.size() == 2);
  CHECK(as_tcp(out[1]).ts_ns == it0 + 200'000'000ULL);

  // Close at an earlier QPC (delta 0.1 s) is clamped non-decreasing to the
  // previous emitted timestamp.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 1, local, remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 3);
  CHECK(as_tcp(out[2]).ts_ns == it0 + 200'000'000ULL);

  // Re-anchor: set_anchor again moves the linear map for subsequent events
  // and does not reset last_emitted. New anchor at delta 0.3 s.
  pipeline.set_anchor(qpc0 + 3'000'000ULL, it0 + 300'000'000ULL, ten_mhz);
  const Endpoint local2 = make_endpoint(test_util::ipv4(10, 0, 0, 6), 40001);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 2, local2, remote),
      qpc0 + 4'000'000ULL, out);
  CHECK(out.size() == 4);
  CHECK(as_tcp(out[3]).ts_ns == it0 + 400'000'000ULL);

  // An event whose translation lands below last_emitted still clamps.
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::DisconnectIssued, 2, local2, remote),
      qpc0 + 2'000'000ULL, out);
  CHECK(out.size() == 5);
  CHECK(as_tcp(out[4]).ts_ns == it0 + 400'000'000ULL);
}

void test_process_event_wiring_events_lost_and_housekeeping() {
  EtwPipeline pipeline;
  pipeline.set_anchor(qpc0, it0, ten_mhz);
  std::vector<BackendRecord> out;
  const Endpoint local = make_endpoint(test_util::ipv4(10, 0, 0, 5), 40000);
  const Endpoint remote = make_endpoint(test_util::ipv4(93, 184, 216, 34), 443);

  // ingest_process_event routes EventID 1 (start) into the cache.
  pipeline.ingest_process_event(
      process_event(1, 800, 7, spike_create_time, curl_image),
      qpc0 + 500'000ULL);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 800, local, remote),
      qpc0 + 1'000'000ULL, out);
  CHECK(out.size() == 1);
  CHECK(as_tcp(out[0]).connection.process.instance.pid == 800);
  CHECK(as_tcp(out[0]).connection.process.short_name == "curl.exe");

  // EventsLost flushes the attempt table: an accept after the loss is dropped
  // until a post-loss attempt re-annotates the tuple.
  pipeline.on_events_lost();
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAccepted, 800, local, remote),
      qpc0 + 1'500'000ULL, out);
  CHECK(out.size() == 1);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAttempted, 800, local, remote),
      qpc0 + 2'000'000ULL, out);
  pipeline.ingest_network_event(
      tcp_event(NetworkTaskOpcode::ConnectionAccepted, 800, local, remote),
      qpc0 + 2'500'000ULL, out);
  CHECK(out.size() == 3);
  CHECK(as_tcp(out[1]).kind == TcpTransitionKind::Attempt);
  CHECK(as_tcp(out[2]).kind == TcpTransitionKind::Established);

  // EventID 2 (stop) plus housekeeping reaps the tombstone past Stop + W.
  const std::uint64_t stop_qpc = qpc0 + 3'000'000ULL;
  pipeline.ingest_process_event(
      process_event(2, 800, 7, spike_create_time, curl_image), stop_qpc);
  CHECK(pipeline.process_cache().candidate_count(800) == 1);
  CHECK(pipeline.housekeeping(stop_qpc + window_ticks) == 0);
  CHECK(pipeline.housekeeping(stop_qpc + window_ticks + 1) == 1);
  CHECK(pipeline.process_cache().candidate_count(800) == 0);
}

}  // namespace

int main() {
  test_quantise_creation_time_values();
  test_close_cache_hit_attribution();
  test_close_tuple_correlation_fallback();
  test_close_unattributed_fallback();
  test_unresolvable_attempt_accept_udp();
  test_pid0_payload_never_resolves_via_cache();
  test_ts_translation_clamp_and_reanchor();
  test_process_event_wiring_events_lost_and_housekeeping();
  return 0;
}
