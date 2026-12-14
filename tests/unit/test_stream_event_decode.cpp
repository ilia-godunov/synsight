// SPDX-License-Identifier: Apache-2.0
// Task 4.1 + 4.2 (unit): the BPF wire event projection — canned
// synsight_event samples decoded into BackendRecords, with the layout pinned
// by static_asserts (the wire format both sides share through
// synsight_bpf.h) and the stream attribution injected.
#include <netinet/tcp.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

#include "stream_attribution.hpp"
#include "stream_event.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::Completeness;
using synsight::Protocol;
using synsight::TcpState;
using synsight::detail::BackendRecord;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::UdpDatagram;
using synsight::linux::ExecCacheEntry;
using synsight::linux::RealProcFs;
using synsight::linux::StreamAttributor;
using synsight::linux::decode_stream_event;

constexpr std::uint64_t tick = 10'000'000;
constexpr std::uint64_t quantum = 10'000'000;

// The wire layout is the contract between the BPF program and the decode:
// pin every field offset and the total size.
static_assert(sizeof(synsight_event) == 68);
static_assert(offsetof(synsight_event, kind) == 0);
static_assert(offsetof(synsight_event, family) == 4);
static_assert(offsetof(synsight_event, sport) == 6);
static_assert(offsetof(synsight_event, dport) == 8);
static_assert(offsetof(synsight_event, tcp_state) == 10);
static_assert(offsetof(synsight_event, ts_ns) == 12);
static_assert(offsetof(synsight_event, pid) == 20);
static_assert(offsetof(synsight_event, start_boottime_ns) == 28);
static_assert(offsetof(synsight_event, saddr) == 36);
static_assert(offsetof(synsight_event, daddr) == 52);

// The stub attributor lives over an empty fixture tree: the cache answers
// for every non-zero pid, and a pid-0 event (attribution failed on the BPF
// side) falls through to /proc — which is empty — and gets the ProcessExited
// mark, exercising the fallback in the decode path too.
class EmptyFixture {
 public:
  EmptyFixture() {
    root_ = std::filesystem::temp_directory_path() /
            ("synsight-decode-" + std::to_string(::getpid()));
    std::filesystem::create_directories(root_);
  }
  ~EmptyFixture() {
    std::error_code error;
    std::filesystem::remove_all(root_, error);
  }
  const std::filesystem::path& root() const { return root_; }

 private:
  std::filesystem::path root_;
};

StreamAttributor stub_attributor() {
  static EmptyFixture fixture;
  static RealProcFs proc(fixture.root());
  return StreamAttributor(
      [](std::int32_t pid, std::uint64_t start_boottime_ns)
          -> std::optional<ExecCacheEntry> {
        if (pid == 0) {
          return std::nullopt;  // attribution failed on the BPF side
        }
        return ExecCacheEntry{"/opt/stub-app", false};
      },
      proc, tick, quantum);
}

synsight_event make_event(std::uint32_t kind, std::uint16_t family, std::uint64_t ts,
                          std::int32_t pid, std::uint64_t start_boottime) {
  synsight_event event{};
  event.kind = kind;
  event.family = family;
  event.ts_ns = ts;
  event.pid = static_cast<__u32>(pid);
  event.start_boottime_ns = start_boottime;
  return event;
}

void fill_v4(synsight_event& event, std::uint16_t sport, std::uint16_t dport,
             std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
             std::uint8_t w, std::uint8_t x, std::uint8_t y, std::uint8_t z) {
  event.sport = sport;
  event.dport = dport;
  const std::uint8_t src[4] = {a, b, c, d};
  const std::uint8_t dst[4] = {w, x, y, z};
  std::memcpy(event.saddr, src, 4);
  std::memcpy(event.daddr, dst, 4);
}

void test_tcp_attempt_v4() {
  synsight_event event =
      make_event(SYNSIGHT_EV_TCP_ATTEMPT, SYNSIGHT_FAMILY_INET, 1'234'567'890, 100,
                 123456ull * tick + 5'000'000);
  event.tcp_state = TCP_SYN_SENT;
  fill_v4(event, 44001, 443, 10, 0, 0, 5, 93, 184, 216, 34);
  const std::optional<BackendRecord> record = decode_stream_event(event, stub_attributor());
  CHECK(record.has_value());
  const auto* transition = std::get_if<TcpTransition>(&*record);
  CHECK(transition != nullptr);
  CHECK(transition->kind == TcpTransitionKind::Attempt);
  CHECK(transition->ts_ns == 1'234'567'890);
  const synsight::ConnectionInfo& connection = transition->connection;
  CHECK(connection.protocol == Protocol::Tcp);
  CHECK(connection.tcp_state == TcpState::SynSent);
  CHECK(connection.local.address.family == AddressFamily::Ipv4);
  CHECK(test_util::same_address(connection.local.address, test_util::ipv4(10, 0, 0, 5)));
  CHECK(connection.local.port == 44001);
  CHECK(test_util::same_address(connection.remote.address,
                                          test_util::ipv4(93, 184, 216, 34)));
  CHECK(connection.remote.port == 443);
  CHECK(connection.process.instance.pid == 100);
  CHECK(connection.process.instance.start_time_ns == 123456ull * tick);  // quantised
  CHECK(connection.process.exe_path == "/opt/stub-app");
  CHECK(connection.process.short_name == "stub-app");
  CHECK(connection.completeness == Completeness::Complete);
}

void test_tcp_close_v6() {
  synsight_event event =
      make_event(SYNSIGHT_EV_TCP_CLOSE, SYNSIGHT_FAMILY_INET6, 987'654'321, 200,
                 2000ull * tick);
  event.tcp_state = TCP_FIN_WAIT1;  // a graceful teardown start
  event.sport = 55000;
  event.dport = 8080;
  const std::uint8_t src[16] = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  const std::uint8_t dst[16] = {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  std::memcpy(event.saddr, src, 16);
  std::memcpy(event.daddr, dst, 16);
  const std::optional<BackendRecord> record = decode_stream_event(event, stub_attributor());
  CHECK(record.has_value());
  const auto* transition = std::get_if<TcpTransition>(&*record);
  CHECK(transition != nullptr);
  CHECK(transition->kind == TcpTransitionKind::Close);
  const synsight::ConnectionInfo& connection = transition->connection;
  CHECK(connection.tcp_state == TcpState::FinWait1);  // the entered state
  CHECK(connection.local.address.family == AddressFamily::Ipv6);
  CHECK(connection.remote.port == 8080);
}

void test_tcp_established_v4_mapped_keeps_canonical_form() {
  // An IPv4-mapped ::ffff:127.0.0.1 stays canonical (connection.hpp): family
  // Ipv6 with the mapped bytes — represented without loss.
  synsight_event event =
      make_event(SYNSIGHT_EV_TCP_ESTABLISHED, SYNSIGHT_FAMILY_INET6, 5, 300, 3000ull * tick);
  event.tcp_state = TCP_ESTABLISHED;
  event.sport = 12345;
  event.dport = 53;
  const std::uint8_t mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
  std::memcpy(event.saddr, mapped, 16);
  std::memcpy(event.daddr, mapped, 16);
  const std::optional<BackendRecord> record = decode_stream_event(event, stub_attributor());
  CHECK(record.has_value());
  const auto* transition = std::get_if<TcpTransition>(&*record);
  CHECK(transition != nullptr);
  CHECK(transition->kind == TcpTransitionKind::Established);
  const synsight::ConnectionInfo& connection = transition->connection;
  CHECK(connection.tcp_state == TcpState::Established);
  CHECK(connection.local.address.family == AddressFamily::Ipv6);
  CHECK(test_util::same_address(connection.local.address,
                                          test_util::ipv4_mapped(127, 0, 0, 1)));
}

void test_udp_datagram_v4() {
  synsight_event event =
      make_event(SYNSIGHT_EV_UDP_DATAGRAM, SYNSIGHT_FAMILY_INET, 7, 400, 4000ull * tick + 1);
  fill_v4(event, 43000, 53, 192, 168, 1, 10, 8, 8, 8, 8);
  const std::optional<BackendRecord> record = decode_stream_event(event, stub_attributor());
  CHECK(record.has_value());
  const auto* datagram = std::get_if<UdpDatagram>(&*record);
  CHECK(datagram != nullptr);
  CHECK(datagram->ts_ns == 7);
  const synsight::ConnectionInfo& connection = datagram->connection;
  CHECK(connection.protocol == Protocol::Udp);
  CHECK(connection.tcp_state == TcpState::Unknown);
  CHECK(connection.local.port == 43000);
  CHECK(connection.remote.port == 53);
  CHECK(test_util::same_address(connection.remote.address,
                                          test_util::ipv4(8, 8, 8, 8)));
}

void test_unknown_kind_and_family_defended() {
  synsight_event event = make_event(99, SYNSIGHT_FAMILY_INET, 1, 1, 1);
  CHECK(!decode_stream_event(event, stub_attributor()).has_value());
  event.kind = SYNSIGHT_EV_UDP_DATAGRAM;
  event.family = 42;  // neither AF_INET nor AF_INET6
  CHECK(!decode_stream_event(event, stub_attributor()).has_value());
}

void test_zero_identity_is_marked() {
  // Attribution failed on the BPF side (pid 0): the record is delivered with
  // the completeness mark, never dropped (SS-2's rule on the stream path).
  synsight_event event = make_event(SYNSIGHT_EV_UDP_DATAGRAM, SYNSIGHT_FAMILY_INET, 9, 0, 0);
  fill_v4(event, 1, 2, 127, 0, 0, 1, 127, 0, 0, 1);
  const std::optional<BackendRecord> record = decode_stream_event(event, stub_attributor());
  CHECK(record.has_value());
  const auto* datagram = std::get_if<UdpDatagram>(&*record);
  CHECK(datagram != nullptr);
  const synsight::ConnectionInfo& connection = datagram->connection;
  CHECK(connection.process.instance.pid == 0);
  CHECK(connection.process.exe_path.empty());
  CHECK((static_cast<std::uint8_t>(connection.completeness) &
         static_cast<std::uint8_t>(Completeness::ProcessExited)) != 0);
}

}  // namespace

int main() {
  test_tcp_attempt_v4();
  test_tcp_close_v6();
  test_tcp_established_v4_mapped_keeps_canonical_form();
  test_udp_datagram_v4();
  test_unknown_kind_and_family_defended();
  test_zero_identity_is_marked();
  return 0;
}
