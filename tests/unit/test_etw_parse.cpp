// SPDX-License-Identifier: Apache-2.0
// Task 1.1: the KERNEL_NETWORK_TASK_TCPIP / KERNEL_NETWORK_TASK_UDPIP payload
// decoders are pure functions of bytes -> records, unit-tested against
// hand-built byte fixtures (byte-stable, endian-explicit — no host structs, no
// memcpy). Covers every opcode (6 TCP + 2 UDP) x both families (28- and
// 52-byte payloads), the network-order port swap, LE pid, IPv4-mapped-v6
// canonical preservation, unknown opcodes, truncation and length rejection.
#include <cstdint>
#include <initializer_list>
#include <span>
#include <vector>

#include "etw_parse.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::IpAddress;
using synsight::Protocol;
using synsight::windows10::decode_tcpip_event;
using synsight::windows10::decode_udpip_event;
using synsight::windows10::NetworkTaskOpcode;

// --- Byte-blob builders (byte-stable, endian-explicit) ------------------------

void append_u16_le(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
}

void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

// Port in network byte order (big-endian on the wire). E.g. port 0x1234 ->
// bytes {0x12, 0x34}; a naive LE read of those two bytes gives 0x3412.
void append_net_port(std::vector<std::uint8_t>& out, std::uint16_t port) {
  out.push_back(static_cast<std::uint8_t>((port >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>(port & 0xff));
}

// Address octets in order (in_addr / in6_addr format: the memory bytes ARE the
// address), zero-padded to `width`.
void append_address(std::vector<std::uint8_t>& out,
                    std::initializer_list<std::uint8_t> octets, std::size_t width) {
  std::size_t count = 0;
  for (const std::uint8_t byte : octets) {
    if (count >= width) {
      break;
    }
    out.push_back(byte);
    ++count;
  }
  while (count < width) {
    out.push_back(0);
    ++count;
  }
}

// One IPv4 NETWORK_PACKET payload (28 bytes): size u32 LE, PID u32 LE,
// daddr[4], saddr[4], dport (network order), sport (network order), seqnum u32
// LE, connid u32 LE. size/seqnum/connid are non-zero by default so the fixture
// also proves ignored fields do not disturb the decode.
std::vector<std::uint8_t> make_payload_v4(std::uint32_t pid,
                                          std::initializer_list<std::uint8_t> daddr,
                                          std::initializer_list<std::uint8_t> saddr,
                                          std::uint16_t dport, std::uint16_t sport,
                                          std::uint32_t size = 0xdeadbeef,
                                          std::uint32_t seqnum = 0xfeedface,
                                          std::uint32_t connid = 0xcafebabe) {
  std::vector<std::uint8_t> out;
  append_u32_le(out, size);
  append_u32_le(out, pid);
  append_address(out, daddr, 4);
  append_address(out, saddr, 4);
  append_net_port(out, dport);
  append_net_port(out, sport);
  append_u32_le(out, seqnum);
  append_u32_le(out, connid);
  return out;
}

// One IPv6 NETWORK_PACKET_V6 payload (52 bytes): size u32 LE, PID u32 LE,
// daddr[16], saddr[16], dport (network order), sport (network order), seqnum
// u32 LE, connid u32 LE.
std::vector<std::uint8_t> make_payload_v6(std::uint32_t pid,
                                          std::initializer_list<std::uint8_t> daddr,
                                          std::initializer_list<std::uint8_t> saddr,
                                          std::uint16_t dport, std::uint16_t sport,
                                          std::uint32_t size = 0xdeadbeef,
                                          std::uint32_t seqnum = 0xfeedface,
                                          std::uint32_t connid = 0xcafebabe) {
  std::vector<std::uint8_t> out;
  append_u32_le(out, size);
  append_u32_le(out, pid);
  append_address(out, daddr, 16);
  append_address(out, saddr, 16);
  append_net_port(out, dport);
  append_net_port(out, sport);
  append_u32_le(out, seqnum);
  append_u32_le(out, connid);
  return out;
}

// --- Assertion helpers ---------------------------------------------------------

bool address_bytes_equal(const IpAddress& address,
                         std::initializer_list<std::uint8_t> expected) {
  std::size_t i = 0;
  for (const std::uint8_t byte : expected) {
    if (i >= address.bytes.size() || address.bytes[i] != byte) {
      return false;
    }
    ++i;
  }
  return true;
}

// --- Tests ---------------------------------------------------------------------

void test_tcp_opcodes_both_families() {
  struct OpcodeCase {
    std::uint8_t opcode;
    NetworkTaskOpcode expected;
  };
  const OpcodeCase cases[] = {
      {10, NetworkTaskOpcode::ConnectionAttempted},
      {11, NetworkTaskOpcode::ConnectionAccepted},
      {12, NetworkTaskOpcode::DataSent},
      {13, NetworkTaskOpcode::DataReceived},
      {14, NetworkTaskOpcode::DisconnectIssued},
      {15, NetworkTaskOpcode::ReconnectAttempted},
  };
  const std::initializer_list<std::uint8_t> local_v6 = {
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  const std::initializer_list<std::uint8_t> remote_v6 = {
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

  for (const OpcodeCase& item : cases) {
    const std::vector<std::uint8_t> payload_v4 =
        make_payload_v4(0x01020304, {198, 51, 100, 7}, {192, 0, 2, 1}, 443, 0x1234);
    CHECK(payload_v4.size() == 28);
    const auto decoded_v4 =
        decode_tcpip_event(item.opcode, std::span<const std::uint8_t>(payload_v4));
    CHECK(decoded_v4.has_value());
    CHECK(decoded_v4->opcode == item.expected);
    CHECK(decoded_v4->protocol == Protocol::Tcp);
    CHECK(decoded_v4->pid == 0x01020304);
    CHECK(decoded_v4->local.address.family == AddressFamily::Ipv4);
    CHECK(decoded_v4->remote.address.family == AddressFamily::Ipv4);
    CHECK(address_bytes_equal(decoded_v4->local.address, {192, 0, 2, 1}));
    CHECK(address_bytes_equal(decoded_v4->remote.address, {198, 51, 100, 7}));
    CHECK(decoded_v4->local.port == 0x1234);
    CHECK(decoded_v4->remote.port == 443);

    const std::vector<std::uint8_t> payload_v6 =
        make_payload_v6(4242, remote_v6, local_v6, 0x0102, 0x0304);
    CHECK(payload_v6.size() == 52);
    const auto decoded_v6 =
        decode_tcpip_event(item.opcode, std::span<const std::uint8_t>(payload_v6));
    CHECK(decoded_v6.has_value());
    CHECK(decoded_v6->opcode == item.expected);
    CHECK(decoded_v6->protocol == Protocol::Tcp);
    CHECK(decoded_v6->pid == 4242);
    CHECK(decoded_v6->local.address.family == AddressFamily::Ipv6);
    CHECK(decoded_v6->remote.address.family == AddressFamily::Ipv6);
    CHECK(address_bytes_equal(decoded_v6->local.address, local_v6));
    CHECK(address_bytes_equal(decoded_v6->remote.address, remote_v6));
    CHECK(decoded_v6->local.port == 0x0304);
    CHECK(decoded_v6->remote.port == 0x0102);
  }
}

void test_udp_opcodes_both_families() {
  const std::initializer_list<std::uint8_t> local_v6 = {
      0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
  const std::initializer_list<std::uint8_t> remote_v6 = {
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53};

  // UDP opcode 10 = "Data sent over UDP", not TCP's "Connection attempted"
  // (the opcode numbers overlap across tasks; the entry point disambiguates).
  const std::vector<std::uint8_t> payload_v4 =
      make_payload_v4(777, {203, 0, 113, 9}, {10, 0, 0, 5}, 53, 45000);
  const auto sent_v4 =
      decode_udpip_event(10, std::span<const std::uint8_t>(payload_v4));
  CHECK(sent_v4.has_value());
  CHECK(sent_v4->opcode == NetworkTaskOpcode::UdpDataSent);
  CHECK(sent_v4->opcode != NetworkTaskOpcode::ConnectionAttempted);
  CHECK(sent_v4->protocol == Protocol::Udp);
  CHECK(sent_v4->pid == 777);
  CHECK(sent_v4->local.address.family == AddressFamily::Ipv4);
  CHECK(sent_v4->remote.address.family == AddressFamily::Ipv4);
  CHECK(address_bytes_equal(sent_v4->local.address, {10, 0, 0, 5}));
  CHECK(address_bytes_equal(sent_v4->remote.address, {203, 0, 113, 9}));
  CHECK(sent_v4->local.port == 45000);
  CHECK(sent_v4->remote.port == 53);

  const std::vector<std::uint8_t> payload_v6 =
      make_payload_v6(778, remote_v6, local_v6, 0x1234, 0x5678);
  const auto received_v6 =
      decode_udpip_event(11, std::span<const std::uint8_t>(payload_v6));
  CHECK(received_v6.has_value());
  CHECK(received_v6->opcode == NetworkTaskOpcode::UdpDataReceived);
  CHECK(received_v6->protocol == Protocol::Udp);
  CHECK(received_v6->pid == 778);
  CHECK(received_v6->local.address.family == AddressFamily::Ipv6);
  CHECK(received_v6->remote.address.family == AddressFamily::Ipv6);
  CHECK(address_bytes_equal(received_v6->local.address, local_v6));
  CHECK(address_bytes_equal(received_v6->remote.address, remote_v6));
  CHECK(received_v6->local.port == 0x5678);
  CHECK(received_v6->remote.port == 0x1234);

  const auto sent_v6 =
      decode_udpip_event(10, std::span<const std::uint8_t>(payload_v6));
  CHECK(sent_v6.has_value());
  CHECK(sent_v6->opcode == NetworkTaskOpcode::UdpDataSent);
  const auto received_v4 =
      decode_udpip_event(11, std::span<const std::uint8_t>(payload_v4));
  CHECK(received_v4.has_value());
  CHECK(received_v4->opcode == NetworkTaskOpcode::UdpDataReceived);
}

void test_network_order_ports_and_le_pid() {
  // pid 0x01020304 -> wire bytes 04 03 02 01; ports 0x1234 -> wire {0x12,
  // 0x34} and 0x4433 -> wire {0x44, 0x33} — naive LE reads would give 0x3412
  // and 0x3344. saddr/sport map to local and daddr/dport to remote (outbound
  // reading, design.md Decision 2). Non-zero size/seqnum/connid prove the
  // ignored fields do not affect decoding.
  const std::vector<std::uint8_t> payload_v4 = make_payload_v4(
      0x01020304, {198, 51, 100, 7}, {192, 0, 2, 1}, 0x4433, 0x1234);
  const auto decoded_v4 =
      decode_tcpip_event(12, std::span<const std::uint8_t>(payload_v4));
  CHECK(decoded_v4.has_value());
  CHECK(decoded_v4->pid == 0x01020304);
  CHECK(decoded_v4->local.port == 0x1234);   // network-order swap, not 0x3412
  CHECK(decoded_v4->remote.port == 0x4433);  // network-order swap, not 0x3344
  CHECK(address_bytes_equal(decoded_v4->local.address, {192, 0, 2, 1}));
  CHECK(address_bytes_equal(decoded_v4->remote.address, {198, 51, 100, 7}));

  const std::initializer_list<std::uint8_t> local_v6 = {
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  const std::initializer_list<std::uint8_t> remote_v6 = {
      0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const std::vector<std::uint8_t> payload_v6 = make_payload_v6(
      0x01020304, remote_v6, local_v6, 0x4433, 0x1234);
  const auto decoded_v6 =
      decode_tcpip_event(12, std::span<const std::uint8_t>(payload_v6));
  CHECK(decoded_v6.has_value());
  CHECK(decoded_v6->pid == 0x01020304);
  CHECK(decoded_v6->local.port == 0x1234);
  CHECK(decoded_v6->remote.port == 0x4433);
}

void test_v4_mapped_v6_keeps_canonical_form() {
  // ::ffff:127.0.0.1 and ::ffff:198.51.100.7 stay canonical: family Ipv6,
  // bytes[10..11] = 0xff, the v4 octets in bytes[12..15] (design.md Decision
  // 6; the connection.hpp convention).
  const std::initializer_list<std::uint8_t> mapped_local = {
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
  const std::initializer_list<std::uint8_t> mapped_remote = {
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 7};
  const std::vector<std::uint8_t> payload =
      make_payload_v6(55, mapped_remote, mapped_local, 7000, 61000);
  const auto decoded =
      decode_tcpip_event(10, std::span<const std::uint8_t>(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->local.address.family == AddressFamily::Ipv6);
  CHECK(decoded->remote.address.family == AddressFamily::Ipv6);
  CHECK(address_bytes_equal(decoded->local.address, mapped_local));
  CHECK(address_bytes_equal(decoded->remote.address, mapped_remote));
  CHECK(decoded->local.address.bytes[10] == 0xff);
  CHECK(decoded->local.address.bytes[11] == 0xff);
  CHECK(decoded->local.address.bytes[12] == 127);
  CHECK(decoded->local.address.bytes[15] == 1);
  CHECK(decoded->local.port == 61000);
  CHECK(decoded->remote.port == 7000);
}

void test_unknown_opcodes_rejected() {
  const std::vector<std::uint8_t> payload_v4 =
      make_payload_v4(1, {8, 8, 8, 8}, {10, 0, 0, 1}, 443, 40000);
  // TCP opcodes are 10..15 only: 0, 9, 16 and above are unknown.
  for (const std::uint8_t opcode : {0, 1, 9, 16, 17, 255}) {
    CHECK(!decode_tcpip_event(opcode, std::span<const std::uint8_t>(payload_v4)).has_value());
  }
  // UDP opcodes are 10..11 only: a TCP-only opcode number (12..15) is unknown
  // for the UDP task.
  for (const std::uint8_t opcode : {0, 1, 9, 12, 13, 14, 15, 255}) {
    CHECK(!decode_udpip_event(opcode, std::span<const std::uint8_t>(payload_v4)).has_value());
  }
}

void test_payload_length_rules() {
  const std::vector<std::uint8_t> payload_v4 =
      make_payload_v4(1, {8, 8, 8, 8}, {10, 0, 0, 1}, 443, 40000);
  const std::vector<std::uint8_t> payload_v6 =
      make_payload_v6(1, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
                      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 443, 40000);

  // Truncated IPv4 payloads (27 bytes and shorter) -> no record.
  for (const std::size_t length : {std::size_t{0}, std::size_t{1}, std::size_t{27}}) {
    const std::vector<std::uint8_t> short_v4(payload_v4.begin(),
                                             payload_v4.begin() + length);
    CHECK(!decode_tcpip_event(10, std::span<const std::uint8_t>(short_v4)).has_value());
    CHECK(!decode_udpip_event(10, std::span<const std::uint8_t>(short_v4)).has_value());
  }
  // Truncated IPv6 payloads (51 bytes and shorter) -> no record.
  for (const std::size_t length : {std::size_t{0}, std::size_t{1}, std::size_t{51}}) {
    const std::vector<std::uint8_t> short_v6(payload_v6.begin(),
                                             payload_v6.begin() + length);
    CHECK(!decode_tcpip_event(10, std::span<const std::uint8_t>(short_v6)).has_value());
    CHECK(!decode_udpip_event(11, std::span<const std::uint8_t>(short_v6)).has_value());
  }
  // Anything other than 28 or 52 bytes decodes to no record.
  std::vector<std::uint8_t> oversized_v4 = payload_v4;
  oversized_v4.push_back(0);
  CHECK(oversized_v4.size() == 29);
  CHECK(!decode_tcpip_event(10, std::span<const std::uint8_t>(oversized_v4)).has_value());
  std::vector<std::uint8_t> oversized_v6 = payload_v6;
  oversized_v6.push_back(0);
  CHECK(oversized_v6.size() == 53);
  CHECK(!decode_tcpip_event(10, std::span<const std::uint8_t>(oversized_v6)).has_value());
}

}  // namespace

int main() {
  test_tcp_opcodes_both_families();
  test_udp_opcodes_both_families();
  test_network_order_ports_and_le_pid();
  test_v4_mapped_v6_keeps_canonical_form();
  test_unknown_opcodes_rejected();
  test_payload_length_rules();
  return 0;
}
