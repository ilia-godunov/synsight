// SPDX-License-Identifier: Apache-2.0
#include "etw_parse.hpp"

#include <cstddef>

namespace synsight::windows10 {

namespace {

// Payload sizes of the two documented manifest templates (Microsoft-Windows-
// Kernel-Network, KERNEL_NETWORK_TASK_TCPIP / KERNEL_NETWORK_TASK_UDPIP).
constexpr std::size_t ipv4_payload_size = 28;
constexpr std::size_t ipv6_payload_size = 52;

// NETWORK_PACKET / NETWORK_PACKET_V6 field offsets. The ignored fields are:
// IPv4 size @0, seqnum @20, connid @24; IPv6 size @0, seqnum @44, connid @48.
constexpr std::size_t pid_offset = 4;
constexpr std::size_t v4_daddr_offset = 8;
constexpr std::size_t v4_saddr_offset = 12;
constexpr std::size_t v4_dport_offset = 16;
constexpr std::size_t v4_sport_offset = 18;
constexpr std::size_t v6_daddr_offset = 8;
constexpr std::size_t v6_saddr_offset = 24;
constexpr std::size_t v6_dport_offset = 40;
constexpr std::size_t v6_sport_offset = 42;

// Microsoft-Windows-Kernel-Network manifest opcode numbers. They overlap
// between the two tasks, so the task is the entry function.
constexpr std::uint8_t tcp_opcode_connection_attempted = 10;
constexpr std::uint8_t tcp_opcode_connection_accepted = 11;
constexpr std::uint8_t tcp_opcode_data_sent = 12;
constexpr std::uint8_t tcp_opcode_data_received = 13;
constexpr std::uint8_t tcp_opcode_disconnect_issued = 14;
constexpr std::uint8_t tcp_opcode_reconnect_attempted = 15;
constexpr std::uint8_t udp_opcode_data_sent = 10;
constexpr std::uint8_t udp_opcode_data_received = 11;

// Explicit little-endian read: the decoder is platform-free, so the bytes are
// composed by hand — no memcpy of a host-ordered word, no ntohs/ntohl.
std::uint32_t read_le32(const std::uint8_t* bytes) {
  return static_cast<std::uint32_t>(bytes[0]) |
         (static_cast<std::uint32_t>(bytes[1]) << 8) |
         (static_cast<std::uint32_t>(bytes[2]) << 16) |
         (static_cast<std::uint32_t>(bytes[3]) << 24);
}

// Port fields are network byte order (big-endian on the wire): the explicit
// swap (b[0]<<8) | b[1]. E.g. port 0x1234 -> wire bytes 12 34.
std::uint16_t read_net_port(const std::uint8_t* bytes) {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[0]) << 8) |
         static_cast<std::uint16_t>(bytes[1]);
}

// Network-order address bytes are the octets in order (in_addr / in6_addr
// format): copied verbatim, no bswap. IPv4 uses bytes[0..3] with the rest
// zero; IPv6 copies all 16, so an IPv4-mapped address keeps its canonical
// ::ffff:a.b.c.d form (design.md Decision 6).
void copy_address(const std::uint8_t* bytes, std::size_t width,
                  AddressFamily family, IpAddress& out) {
  out.bytes.fill(0);
  out.family = family;
  for (std::size_t i = 0; i < width; ++i) {
    out.bytes[i] = bytes[i];
  }
}

NetworkTaskOpcode map_tcp_opcode(std::uint8_t opcode) {
  switch (opcode) {
    case tcp_opcode_connection_attempted:
      return NetworkTaskOpcode::ConnectionAttempted;
    case tcp_opcode_connection_accepted:
      return NetworkTaskOpcode::ConnectionAccepted;
    case tcp_opcode_data_sent:
      return NetworkTaskOpcode::DataSent;
    case tcp_opcode_data_received:
      return NetworkTaskOpcode::DataReceived;
    case tcp_opcode_disconnect_issued:
      return NetworkTaskOpcode::DisconnectIssued;
    case tcp_opcode_reconnect_attempted:
      return NetworkTaskOpcode::ReconnectAttempted;
    default:
      return NetworkTaskOpcode::Unknown;
  }
}

NetworkTaskOpcode map_udp_opcode(std::uint8_t opcode) {
  switch (opcode) {
    case udp_opcode_data_sent:
      return NetworkTaskOpcode::UdpDataSent;
    case udp_opcode_data_received:
      return NetworkTaskOpcode::UdpDataReceived;
    default:
      return NetworkTaskOpcode::Unknown;
  }
}

// Shared NETWORK_PACKET / NETWORK_PACKET_V6 reader. The payload length picks
// the family (28 -> IPv4, 52 -> IPv6); any other length decodes to no record.
std::optional<NetworkTaskEvent> decode_event(NetworkTaskOpcode opcode,
                                             Protocol protocol,
                                             std::span<const std::uint8_t> payload) {
  if (opcode == NetworkTaskOpcode::Unknown) {
    return std::nullopt;
  }
  const bool is_ipv4 = payload.size() == ipv4_payload_size;
  const bool is_ipv6 = payload.size() == ipv6_payload_size;
  if (!is_ipv4 && !is_ipv6) {
    return std::nullopt;
  }

  NetworkTaskEvent event;
  event.opcode = opcode;
  event.protocol = protocol;

  const std::uint8_t* bytes = payload.data();
  event.pid = static_cast<std::int32_t>(read_le32(bytes + pid_offset));
  if (is_ipv4) {
    copy_address(bytes + v4_daddr_offset, 4, AddressFamily::Ipv4, event.remote.address);
    event.remote.port = read_net_port(bytes + v4_dport_offset);
    copy_address(bytes + v4_saddr_offset, 4, AddressFamily::Ipv4, event.local.address);
    event.local.port = read_net_port(bytes + v4_sport_offset);
  } else {
    copy_address(bytes + v6_daddr_offset, 16, AddressFamily::Ipv6, event.remote.address);
    event.remote.port = read_net_port(bytes + v6_dport_offset);
    copy_address(bytes + v6_saddr_offset, 16, AddressFamily::Ipv6, event.local.address);
    event.local.port = read_net_port(bytes + v6_sport_offset);
  }
  return event;
}

}  // namespace

std::optional<NetworkTaskEvent> decode_tcpip_event(
    std::uint8_t opcode, std::span<const std::uint8_t> payload) {
  return decode_event(map_tcp_opcode(opcode), Protocol::Tcp, payload);
}

std::optional<NetworkTaskEvent> decode_udpip_event(
    std::uint8_t opcode, std::span<const std::uint8_t> payload) {
  return decode_event(map_udp_opcode(opcode), Protocol::Udp, payload);
}

}  // namespace synsight::windows10
