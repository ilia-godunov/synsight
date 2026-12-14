// SPDX-License-Identifier: Apache-2.0
#include "stream_event.hpp"

#include <cstring>
#include <netinet/tcp.h>

#include "stream_attribution.hpp"

namespace synsight::linux {

namespace {

using synsight::AddressFamily;
using synsight::ConnectionInfo;
using synsight::Protocol;
using synsight::TcpState;
using synsight::detail::BackendRecord;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::UdpDatagram;

// The address bytes in the event are raw network-order bytes — the canonical
// form the snapshot uses too (IPv4 in bytes[0..3], IPv6 in all 16, an
// IPv4-mapped address keeps ::ffff:a.b.c.d).
void fill_address(IpAddress& out, AddressFamily family, const std::uint8_t* bytes) {
  out.family = family;
  const std::size_t width = family == AddressFamily::Ipv4 ? 4 : 16;
  std::memcpy(out.bytes.data(), bytes, width);
}

// The TCP state the transition enters, mapped onto the library's state set
// (the same set SOCK_DIAG reports, connection.hpp).
TcpState tcp_state_entered(std::uint32_t kernel_state) {
  switch (kernel_state) {
    case TCP_ESTABLISHED:
      return TcpState::Established;
    case TCP_SYN_SENT:
      return TcpState::SynSent;
    case TCP_FIN_WAIT1:
      return TcpState::FinWait1;
    case TCP_CLOSING:
      return TcpState::Closing;
    case TCP_CLOSE_WAIT:
      return TcpState::CloseWait;
    case TCP_LAST_ACK:
      return TcpState::LastAck;
    case TCP_CLOSE:
      return TcpState::Closed;
    default:
      return TcpState::Unknown;
  }
}

// Fills the shared connection shape from the wire event; attribution is
// resolved by the attributor (identity + path + completeness).
ConnectionInfo to_connection_info(const synsight_event& event, Protocol protocol,
                                  TcpState tcp_state,
                                  const StreamAttributor& attributor) {
  ConnectionInfo connection;
  connection.protocol = protocol;
  connection.tcp_state = tcp_state;
  connection.local.port = event.sport;
  connection.remote.port = event.dport;
  if (event.family == SYNSIGHT_FAMILY_INET) {
    fill_address(connection.local.address, AddressFamily::Ipv4, event.saddr);
    fill_address(connection.remote.address, AddressFamily::Ipv4, event.daddr);
  } else {
    fill_address(connection.local.address, AddressFamily::Ipv6, event.saddr);
    fill_address(connection.remote.address, AddressFamily::Ipv6, event.daddr);
  }
  // netns fields, is_container and cgroup_id are zero on the stream path in
  // the PoC (ADR-0009, SPEC §5); is_external is computed once per record by
  // the core (design.md Decision 9).
  attributor.apply(connection, static_cast<std::int32_t>(event.pid),
                   event.start_boottime_ns);
  return connection;
}

}  // namespace

std::optional<BackendRecord> decode_stream_event(const synsight_event& event,
                                                 const StreamAttributor& attributor) {
  if (event.family != SYNSIGHT_FAMILY_INET && event.family != SYNSIGHT_FAMILY_INET6) {
    return std::nullopt;
  }
  switch (event.kind) {
    case SYNSIGHT_EV_TCP_ATTEMPT: {
      TcpTransition transition;
      transition.kind = TcpTransitionKind::Attempt;
      transition.ts_ns = event.ts_ns;
      transition.connection =
          to_connection_info(event, Protocol::Tcp,
                             tcp_state_entered(event.tcp_state), attributor);
      return BackendRecord{std::move(transition)};
    }
    case SYNSIGHT_EV_TCP_ESTABLISHED: {
      TcpTransition transition;
      transition.kind = TcpTransitionKind::Established;
      transition.ts_ns = event.ts_ns;
      transition.connection =
          to_connection_info(event, Protocol::Tcp,
                             tcp_state_entered(event.tcp_state), attributor);
      return BackendRecord{std::move(transition)};
    }
    case SYNSIGHT_EV_TCP_CLOSE: {
      TcpTransition transition;
      transition.kind = TcpTransitionKind::Close;
      transition.ts_ns = event.ts_ns;
      transition.connection =
          to_connection_info(event, Protocol::Tcp,
                             tcp_state_entered(event.tcp_state), attributor);
      return BackendRecord{std::move(transition)};
    }
    case SYNSIGHT_EV_UDP_DATAGRAM: {
      UdpDatagram datagram;
      datagram.ts_ns = event.ts_ns;
      datagram.connection =
          to_connection_info(event, Protocol::Udp, TcpState::Unknown, attributor);
      return BackendRecord{std::move(datagram)};
    }
    default:
      return std::nullopt;
  }
}

}  // namespace synsight::linux
