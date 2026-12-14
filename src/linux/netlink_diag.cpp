// SPDX-License-Identifier: Apache-2.0
#include "netlink_diag.hpp"

#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

namespace synsight::linux {

namespace {

// The TCP state number the reply carries (idiag_state) mapped onto the
// library's state set. The enum mirrors what SOCK_DIAG reports; TCP_SYN_RECV
// is what the dump uses for a half-open socket (connection.hpp).
TcpState tcp_state_from_wire(std::uint8_t wire) {
  switch (wire) {
    case TCP_ESTABLISHED:
      return TcpState::Established;
    case TCP_SYN_SENT:
      return TcpState::SynSent;
    case TCP_SYN_RECV:
      return TcpState::SynReceived;
    case TCP_FIN_WAIT1:
      return TcpState::FinWait1;
    case TCP_FIN_WAIT2:
      return TcpState::FinWait2;
    case TCP_TIME_WAIT:
      return TcpState::TimeWait;
    case TCP_CLOSE:
      return TcpState::Closed;
    case TCP_CLOSE_WAIT:
      return TcpState::CloseWait;
    case TCP_LAST_ACK:
      return TcpState::LastAck;
    case TCP_LISTEN:
      return TcpState::Listen;
    case TCP_CLOSING:
      return TcpState::Closing;
    default:
      return TcpState::Unknown;
  }
}

// memcpy-based reads: netlink payloads have no alignment guarantee, and the
// parser's bytes may sit at any offset of a caller-provided buffer.
std::uint32_t read_be32(const std::uint8_t* bytes) {
  std::uint32_t word = 0;
  std::memcpy(&word, bytes, sizeof(word));
  return ntohl(word);
}

std::uint16_t read_be16(const std::uint8_t* bytes) {
  std::uint16_t half = 0;
  std::memcpy(&half, bytes, sizeof(half));
  return ntohs(half);
}

// Network byte order: idiag_src/dst are __be32 words; the address bytes come
// out in order (a.b.c.d for IPv4; the 16 raw bytes for IPv6, so an
// IPv4-mapped address keeps its canonical ::ffff:a.b.c.d form).
void fill_address(const std::uint8_t* words, IpAddress& out) {
  for (std::size_t word = 0; word < 4; ++word) {
    const std::uint32_t value = read_be32(words + word * 4);
    out.bytes[word * 4 + 0] = static_cast<std::uint8_t>(value >> 24);
    out.bytes[word * 4 + 1] = static_cast<std::uint8_t>(value >> 16);
    out.bytes[word * 4 + 2] = static_cast<std::uint8_t>(value >> 8);
    out.bytes[word * 4 + 3] = static_cast<std::uint8_t>(value);
  }
}

bool address_is_zero(const IpAddress& address) {
  const std::size_t width = address.family == AddressFamily::Ipv4 ? 4 : 16;
  for (std::size_t i = 0; i < width; ++i) {
    if (address.bytes[i] != 0) {
      return false;
    }
  }
  return true;
}

// One inet_diag_msg. May be skipped (unknown family); for Udp, unconnected
// sockets are skipped (connected-UDP selection, design.md Decision 4).
void parse_diag_msg(const std::uint8_t* data, Protocol protocol,
                    std::vector<SocketRecord>& out) {
  const inet_diag_msg* message = reinterpret_cast<const inet_diag_msg*>(data);
  SocketRecord record;
  record.protocol = protocol;
  switch (message->idiag_family) {
    case AF_INET:
      record.local.address.family = AddressFamily::Ipv4;
      record.remote.address.family = AddressFamily::Ipv4;
      break;
    case AF_INET6:
      record.local.address.family = AddressFamily::Ipv6;
      record.remote.address.family = AddressFamily::Ipv6;
      break;
    default:
      return;  // not an Internet socket we model
  }
  fill_address(reinterpret_cast<const std::uint8_t*>(message->id.idiag_src),
               record.local.address);
  fill_address(reinterpret_cast<const std::uint8_t*>(message->id.idiag_dst),
               record.remote.address);
  record.local.port = read_be16(reinterpret_cast<const std::uint8_t*>(&message->id.idiag_sport));
  record.remote.port = read_be16(reinterpret_cast<const std::uint8_t*>(&message->id.idiag_dport));
  record.tcp_state = protocol == Protocol::Tcp ? tcp_state_from_wire(message->idiag_state)
                                               : TcpState::Unknown;
  record.inode = message->idiag_inode;
  if (protocol == Protocol::Udp && record.remote.port == 0 &&
      address_is_zero(record.remote.address)) {
    return;  // unconnected: no remote endpoint
  }
  out.push_back(std::move(record));
}

}  // namespace

DiagParseOutcome parse_inet_diag_payload(std::span<const std::uint8_t> bytes,
                                         Protocol protocol) {
  DiagParseOutcome outcome;
  const std::uint8_t* data = bytes.data();
  std::size_t remaining = bytes.size();
  while (remaining >= sizeof(nlmsghdr)) {
    nlmsghdr header{};
    std::memcpy(&header, data, sizeof(header));
    if (header.nlmsg_len < sizeof(nlmsghdr) || header.nlmsg_len > remaining) {
      break;  // truncated message: stop, the transport owns completeness
    }
    const std::size_t stride = NLMSG_ALIGN(header.nlmsg_len);
    if (stride > remaining) {
      break;
    }
    if (header.nlmsg_type == NLMSG_DONE) {
      outcome.dump_done = true;
      break;
    }
    if (header.nlmsg_type == NLMSG_ERROR) {
      if (header.nlmsg_len >= NLMSG_LENGTH(sizeof(nlmsgerr))) {
        nlmsgerr error{};
        std::memcpy(&error, data + NLMSG_HDRLEN, sizeof(error));
        if (error.error != 0) {
          outcome.nl_error = error.error;
        }
      }
    } else if (header.nlmsg_type == SOCK_DIAG_BY_FAMILY &&
               header.nlmsg_len >= NLMSG_LENGTH(sizeof(inet_diag_msg))) {
      parse_diag_msg(data + NLMSG_HDRLEN, protocol, outcome.records);
    }
    data += stride;
    remaining -= stride;
  }
  return outcome;
}

ConnectionInfo to_connection_info(const SocketRecord& socket) {
  ConnectionInfo info;
  info.local = socket.local;
  info.remote = socket.remote;
  info.protocol = socket.protocol;
  info.tcp_state = socket.tcp_state;
  info.process = socket.process;
  info.netns_inode = socket.netns_inode;
  info.netns_cookie = 0;      // not available on the snapshot path (ADR-0009)
  info.is_container = false;  // reserved in the PoC (SPEC §5)
  info.cgroup_id = 0;
  info.is_external = false;  // computed once per record by the core (Decision 9)
  info.completeness = socket.completeness;
  return info;
}

NetlinkDiag::NetlinkDiag() {
  fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_INET_DIAG);
  if (fd_ < 0) {
    throw DiagError{errno};
  }
  sockaddr_nl address{};
  address.nl_family = AF_NETLINK;
  if (::bind(fd_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
    const int error = errno;
    ::close(fd_);
    fd_ = -1;
    throw DiagError{error};
  }
}

NetlinkDiag::~NetlinkDiag() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

void NetlinkDiag::send_request(int family, Protocol protocol) {
  struct Request {
    nlmsghdr header;
    inet_diag_req_v2 request;
  };
  Request message{};
  message.header.nlmsg_len = NLMSG_LENGTH(sizeof(inet_diag_req_v2));
  message.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  message.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  message.header.nlmsg_seq = seq_++;
  message.request.sdiag_family = static_cast<std::uint8_t>(family);
  message.request.sdiag_protocol =
      protocol == Protocol::Tcp ? IPPROTO_TCP : IPPROTO_UDP;
  message.request.idiag_states = 0xFFF;  // every state (SS_ALL)
  for (;;) {
    const ssize_t sent = ::send(fd_, &message, message.header.nlmsg_len, 0);
    if (sent < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw DiagError{errno};
    }
    break;
  }
}

void NetlinkDiag::dump_family(int family, Protocol protocol,
                              std::vector<SocketRecord>& out) {
  send_request(family, protocol);
  for (;;) {
    // Learn the pending skb's size first (netlink delivers whole messages,
    // never partial ones), so the receive buffer is never too small.
    const ssize_t skb_size = ::recv(fd_, nullptr, 0, MSG_PEEK | MSG_TRUNC);
    if (skb_size < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw DiagError{errno};
    }
    if (skb_size == 0) {
      break;  // dumps always end with NLMSG_DONE; defensive exit
    }
    buffer_.resize(static_cast<std::size_t>(skb_size));
    const ssize_t received = ::recv(fd_, buffer_.data(), buffer_.size(), 0);
    if (received < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw DiagError{errno};
    }
    DiagParseOutcome outcome = parse_inet_diag_payload(
        std::span<const std::uint8_t>(buffer_.data(), static_cast<std::size_t>(received)),
        protocol);
    if (outcome.nl_error != 0) {
      throw DiagError{outcome.nl_error};
    }
    out.insert(out.end(), std::make_move_iterator(outcome.records.begin()),
               std::make_move_iterator(outcome.records.end()));
    if (outcome.dump_done) {
      return;
    }
  }
}

std::vector<SocketRecord> NetlinkDiag::dump(Protocol protocol) {
  std::vector<SocketRecord> out;
  dump_family(AF_INET, protocol, out);
  dump_family(AF_INET6, protocol, out);
  return out;
}

}  // namespace synsight::linux
