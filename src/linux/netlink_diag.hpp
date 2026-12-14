// SPDX-License-Identifier: Apache-2.0
#pragma once

// SOCK_DIAG (NETLINK_INET_DIAG) socket-table enumeration (ADR-0010, task 3.1).
//
// The reply parser is a pure function of bytes -> records, unit-testable
// against a canned inet_diag_msg reply; the transport (open netlink socket,
// send the dump request, drain the reply) is exercised by the e2e path
// (design.md Decision 4). No eBPF, no stream state: TCP state and the socket
// inode come from the reply, and connected UDP is selected by a non-zero
// remote endpoint — an unconnected socket is the only kind without one.

#include <cstdint>
#include <span>
#include <vector>

#include "synsight/connection.hpp"

namespace synsight::linux {

// One socket from the dump: the wire facts (endpoints, state, inode) plus the
// attribution fields the /proc walk fills in later (proc_walk.hpp). The inode
// is consumed by the walk and not projected into the public record. The
// address family lives on the endpoints only — no second copy to drift.
struct SocketRecord {
  Protocol protocol{Protocol::Tcp};
  TcpState tcp_state{TcpState::Unknown};
  std::uint32_t inode{0};
  Endpoint local;
  Endpoint remote;

  // Filled by ProcAttribution (SS-2: enrichment failure never drops a record).
  ProcessInfo process;
  std::uint64_t netns_inode{0};
  Completeness completeness{Completeness::Complete};
};

// Result of one parse pass over the bytes of one netlink skb. The transport
// accumulates `records` and loops until `dump_done` (NLMSG_DONE) or aborts on
// `nl_error` (an NLMSG_ERROR carrying a non-zero errno).
struct DiagParseOutcome {
  std::vector<SocketRecord> records;
  bool dump_done{false};
  int nl_error{0};  // the errno carried in NLMSG_ERROR; 0 = none
};

// Pure parser: walks the nlmsghdr messages in `bytes` and appends the socket
// records. Messages of unknown type are skipped; a truncated message ends the
// parse (the transport asks the kernel for complete skbs). `protocol` is the
// dump's protocol — each message carries its own address family.
//
// For Udp, only connected sockets are kept: the remote endpoint must be
// non-zero (port or address). For Tcp, every state the reply reports is kept —
// the states mask of the request decides the set (all states: the dump is the
// connection set's common cut, design.md Decision 4).
DiagParseOutcome parse_inet_diag_payload(std::span<const std::uint8_t> bytes,
                                         Protocol protocol);

// The projection of an attributed socket record onto the shared connection
// shape (design.md Decision 2). netns_cookie, is_container and cgroup_id are
// zero on the snapshot path (ADR-0009, SPEC §5); is_external is computed by
// the core (design.md Decision 9).
ConnectionInfo to_connection_info(const SocketRecord& socket);

// Transport failure: a netlink open/send/receive error carrying the errno.
struct DiagError {
  int error{0};
};

// RAII netlink transport: one NETLINK_INET_DIAG socket per backend instance.
class NetlinkDiag {
 public:
  NetlinkDiag();   // throws DiagError when the socket cannot be opened/bound
  ~NetlinkDiag();

  NetlinkDiag(const NetlinkDiag&) = delete;
  NetlinkDiag& operator=(const NetlinkDiag&) = delete;

  // Dumps the socket table for one protocol, IPv4 and IPv6 (the common cut of
  // the snapshot walk). Throws DiagError on a transport failure.
  std::vector<SocketRecord> dump(Protocol protocol);

 private:
  void send_request(int family, Protocol protocol);
  void dump_family(int family, Protocol protocol, std::vector<SocketRecord>& out);

  int fd_{-1};
  std::uint32_t seq_{1};                  // request sequence counter
  std::vector<std::uint8_t> buffer_;      // receive buffer
};

}  // namespace synsight::linux
