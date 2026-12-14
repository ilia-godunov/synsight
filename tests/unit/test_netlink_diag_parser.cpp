// SPDX-License-Identifier: Apache-2.0
// Task 3.1: the SOCK_DIAG reply parser is a pure function of bytes -> records,
// unit-tested against a canned inet_diag_msg reply — TCP states, IPv4 + IPv6 +
// IPv4-mapped addresses, connected vs unconnected UDP. The transport (netlink
// socket, dump request, reply drain) is exercised by the e2e path.
#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <vector>

#include "netlink_diag.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::Completeness;
using synsight::Protocol;
using synsight::TcpState;
using synsight::linux::DiagParseOutcome;
using synsight::linux::SocketRecord;
using synsight::linux::parse_inet_diag_payload;

// --- Canned reply builder -----------------------------------------------------

std::vector<std::uint8_t> make_address_bytes(std::initializer_list<std::uint8_t> bytes) {
  std::vector<std::uint8_t> out(16, 0);
  std::size_t i = 0;
  for (const std::uint8_t byte : bytes) {
    if (i < 16) {
      out[i++] = byte;
    }
  }
  return out;
}

inet_diag_msg make_msg(std::uint8_t family, std::uint8_t state, std::uint16_t sport,
                       std::uint16_t dport, std::span<const std::uint8_t> src,
                       std::span<const std::uint8_t> dst, std::uint32_t inode) {
  inet_diag_msg message{};
  message.idiag_family = family;
  message.idiag_state = state;
  message.id.idiag_sport = htons(sport);
  message.id.idiag_dport = htons(dport);
  // Raw network-order bytes (the wire layout; endian-agnostic). The wire
  // always carries 16 address bytes; short inputs are zero-padded.
  const std::size_t src_bytes = std::min<std::size_t>(src.size(), 16);
  const std::size_t dst_bytes = std::min<std::size_t>(dst.size(), 16);
  std::memcpy(message.id.idiag_src, src.data(), src_bytes);
  std::memcpy(message.id.idiag_dst, dst.data(), dst_bytes);
  message.idiag_inode = inode;
  return message;
}

// Braced-list convenience overload: {10, 0, 0, 1} is zero-padded to 16 bytes.
inet_diag_msg make_msg(std::uint8_t family, std::uint8_t state, std::uint16_t sport,
                       std::uint16_t dport, std::initializer_list<std::uint8_t> src,
                       std::initializer_list<std::uint8_t> dst, std::uint32_t inode) {
  const std::vector<std::uint8_t> src_bytes = make_address_bytes(src);
  const std::vector<std::uint8_t> dst_bytes = make_address_bytes(dst);
  return make_msg(family, state, sport, dport, src_bytes, dst_bytes, inode);
}

// Appends one nlmsghdr + inet_diag_msg to the canned buffer.
void append_msg(std::vector<std::uint8_t>& buffer, std::uint16_t type,
                std::uint16_t flags, const inet_diag_msg& message) {
  const std::size_t base = buffer.size();
  buffer.resize(base + NLMSG_LENGTH(sizeof(inet_diag_msg)), 0);
  nlmsghdr header{};
  header.nlmsg_len = NLMSG_LENGTH(sizeof(inet_diag_msg));
  header.nlmsg_type = type;
  header.nlmsg_flags = flags;
  header.nlmsg_seq = 7;
  std::memcpy(buffer.data() + base, &header, sizeof(header));
  std::memcpy(buffer.data() + base + NLMSG_HDRLEN, &message, sizeof(message));
}

void append_done(std::vector<std::uint8_t>& buffer) {
  const std::size_t base = buffer.size();
  buffer.resize(base + NLMSG_LENGTH(0), 0);
  nlmsghdr header{};
  header.nlmsg_len = NLMSG_LENGTH(0);
  header.nlmsg_type = NLMSG_DONE;
  header.nlmsg_flags = NLM_F_MULTI;
  header.nlmsg_seq = 7;
  std::memcpy(buffer.data() + base, &header, sizeof(header));
}

const auto zero16 = make_address_bytes({});

// --- Helpers ------------------------------------------------------------------

bool same_bytes(const synsight::IpAddress& address,
                std::initializer_list<std::uint8_t> expected) {
  std::size_t i = 0;
  for (const std::uint8_t byte : expected) {
    if (i >= 16 || address.bytes[i] != byte) {
      return false;
    }
    ++i;
  }
  return true;
}

void test_tcp_states() {
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 40000, 443, {10, 0, 0, 1}, {8, 8, 8, 8}, 1));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_LISTEN, 8080, 0, zero16, zero16, 2));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_TIME_WAIT, 44444, 443, {10, 0, 0, 1}, {8, 8, 8, 8}, 0));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_SYN_SENT, 50000, 80, {10, 0, 0, 1}, {1, 2, 3, 4}, 3));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_SYN_RECV, 50001, 80, {10, 0, 0, 1}, {1, 2, 3, 4}, 4));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, 42, 50002, 80, {10, 0, 0, 1}, {1, 2, 3, 4}, 5));  // unknown
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.dump_done);
  CHECK(outcome.nl_error == 0);
  CHECK(outcome.records.size() == 6);
  CHECK(outcome.records[0].tcp_state == TcpState::Established);
  CHECK(outcome.records[1].tcp_state == TcpState::Listen);
  CHECK(outcome.records[2].tcp_state == TcpState::TimeWait);
  CHECK(outcome.records[3].tcp_state == TcpState::SynSent);
  CHECK(outcome.records[4].tcp_state == TcpState::SynReceived);
  CHECK(outcome.records[5].tcp_state == TcpState::Unknown);
  CHECK(outcome.records[0].inode == 1);
  CHECK(outcome.records[2].inode == 0);  // TIME_WAIT buckets carry no inode
  CHECK(outcome.records[0].protocol == Protocol::Tcp);
}

void test_ipv4_endpoints() {
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 40000, 443, {10, 0, 0, 1}, {8, 8, 8, 8}, 11));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.records.size() == 1);
  const SocketRecord& record = outcome.records[0];
  CHECK(record.local.address.family == AddressFamily::Ipv4);
  CHECK(record.remote.address.family == AddressFamily::Ipv4);
  CHECK(record.local.port == 40000);
  CHECK(record.remote.port == 443);
  CHECK(same_bytes(record.local.address, {10, 0, 0, 1}));
  CHECK(same_bytes(record.remote.address, {8, 8, 8, 8}));
  // The bytes beyond the v4 part are zero.
  CHECK(record.local.address.bytes[4] == 0 && record.local.address.bytes[15] == 0);
}

void test_ipv6_endpoints() {
  std::vector<std::uint8_t> buffer;
  const auto v6 = make_address_bytes(
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET6, TCP_ESTABLISHED, 60000, 8443, v6, v6, 12));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.records.size() == 1);
  const SocketRecord& record = outcome.records[0];
  CHECK(record.local.address.family == AddressFamily::Ipv6);
  CHECK(record.remote.address.family == AddressFamily::Ipv6);
  CHECK(same_bytes(record.local.address,
                   {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  CHECK(same_bytes(record.remote.address,
                   {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
}

void test_ipv4_mapped_keeps_canonical_form() {
  std::vector<std::uint8_t> buffer;
  // ::ffff:127.0.0.1 — an IPv4-mapped IPv6 address is represented without
  // loss (snapshot spec): family stays Ipv6, bytes[10..11] = 0xff,
  // bytes[12..15] = the v4 address.
  const auto mapped =
      make_address_bytes({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1});
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET6, TCP_ESTABLISHED, 61000, 7000, mapped, mapped, 13));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.records.size() == 1);
  const SocketRecord& record = outcome.records[0];
  CHECK(record.local.address.family == AddressFamily::Ipv6);
  CHECK(record.remote.address.family == AddressFamily::Ipv6);
  CHECK(same_bytes(record.local.address,
                   {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}));
  CHECK(record.remote.port == 7000);
}

void test_connected_udp_selection() {
  std::vector<std::uint8_t> buffer;
  // Connected: a non-zero remote endpoint (port + address).
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 53530, 53, {127, 0, 0, 1}, {8, 8, 8, 8}, 21));
  // Connected via a zero address but non-zero port (connect(2) to
  // 0.0.0.0:<port>): still has a remote endpoint, kept.
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 53531, 53, make_address_bytes({127, 0, 0, 1}),
                      zero16, 22));
  // Unconnected: bound, but no remote endpoint — the only kind without one,
  // dropped (design.md Decision 4).
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_CLOSE, 53532, 0, make_address_bytes({127, 0, 0, 1}),
                      zero16, 23));
  // Unconnected IPv6, dropped.
  const auto v6_loopback = make_address_bytes(
      {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET6, TCP_CLOSE, 53533, 0, v6_loopback, zero16, 24));
  // Connected IPv6, kept.
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET6, TCP_ESTABLISHED, 53534, 53, v6_loopback, v6_loopback, 25));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Udp);
  CHECK(outcome.dump_done);
  CHECK(outcome.records.size() == 3);
  CHECK(outcome.records[0].inode == 21);
  CHECK(outcome.records[1].inode == 22);
  CHECK(outcome.records[2].inode == 25);
  for (const SocketRecord& record : outcome.records) {
    CHECK(record.protocol == Protocol::Udp);
    CHECK(record.tcp_state == TcpState::Unknown);  // state is TCP's concern
  }
}

void test_done_stops_the_parse() {
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 31));
  append_done(buffer);
  // Records after NLMSG_DONE do not exist on the wire; the parser stops there.
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 32));

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.dump_done);
  CHECK(outcome.records.size() == 1);
  CHECK(outcome.records[0].inode == 31);
}

void test_error_message_is_reported() {
  std::vector<std::uint8_t> buffer;
  const std::size_t base = buffer.size();
  buffer.resize(base + NLMSG_LENGTH(sizeof(nlmsgerr)), 0);
  nlmsghdr header{};
  header.nlmsg_len = NLMSG_LENGTH(sizeof(nlmsgerr));
  header.nlmsg_type = NLMSG_ERROR;
  header.nlmsg_flags = 0;
  header.nlmsg_seq = 7;
  std::memcpy(buffer.data() + base, &header, sizeof(header));
  nlmsgerr error{};
  error.error = -EPERM;
  std::memcpy(buffer.data() + base + NLMSG_HDRLEN, &error, sizeof(error));

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.nl_error == -EPERM);
  CHECK(!outcome.dump_done);
  CHECK(outcome.records.empty());
}

void test_unknown_type_skipped_and_truncation_safe() {
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, 42 /* not SOCK_DIAG_BY_FAMILY */, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 41));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 42));

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.records.size() == 1);
  CHECK(outcome.records[0].inode == 42);
  CHECK(!outcome.dump_done);

  // A truncated tail (a header claiming more bytes than the buffer holds)
  // ends the parse without a crash and without a bogus record.
  std::vector<std::uint8_t> truncated;
  append_msg(truncated, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 43));
  const std::size_t base = truncated.size();
  truncated.resize(base + NLMSG_HDRLEN + 8, 0);  // a header, no body
  nlmsghdr header{};
  header.nlmsg_len = 100;  // claims more than the buffer holds
  header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  header.nlmsg_flags = NLM_F_MULTI;
  std::memcpy(truncated.data() + base, &header, sizeof(header));

  const DiagParseOutcome truncated_outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(truncated), Protocol::Tcp);
  CHECK(truncated_outcome.records.size() == 1);
  CHECK(truncated_outcome.records[0].inode == 43);
  CHECK(!truncated_outcome.dump_done);
}

void test_unknown_family_skipped() {
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_UNIX, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 51));
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 52));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.dump_done);
  CHECK(outcome.records.size() == 1);
  CHECK(outcome.records[0].inode == 52);
}

void test_records_start_complete_and_unattributed() {
  // The parser produces wire facts only; attribution fields start empty and
  // the completeness mark starts Complete (the /proc walk changes them).
  std::vector<std::uint8_t> buffer;
  append_msg(buffer, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI,
             make_msg(AF_INET, TCP_ESTABLISHED, 1, 2, {1, 2, 3, 4}, {5, 6, 7, 8}, 61));
  append_done(buffer);

  const DiagParseOutcome outcome =
      parse_inet_diag_payload(std::span<const std::uint8_t>(buffer), Protocol::Tcp);
  CHECK(outcome.records.size() == 1);
  CHECK(outcome.records[0].completeness == Completeness::Complete);
  CHECK(outcome.records[0].process.instance.pid == 0);
  CHECK(outcome.records[0].process.exe_path.empty());
  CHECK(outcome.records[0].netns_inode == 0);
}

}  // namespace

int main() {
  test_tcp_states();
  test_ipv4_endpoints();
  test_ipv6_endpoints();
  test_ipv4_mapped_keeps_canonical_form();
  test_connected_udp_selection();
  test_done_stops_the_parse();
  test_error_message_is_reported();
  test_unknown_type_skipped_and_truncation_safe();
  test_unknown_family_skipped();
  test_records_start_complete_and_unattributed();
  return 0;
}
