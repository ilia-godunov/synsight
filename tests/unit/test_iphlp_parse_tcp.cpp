// SPDX-License-Identifier: Apache-2.0
// Task 1.1: the MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID decoders are
// pure functions of bytes -> records, unit-tested against hand-built byte
// fixtures (byte-stable, endian-explicit — no host structs, no memcpy). Covers
// every MIB_TCP_STATE value, IPv4 and IPv6 endpoints, the network-order port
// swap, pid (LE), IPv4-mapped rows, and truncation safety.
#include <cstdint>
#include <initializer_list>
#include <span>
#include <vector>

#include "iphlp_parse.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::Protocol;
using synsight::TcpState;
using synsight::windows10::IphlpTableRow;
using synsight::windows10::parse_tcp_table_owner_pid;
using synsight::windows10::parse_tcp6_table_owner_pid;

// --- Byte-blob builders (byte-stable, endian-explicit) ------------------------

// u32 little-endian: the DWORD's in-memory form on the wire.
void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

// Port in network byte order (big-endian on the wire), the low 16 bits of the
// DWORD. E.g. port 0x1234 -> bytes {0x12, 0x34}; a naive LE read of those two
// bytes would give 0x3412.
void append_net_port(std::vector<std::uint8_t>& out, std::uint16_t port) {
  out.push_back(static_cast<std::uint8_t>((port >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>(port & 0xff));
}

// Address octets in order (in_addr / in6_addr format: network byte order —
// the memory bytes ARE the address), zero-padded to `width`.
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

void append_zeros(std::vector<std::uint8_t>& out, std::size_t count) {
  for (std::size_t i = 0; i < count; ++i) {
    out.push_back(0);
  }
}

// One MIB_TCPROW_OWNER_PID row (24 bytes): dwState (LE), dwLocalAddr (4
// octets), dwLocalPort (network order + 2 pad), dwRemoteAddr (4 octets),
// dwRemotePort (network order + 2 pad), dwOwningPid (LE).
std::vector<std::uint8_t> make_tcp4_row(std::uint32_t state,
                                        std::initializer_list<std::uint8_t> local_addr,
                                        std::uint16_t local_port,
                                        std::initializer_list<std::uint8_t> remote_addr,
                                        std::uint16_t remote_port, std::uint32_t pid) {
  std::vector<std::uint8_t> row;
  append_u32_le(row, state);
  append_address(row, local_addr, 4);
  append_net_port(row, local_port);
  append_zeros(row, 2);
  append_address(row, remote_addr, 4);
  append_net_port(row, remote_port);
  append_zeros(row, 2);
  append_u32_le(row, pid);
  return row;
}

// One MIB_TCP6ROW_OWNER_PID row (56 bytes): ucLocalAddr[16], dwLocalScopeId
// (skipped by the parser; the fixture's byte order for it is unobservable),
// dwLocalPort (network order + 2 pad), ucRemoteAddr[16], dwRemoteScopeId,
// dwRemotePort (network order + 2 pad), dwState (LE), dwOwningPid (LE).
std::vector<std::uint8_t> make_tcp6_row(std::uint32_t state,
                                        std::initializer_list<std::uint8_t> local_addr,
                                        std::uint32_t local_scope_id, std::uint16_t local_port,
                                        std::initializer_list<std::uint8_t> remote_addr,
                                        std::uint32_t remote_scope_id, std::uint16_t remote_port,
                                        std::uint32_t pid) {
  std::vector<std::uint8_t> row;
  append_address(row, local_addr, 16);
  append_u32_le(row, local_scope_id);
  append_net_port(row, local_port);
  append_zeros(row, 2);
  append_address(row, remote_addr, 16);
  append_u32_le(row, remote_scope_id);
  append_net_port(row, remote_port);
  append_zeros(row, 2);
  append_u32_le(row, state);
  append_u32_le(row, pid);
  return row;
}

// One table blob: u32 LE dwNumEntries + the given row bytes. `entry_count` is
// independent of the row bytes, so truncation cases can claim more rows than
// the byte budget allows.
std::vector<std::uint8_t> make_table(std::uint32_t entry_count, std::vector<std::uint8_t> rows) {
  std::vector<std::uint8_t> blob;
  append_u32_le(blob, entry_count);
  blob.insert(blob.end(), rows.begin(), rows.end());
  return blob;
}

std::vector<std::uint8_t> join_rows(std::initializer_list<std::span<const std::uint8_t>> rows) {
  std::vector<std::uint8_t> out;
  for (const std::span<const std::uint8_t> row : rows) {
    out.insert(out.end(), row.begin(), row.end());
  }
  return out;
}

// --- Assertion helpers ---------------------------------------------------------

bool address_bytes_equal(const synsight::IpAddress& address,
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

bool tail_is_zero(const synsight::IpAddress& address, std::size_t from) {
  for (std::size_t i = from; i < address.bytes.size(); ++i) {
    if (address.bytes[i] != 0) {
      return false;
    }
  }
  return true;
}

// --- Tests ---------------------------------------------------------------------

void test_tcp_state_mapping() {
  // One row per MIB_TCP_STATE value 0..12 (0 is outside the documented set):
  // 1 Closed, 2 Listen, 3 SynSent, 4 SynReceived, 5 Established, 6 FinWait1,
  // 7 FinWait2, 8 CloseWait, 9 Closing, 10 LastAck, 11 TimeWait,
  // 12 DELETE_TCB -> Unknown (design.md Decision 1), 0 -> Unknown.
  const TcpState expected[13] = {
      TcpState::Unknown,  TcpState::Closed,      TcpState::Listen,
      TcpState::SynSent,  TcpState::SynReceived, TcpState::Established,
      TcpState::FinWait1, TcpState::FinWait2,    TcpState::CloseWait,
      TcpState::Closing,  TcpState::LastAck,     TcpState::TimeWait,
      TcpState::Unknown,  // DELETE_TCB
  };
  std::vector<std::uint8_t> rows;
  for (std::uint32_t state = 0; state <= 12; ++state) {
    const auto row = make_tcp4_row(state, {10, 0, 0, 1}, 40000 + state, {8, 8, 8, 8},
                                   443, 1000 + state);
    rows.insert(rows.end(), row.begin(), row.end());
  }
  const std::vector<IphlpTableRow> records =
      parse_tcp_table_owner_pid(std::span<const std::uint8_t>(make_table(13, rows)));
  CHECK(records.size() == 13);
  for (std::size_t i = 0; i < records.size(); ++i) {
    CHECK(records[i].tcp_state == expected[i]);
    CHECK(records[i].protocol == Protocol::Tcp);
    CHECK(records[i].pid == 1000 + static_cast<std::int32_t>(i));
  }
}

void test_ipv4_row_byte_order() {
  // Established, local 192.0.2.1:40000, remote 198.51.100.7:443, pid
  // 0x01020304 (LE on the wire: 04 03 02 01). The ports use bytes a naive LE
  // read would mis-decode: 0x1234 -> wire {0x12, 0x34}.
  const auto row = make_tcp4_row(5 /* MIB_TCP_STATE_ESTAB */, {192, 0, 2, 1}, 0x1234,
                                 {198, 51, 100, 7}, 443, 0x01020304);
  const std::vector<IphlpTableRow> records =
      parse_tcp_table_owner_pid(std::span<const std::uint8_t>(make_table(1, row)));
  CHECK(records.size() == 1);
  const IphlpTableRow& record = records[0];
  CHECK(record.tcp_state == TcpState::Established);
  CHECK(record.local.address.family == AddressFamily::Ipv4);
  CHECK(record.remote.address.family == AddressFamily::Ipv4);
  CHECK(address_bytes_equal(record.local.address, {192, 0, 2, 1}));
  CHECK(address_bytes_equal(record.remote.address, {198, 51, 100, 7}));
  // The bytes beyond the v4 part are zero.
  CHECK(tail_is_zero(record.local.address, 4));
  CHECK(tail_is_zero(record.remote.address, 4));
  CHECK(record.local.port == 0x1234);  // the network-order swap, not 0x3412
  CHECK(record.remote.port == 443);
  CHECK(record.pid == 0x01020304);  // LE pid decode
}

void test_ipv6_row_decode() {
  // Native v6 endpoints with non-zero scope ids (skipped by the parser — they
  // must not shift the port/state/pid reads).
  const auto row = make_tcp6_row(7 /* MIB_TCP_STATE_FIN_WAIT2 */,
                                 {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
                                 5, 0x0607,
                                 {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
                                 9, 0x0809, 4242);
  const std::vector<IphlpTableRow> records =
      parse_tcp6_table_owner_pid(std::span<const std::uint8_t>(make_table(1, row)));
  CHECK(records.size() == 1);
  const IphlpTableRow& record = records[0];
  CHECK(record.tcp_state == TcpState::FinWait2);
  CHECK(record.local.address.family == AddressFamily::Ipv6);
  CHECK(record.remote.address.family == AddressFamily::Ipv6);
  CHECK(address_bytes_equal(
      record.local.address,
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  CHECK(address_bytes_equal(
      record.remote.address,
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}));
  CHECK(record.local.port == 0x0607);
  CHECK(record.remote.port == 0x0809);
  CHECK(record.pid == 4242);
}

void test_ipv4_mapped_row_keeps_canonical_form() {
  // ::ffff:127.0.0.1 — an IPv4-mapped IPv6 row projects losslessly: family
  // stays Ipv6, bytes[10..11] = 0xff, the v4 octets in bytes[12..15]
  // (design.md Decision 1).
  const auto mapped = std::initializer_list<std::uint8_t>{
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1};
  const auto row = make_tcp6_row(5, mapped, 0, 61000, mapped, 0, 7000, 77);
  const std::vector<IphlpTableRow> records =
      parse_tcp6_table_owner_pid(std::span<const std::uint8_t>(make_table(1, row)));
  CHECK(records.size() == 1);
  const IphlpTableRow& record = records[0];
  CHECK(record.local.address.family == AddressFamily::Ipv6);
  CHECK(record.remote.address.family == AddressFamily::Ipv6);
  CHECK(address_bytes_equal(record.local.address, mapped));
  CHECK(address_bytes_equal(record.remote.address, mapped));
  CHECK(record.local.address.bytes[10] == 0xff && record.local.address.bytes[11] == 0xff);
  CHECK(record.local.address.bytes[12] == 127 && record.local.address.bytes[15] == 1);
  CHECK(record.remote.port == 7000);
}

void test_truncation_safety() {
  // dwNumEntries claims 5 rows; the byte budget holds 2 full rows plus half of
  // a third. The parser decodes 2 rows and skips the partial trailing row —
  // no crash, no bogus record, nothing read past the span.
  const auto full = make_tcp4_row(5, {10, 0, 0, 1}, 1111, {8, 8, 8, 8}, 443, 101);
  const auto half = make_tcp4_row(5, {10, 0, 0, 2}, 2222, {8, 8, 8, 8}, 443, 102);
  std::vector<std::uint8_t> rows = join_rows({full, full});
  rows.insert(rows.end(), half.begin(), half.begin() + 12);  // a torn row
  const std::vector<IphlpTableRow> records =
      parse_tcp_table_owner_pid(std::span<const std::uint8_t>(make_table(5, rows)));
  CHECK(records.size() == 2);
  CHECK(records[0].pid == 101);
  CHECK(records[1].pid == 101);

  // A huge dwNumEntries against one full row still decodes just that row.
  const std::vector<IphlpTableRow> huge =
      parse_tcp_table_owner_pid(std::span<const std::uint8_t>(make_table(0xffffffff, full)));
  CHECK(huge.size() == 1);
  CHECK(huge[0].pid == 101);
}

void test_empty_span() {
  const std::vector<std::uint8_t> empty;
  CHECK(parse_tcp_table_owner_pid(std::span<const std::uint8_t>(empty)).empty());
  CHECK(parse_tcp6_table_owner_pid(std::span<const std::uint8_t>(empty)).empty());

  // A header claiming rows but with no row bytes decodes nothing.
  std::vector<std::uint8_t> header_only;
  append_u32_le(header_only, 3);
  CHECK(parse_tcp_table_owner_pid(std::span<const std::uint8_t>(header_only)).empty());

  // Shorter than the header: nothing to decode either.
  const std::vector<std::uint8_t> short_span{0x05, 0x00};
  CHECK(parse_tcp6_table_owner_pid(std::span<const std::uint8_t>(short_span)).empty());
}

}  // namespace

int main() {
  test_tcp_state_mapping();
  test_ipv4_row_byte_order();
  test_ipv6_row_decode();
  test_ipv4_mapped_row_keeps_canonical_form();
  test_truncation_safety();
  test_empty_span();
  return 0;
}
