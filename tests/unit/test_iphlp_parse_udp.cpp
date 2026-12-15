// SPDX-License-Identifier: Apache-2.0
// Task 1.2: the MIB_UDPTABLE_OWNER_PID / MIB_UDP6TABLE_OWNER_PID decoders are
// pure functions of bytes -> records, unit-tested against hand-built byte
// fixtures. Covers the local endpoint decode (address octets in order,
// network-order port swap), the v6 scope-id skip, pid (LE), truncation
// safety, and the documented-layout truth: the OWNER_PID UDP rows carry no
// remote endpoint members (Microsoft Learn, udpmib.h), so every row is kept
// with protocol Udp, tcp_state Unknown and a remote endpoint projected as
// zero even when the local port is non-zero (connected-UDP selection per
// ADR-0010 cannot be applied at parse time; row-set policy belongs to the
// backend).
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
using synsight::windows10::parse_udp_table_owner_pid;
using synsight::windows10::parse_udp6_table_owner_pid;

// --- Byte-blob builders (byte-stable, endian-explicit) ------------------------

void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

// Port in network byte order (big-endian on the wire): 0x1234 -> {0x12, 0x34}
// (a naive LE read of those bytes would give 0x3412).
void append_net_port(std::vector<std::uint8_t>& out, std::uint16_t port) {
  out.push_back(static_cast<std::uint8_t>((port >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>(port & 0xff));
}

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

// One MIB_UDPROW_OWNER_PID row (12 bytes): dwLocalAddr (4 octets),
// dwLocalPort (network order + 2 pad), dwOwningPid (LE). No remote members.
std::vector<std::uint8_t> make_udp4_row(std::initializer_list<std::uint8_t> local_addr,
                                        std::uint16_t local_port, std::uint32_t pid) {
  std::vector<std::uint8_t> row;
  append_address(row, local_addr, 4);
  append_net_port(row, local_port);
  append_zeros(row, 2);
  append_u32_le(row, pid);
  return row;
}

// One MIB_UDP6ROW_OWNER_PID row (28 bytes): ucLocalAddr[16], dwLocalScopeId
// (skipped by the parser; the fixture's byte order for it is unobservable),
// dwLocalPort (network order + 2 pad), dwOwningPid (LE). No remote members.
std::vector<std::uint8_t> make_udp6_row(std::initializer_list<std::uint8_t> local_addr,
                                        std::uint32_t local_scope_id,
                                        std::uint16_t local_port, std::uint32_t pid) {
  std::vector<std::uint8_t> row;
  append_address(row, local_addr, 16);
  append_u32_le(row, local_scope_id);
  append_net_port(row, local_port);
  append_zeros(row, 2);
  append_u32_le(row, pid);
  return row;
}

// One table blob: u32 LE dwNumEntries + the given row bytes (independent of
// each other, so truncation cases can claim more rows than the byte budget).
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

bool address_is_zero(const synsight::IpAddress& address) {
  for (const std::uint8_t byte : address.bytes) {
    if (byte != 0) {
      return false;
    }
  }
  return true;
}

// The invariants every UDP row must carry.
void check_udp_invariants(const IphlpTableRow& record) {
  CHECK(record.protocol == Protocol::Udp);
  CHECK(record.tcp_state == TcpState::Unknown);
  // Remote is projected as zero (family matches the table family).
  CHECK(record.remote.port == 0);
  CHECK(address_is_zero(record.remote.address));
}

// --- Tests ---------------------------------------------------------------------

void test_udp4_rows_decode() {
  const auto rows = join_rows({
      make_udp4_row({10, 0, 0, 53}, 0x1234, 1234),
      make_udp4_row({127, 0, 0, 1}, 5353, 99),
  });
  const std::vector<IphlpTableRow> records =
      parse_udp_table_owner_pid(std::span<const std::uint8_t>(make_table(2, rows)));
  CHECK(records.size() == 2);  // every reported row is kept
  check_udp_invariants(records[0]);
  check_udp_invariants(records[1]);
  CHECK(records[0].local.address.family == AddressFamily::Ipv4);
  CHECK(address_bytes_equal(records[0].local.address, {10, 0, 0, 53}));
  CHECK(records[0].local.port == 0x1234);  // network-order swap, not 0x3412
  CHECK(records[0].pid == 1234);
  CHECK(records[0].remote.address.family == AddressFamily::Ipv4);
  CHECK(records[1].local.port == 5353);
  CHECK(records[1].pid == 99);
}

void test_udp6_row_scope_id_skip() {
  // A non-zero dwLocalScopeId must not shift the port/pid reads: the parser
  // skips bytes [16..20) entirely.
  const auto row = make_udp6_row(
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}, 0x0000002a, 0x00a5, 777);
  const std::vector<IphlpTableRow> records =
      parse_udp6_table_owner_pid(std::span<const std::uint8_t>(make_table(1, row)));
  CHECK(records.size() == 1);
  const IphlpTableRow& record = records[0];
  check_udp_invariants(record);
  CHECK(record.local.address.family == AddressFamily::Ipv6);
  CHECK(address_bytes_equal(
      record.local.address,
      {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}));
  CHECK(record.local.port == 0x00a5);
  CHECK(record.pid == 777);
  CHECK(record.remote.address.family == AddressFamily::Ipv6);
}

void test_remote_projected_zero_documented_layout() {
  // The OWNER_PID UDP layouts carry no remote members, so the projected
  // remote is zero even when the local port is non-zero (the layout has no
  // remote to be zero or non-zero — the documented-layout truth, and the
  // reason connected-UDP selection cannot happen at parse time).
  const auto row = make_udp4_row({192, 0, 2, 9}, 40000, 5);
  const std::vector<IphlpTableRow> records =
      parse_udp_table_owner_pid(std::span<const std::uint8_t>(make_table(1, row)));
  CHECK(records.size() == 1);
  CHECK(records[0].local.port == 40000);
  CHECK(records[0].remote.port == 0);
  CHECK(address_is_zero(records[0].remote.address));
  CHECK(records[0].remote.address.family == AddressFamily::Ipv4);
}

void test_all_rows_kept_and_truncation_safety() {
  // Three v4 rows, all kept (no connected/unconnected filtering at parse
  // time — the layout cannot express the distinction).
  const auto rows = join_rows({
      make_udp4_row({10, 0, 0, 1}, 1000, 1),
      make_udp4_row({10, 0, 0, 2}, 1001, 2),
      make_udp4_row({10, 0, 0, 3}, 1002, 3),
  });
  const std::vector<IphlpTableRow> records =
      parse_udp_table_owner_pid(std::span<const std::uint8_t>(make_table(3, rows)));
  CHECK(records.size() == 3);
  for (std::size_t i = 0; i < records.size(); ++i) {
    check_udp_invariants(records[i]);
    CHECK(records[i].pid == static_cast<std::int32_t>(i + 1));
  }

  // dwNumEntries claims 4 rows; the budget holds one full row plus a torn
  // second. The parser decodes 1 row, no crash, nothing read past the span.
  const auto full = make_udp4_row({10, 0, 0, 4}, 1003, 4);
  std::vector<std::uint8_t> torn_rows = full;
  torn_rows.insert(torn_rows.end(), full.begin(), full.begin() + 6);
  const std::vector<IphlpTableRow> truncated =
      parse_udp_table_owner_pid(std::span<const std::uint8_t>(make_table(4, torn_rows)));
  CHECK(truncated.size() == 1);
  CHECK(truncated[0].pid == 4);

  // A huge dwNumEntries against one full v6 row still decodes just that row.
  const auto v6_row = make_udp6_row({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 0, 5353, 8);
  const std::vector<IphlpTableRow> huge =
      parse_udp6_table_owner_pid(
          std::span<const std::uint8_t>(make_table(0xffffffff, v6_row)));
  CHECK(huge.size() == 1);
  CHECK(huge[0].pid == 8);
}

void test_empty_span() {
  const std::vector<std::uint8_t> empty;
  CHECK(parse_udp_table_owner_pid(std::span<const std::uint8_t>(empty)).empty());
  CHECK(parse_udp6_table_owner_pid(std::span<const std::uint8_t>(empty)).empty());

  std::vector<std::uint8_t> header_only;
  append_u32_le(header_only, 3);
  CHECK(parse_udp6_table_owner_pid(std::span<const std::uint8_t>(header_only)).empty());
}

}  // namespace

int main() {
  test_udp4_rows_decode();
  test_udp6_row_scope_id_skip();
  test_remote_projected_zero_documented_layout();
  test_all_rows_kept_and_truncation_safety();
  test_empty_span();
  return 0;
}
