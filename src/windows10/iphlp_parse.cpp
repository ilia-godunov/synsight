// SPDX-License-Identifier: Apache-2.0
#include "iphlp_parse.hpp"

#include <algorithm>
#include <cstddef>
#include <string>

namespace synsight::windows10 {

namespace {

// Table blob header: one u32 LE dwNumEntries, then rows immediately.
constexpr std::size_t table_header_size = 4;

// Documented row sizes (Microsoft Learn, tcpmib.h / udpmib.h).
constexpr std::size_t tcp4_row_size = 24;
constexpr std::size_t tcp6_row_size = 56;
constexpr std::size_t udp4_row_size = 12;
constexpr std::size_t udp6_row_size = 28;

// Explicit little-endian read: the parser is platform-free, so the bytes are
// composed by hand — no memcpy of a host-ordered word, no ntohs/ntohl.
std::uint32_t read_le32(const std::uint8_t* bytes) {
  return static_cast<std::uint32_t>(bytes[0]) |
         (static_cast<std::uint32_t>(bytes[1]) << 8) |
         (static_cast<std::uint32_t>(bytes[2]) << 16) |
         (static_cast<std::uint32_t>(bytes[3]) << 24);
}

// Port fields are network byte order (big-endian) in the low 16 bits of the
// DWORD: the explicit swap (b[0]<<8) | b[1]. The two following bytes are zero
// padding and are never read.
std::uint16_t read_net_port(const std::uint8_t* bytes) {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[0]) << 8) |
         static_cast<std::uint16_t>(bytes[1]);
}

// The MIB_TCP_STATE numbering (tcpmib.h) mapped onto the library's state set.
// DELETE_TCB (12) has no SOCK_DIAG analogue and maps to Unknown (design.md
// Decision 1); values outside the documented set, including 0, are Unknown.
TcpState tcp_state_from_mib(std::uint32_t state) {
  switch (state) {
    case 1:
      return TcpState::Closed;
    case 2:
      return TcpState::Listen;
    case 3:
      return TcpState::SynSent;
    case 4:
      return TcpState::SynReceived;
    case 5:
      return TcpState::Established;
    case 6:
      return TcpState::FinWait1;
    case 7:
      return TcpState::FinWait2;
    case 8:
      return TcpState::CloseWait;
    case 9:
      return TcpState::Closing;
    case 10:
      return TcpState::LastAck;
    case 11:
      return TcpState::TimeWait;
    case 12:
      return TcpState::Unknown;  // DELETE_TCB (design.md Decision 1)
    default:
      return TcpState::Unknown;
  }
}

// Network-order address bytes are the octets in order (in_addr / in6_addr
// format): copied verbatim, no bswap. IPv4 uses bytes[0..3] with the rest
// zero; IPv6 copies all 16, so an IPv4-mapped row keeps its canonical
// ::ffff:a.b.c.d form (design.md Decision 1).
void copy_address(const std::uint8_t* bytes, std::size_t width,
                  AddressFamily family, IpAddress& out) {
  out.bytes.fill(0);
  out.family = family;
  for (std::size_t i = 0; i < width; ++i) {
    out.bytes[i] = bytes[i];
  }
}

// One MIB_TCPROW_OWNER_PID row (24 bytes).
IphlpTableRow decode_tcp4_row(const std::uint8_t* row) {
  IphlpTableRow record;
  record.protocol = Protocol::Tcp;
  record.tcp_state = tcp_state_from_mib(read_le32(row + 0));
  copy_address(row + 4, 4, AddressFamily::Ipv4, record.local.address);
  record.local.port = read_net_port(row + 8);
  copy_address(row + 12, 4, AddressFamily::Ipv4, record.remote.address);
  record.remote.port = read_net_port(row + 16);
  record.pid = static_cast<std::int32_t>(read_le32(row + 20));
  return record;
}

// One MIB_TCP6ROW_OWNER_PID row (56 bytes).
IphlpTableRow decode_tcp6_row(const std::uint8_t* row) {
  IphlpTableRow record;
  record.protocol = Protocol::Tcp;
  copy_address(row + 0, 16, AddressFamily::Ipv6, record.local.address);
  // dwLocalScopeId (row + 16): skipped, not projected into the record.
  record.local.port = read_net_port(row + 20);
  copy_address(row + 24, 16, AddressFamily::Ipv6, record.remote.address);
  // dwRemoteScopeId (row + 40): skipped, not projected into the record.
  record.remote.port = read_net_port(row + 44);
  record.tcp_state = tcp_state_from_mib(read_le32(row + 48));
  record.pid = static_cast<std::int32_t>(read_le32(row + 52));
  return record;
}

// One MIB_UDPROW_OWNER_PID row (12 bytes). The layout carries no remote
// endpoint members (Microsoft Learn, udpmib.h): the remote endpoint is
// projected as zero and the row is kept (see iphlp_parse.hpp).
IphlpTableRow decode_udp4_row(const std::uint8_t* row) {
  IphlpTableRow record;
  record.protocol = Protocol::Udp;
  copy_address(row + 0, 4, AddressFamily::Ipv4, record.local.address);
  record.local.port = read_net_port(row + 4);
  record.pid = static_cast<std::int32_t>(read_le32(row + 8));
  record.remote.address.family = AddressFamily::Ipv4;  // port 0, bytes zero
  return record;
}

// One MIB_UDP6ROW_OWNER_PID row (28 bytes). No remote endpoint members either
// (Microsoft Learn, udpmib.h): remote projected as zero, row kept.
IphlpTableRow decode_udp6_row(const std::uint8_t* row) {
  IphlpTableRow record;
  record.protocol = Protocol::Udp;
  copy_address(row + 0, 16, AddressFamily::Ipv6, record.local.address);
  // dwLocalScopeId (row + 16): skipped, not projected into the record.
  record.local.port = read_net_port(row + 20);
  record.pid = static_cast<std::int32_t>(read_le32(row + 24));
  record.remote.address.family = AddressFamily::Ipv6;  // port 0, bytes zero
  return record;
}

// The row budget: min(dwNumEntries, floor(remaining_bytes / row_size)) rows.
// A partial trailing row is skipped — the parser never reads past the span.
template <typename Decoder>
std::vector<IphlpTableRow> parse_rows(std::span<const std::uint8_t> bytes,
                                      std::size_t row_size, Decoder decode) {
  std::vector<IphlpTableRow> rows;
  if (bytes.size() < table_header_size) {
    return rows;  // no dwNumEntries header: nothing to decode
  }
  const std::uint32_t entry_count = read_le32(bytes.data());
  const std::size_t capacity = (bytes.size() - table_header_size) / row_size;
  const std::size_t count = std::min<std::size_t>(entry_count, capacity);
  rows.reserve(count);
  const std::uint8_t* row = bytes.data() + table_header_size;
  for (std::size_t i = 0; i < count; ++i) {
    rows.push_back(decode(row));
    row += row_size;
  }
  return rows;
}

// --- UTF-16LE -> UTF-8 (task 1.3) ---------------------------------------------

constexpr std::uint32_t replacement_character = 0xfffd;  // U+FFFD
constexpr std::uint16_t high_surrogate_first = 0xd800;
constexpr std::uint16_t high_surrogate_last = 0xdbff;
constexpr std::uint16_t low_surrogate_first = 0xdc00;
constexpr std::uint16_t low_surrogate_last = 0xdfff;

void append_utf8(std::string& out, std::uint32_t code_point) {
  if (code_point <= 0x7f) {
    out.push_back(static_cast<char>(code_point));
  } else if (code_point <= 0x7ff) {
    out.push_back(static_cast<char>(0xc0 | (code_point >> 6)));
    out.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
  } else if (code_point <= 0xffff) {
    out.push_back(static_cast<char>(0xe0 | (code_point >> 12)));
    out.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
  } else {
    out.push_back(static_cast<char>(0xf0 | (code_point >> 18)));
    out.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3f)));
    out.push_back(static_cast<char>(0x80 | (code_point & 0x3f)));
  }
}

// --- winerror.h values, hard-coded so the parser TUs stay free of Windows
// headers (design.md Decision 2):
constexpr std::uint32_t error_success = 0;             // ERROR_SUCCESS
constexpr std::uint32_t error_access_denied = 5;       // ERROR_ACCESS_DENIED
constexpr std::uint32_t error_invalid_parameter = 87;  // ERROR_INVALID_PARAMETER

}  // namespace

std::vector<IphlpTableRow> parse_tcp_table_owner_pid(std::span<const std::uint8_t> bytes) {
  return parse_rows(bytes, tcp4_row_size, decode_tcp4_row);
}

std::vector<IphlpTableRow> parse_tcp6_table_owner_pid(std::span<const std::uint8_t> bytes) {
  return parse_rows(bytes, tcp6_row_size, decode_tcp6_row);
}

std::vector<IphlpTableRow> parse_udp_table_owner_pid(std::span<const std::uint8_t> bytes) {
  return parse_rows(bytes, udp4_row_size, decode_udp4_row);
}

std::vector<IphlpTableRow> parse_udp6_table_owner_pid(std::span<const std::uint8_t> bytes) {
  return parse_rows(bytes, udp6_row_size, decode_udp6_row);
}

std::string utf16le_to_utf8(std::span<const std::uint16_t> code_units) {
  std::string out;
  for (std::size_t i = 0; i < code_units.size(); ++i) {
    const std::uint16_t unit = code_units[i];
    if (unit >= high_surrogate_first && unit <= high_surrogate_last) {
      if (i + 1 < code_units.size() &&
          code_units[i + 1] >= low_surrogate_first &&
          code_units[i + 1] <= low_surrogate_last) {
        const std::uint32_t code_point =
            0x10000 + ((static_cast<std::uint32_t>(unit) - high_surrogate_first) << 10) +
            (static_cast<std::uint32_t>(code_units[i + 1]) - low_surrogate_first);
        append_utf8(out, code_point);
        ++i;  // the low surrogate is consumed by the pair
      } else {
        append_utf8(out, replacement_character);  // lone high surrogate
      }
    } else if (unit >= low_surrogate_first && unit <= low_surrogate_last) {
      append_utf8(out, replacement_character);  // lone low surrogate
    } else {
      append_utf8(out, unit);
    }
  }
  return out;
}

std::string basename_of(std::string_view path) {
  const std::size_t separator = path.find_last_of("\\/");
  if (separator == std::string_view::npos) {
    return std::string(path);
  }
  return std::string(path.substr(separator + 1));
}

Completeness win32_error_to_completeness(std::uint32_t win32_error) {
  switch (win32_error) {
    case error_success:
      return Completeness::Complete;
    case error_access_denied:
      return Completeness::AccessDenied;
    case error_invalid_parameter:
      return Completeness::ProcessExited;  // the PID no longer exists
    default:
      return Completeness::PartialMetadata;
  }
}

}  // namespace synsight::windows10
