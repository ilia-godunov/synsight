// SPDX-License-Identifier: Apache-2.0
#pragma once

// IP Helper *_TABLE_OWNER_PID table decoders (design.md Decision 1, tasks
// 1.1-1.2) plus the path/name and error-mapping helpers (design.md Decision 2,
// task 1.3).
//
// Pure functions of bytes -> records, platform-free on purpose: no Windows
// header, no OS call, no ntohs/arpa dependency (design.md Decision 3). The
// documented MIB_*_OWNER_PID layouts are encoded as explicit little-endian /
// network-order byte reads over std::span<const std::uint8_t>, so the fixture
// tests in tests/unit/ run on Linux CI and the byte fixtures are stable on any
// host. Every parser decodes min(dwNumEntries, floor(remaining_bytes /
// row_size)) rows: a partial trailing row is skipped, never read past the
// span.

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "synsight/connection.hpp"

namespace synsight::windows10 {

// One row of an OWNER_PID table: the wire facts only (endpoints, TCP state,
// owning PID). Process path/start-time/attribution and the netns zeros are the
// transport's concern (design.md Decisions 2/3, ADR-0009) and are not carried
// here.
struct IphlpTableRow {
  // No default on purpose (connection.hpp): the parser sets it per row.
  Protocol protocol;
  TcpState tcp_state{TcpState::Unknown};  // Tcp only; Udp rows keep Unknown
  std::int32_t pid{0};
  Endpoint local;
  Endpoint remote;
};

// Decodes one MIB_TCPTABLE_OWNER_PID blob (24-byte rows): dwState (u32 LE),
// dwLocalAddr / dwRemoteAddr (network-order address bytes, copied verbatim),
// dwLocalPort / dwRemotePort (network byte order, the explicit swap), and
// dwOwningPid (u32 LE). Both endpoints are family Ipv4.
std::vector<IphlpTableRow> parse_tcp_table_owner_pid(std::span<const std::uint8_t> bytes);

// Decodes one MIB_TCP6TABLE_OWNER_PID blob (56-byte rows): ucLocalAddr[16] /
// ucRemoteAddr[16] (verbatim, family Ipv6), the two scope-id u32s are skipped
// (not projected into the record), ports in network byte order, dwState and
// dwOwningPid as u32 LE. An IPv4-mapped row (::ffff:a.b.c.d) keeps its
// canonical form: family stays Ipv6, 0xff in bytes[10..11], the v4 octets in
// bytes[12..15] (design.md Decision 1).
std::vector<IphlpTableRow> parse_tcp6_table_owner_pid(std::span<const std::uint8_t> bytes);

// Decodes one MIB_UDPTABLE_OWNER_PID blob (12-byte rows): dwLocalAddr
// (network order, verbatim, family Ipv4), dwLocalPort (network byte order),
// dwOwningPid (u32 LE). MIB_UDPROW_OWNER_PID carries no remote endpoint
// members (Microsoft Learn, udpmib.h); connected-UDP selection per ADR-0010
// cannot be applied at parse time; the record's remote endpoint is projected
// as zero and row-set policy belongs to the backend. Every row the table
// reports is kept.
std::vector<IphlpTableRow> parse_udp_table_owner_pid(std::span<const std::uint8_t> bytes);

// Decodes one MIB_UDP6TABLE_OWNER_PID blob (28-byte rows): ucLocalAddr[16]
// (verbatim, family Ipv6), dwLocalScopeId skipped, dwLocalPort (network byte
// order), dwOwningPid (u32 LE). MIB_UDP6ROW_OWNER_PID carries no remote
// endpoint members (Microsoft Learn, udpmib.h); connected-UDP selection per
// ADR-0010 cannot be applied at parse time; the record's remote endpoint is
// projected as zero and row-set policy belongs to the backend. Every row the
// table reports is kept.
std::vector<IphlpTableRow> parse_udp6_table_owner_pid(std::span<const std::uint8_t> bytes);

// UTF-16LE -> UTF-8 (design.md Decision 2, task 1.3). Code units are
// already-native u16 values, treated as UTF-16 code units. Valid BMP code
// points and surrogate pairs (U+10000..U+10FFFF -> 4-byte UTF-8) encode
// directly; each malformed unit (a lone low surrogate, or a high surrogate not
// followed by a low one, including a high surrogate at the end of the input)
// is substituted with U+FFFD. Pure: no locale, no platform call.
std::string utf16le_to_utf8(std::span<const std::uint16_t> code_units);

// The basename of a Windows path: primary separator '\', '/' tolerated — the
// split is on the LAST occurrence of either. "C:\Windows\System32\svchost.exe"
// -> "svchost.exe"; a bare name passes through; a trailing separator yields an
// empty result.
std::string basename_of(std::string_view path);

// winerror.h value -> completeness mark (design.md Decision 2). The numeric
// values are hard-coded so the parser TUs stay free of Windows headers:
// 0 (ERROR_SUCCESS) -> Complete, 5 (ERROR_ACCESS_DENIED) -> AccessDenied,
// 87 (ERROR_INVALID_PARAMETER: the PID no longer exists) -> ProcessExited,
// any other non-zero value -> PartialMetadata.
Completeness win32_error_to_completeness(std::uint32_t win32_error);

}  // namespace synsight::windows10
