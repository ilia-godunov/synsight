// SPDX-License-Identifier: Apache-2.0
#pragma once

// The thin Windows-only OS-calling layer of the parser/transport split
// (design.md Decision 3): GetExtendedTcpTable / GetExtendedUdpTable with the
// documented sizing loop (Decision 1), OpenProcess +
// QueryFullProcessImageNameW (Decision 2) and GetProcessTimes (Decision 4).
//
// The declarations are platform-free on purpose: no Windows header, no OS
// call, and only standard types plus the iphlp_parse decoders' byte blobs
// cross this boundary. The definitions live in iphlp_transport.cpp, compiled
// only under the CMake WIN32 variable (design.md Decision 7) and exercised by
// the live verification (task 4.3), exactly as the Linux transport is
// exercised by the e2e suite. The transport never decodes table bytes: the
// parser never allocates tables, the transport never parses them (Decision 3).

#include <cstdint>
#include <string>
#include <vector>

namespace synsight::windows10 {

// Which OWNER_PID extended table to fetch (design.md Decision 1). Four fetches
// per snapshot: one table per protocol per address family.
enum class IphlpTableKind : std::uint8_t {
  TcpV4,
  TcpV6,
  UdpV4,
  UdpV6,
};

// Transport failure: a GetExtended*Table / OpenProcess / handle-query failure
// carrying the winerror.h code. The backend maps it — win32_error_to_completeness
// for the per-record marks (Decision 2), the InsufficientPrivileges boundary
// for the enumeration itself (the Linux backend's precedent).
struct IphlpError {
  std::uint32_t win32_error{0};
};

// Fetches one OWNER_PID table blob with the documented sizing pattern
// (design.md Decision 1): call with a zero size to learn the required size
// (ERROR_INSUFFICIENT_BUFFER), allocate, retry — repeating while the table
// grew between calls. The result is the raw MIB_*TABLE_OWNER_PID blob
// (dwNumEntries header + rows), handed to the pure parsers in iphlp_parse.hpp
// unread. Throws IphlpError on failure (including the sizing call itself
// failing with something other than ERROR_INSUFFICIENT_BUFFER).
std::vector<std::uint8_t> fetch_owner_pid_table(IphlpTableKind kind);

// RAII process handle (design.md Decision 2): opened with
// PROCESS_QUERY_LIMITED_INFORMATION — the least rights that permit the
// image-name query and GetProcessTimes (Decision 2 rejects the broader
// PROCESS_QUERY_INFORMATION). The constructor throws IphlpError when the open
// fails; the error drives the completeness mark via
// win32_error_to_completeness (ERROR_ACCESS_DENIED -> AccessDenied,
// ERROR_INVALID_PARAMETER -> ProcessExited, anything else ->
// PartialMetadata).
class IphlpProcess {
 public:
  explicit IphlpProcess(std::int32_t pid);
  ~IphlpProcess();

  IphlpProcess(IphlpProcess&& other) noexcept;
  IphlpProcess& operator=(IphlpProcess&& other) noexcept;
  IphlpProcess(const IphlpProcess&) = delete;
  IphlpProcess& operator=(const IphlpProcess&) = delete;

  // QueryFullProcessImageNameW: the full device path in UTF-16 (\\?\ prefix
  // included). Empty on failure — the caller maps it to
  // Completeness::PartialMetadata (Decision 2: "any other failure of the
  // image-name query"). The UTF-16 -> UTF-8 conversion is the parser layer's
  // pure function (utf16le_to_utf8); the transport hands over the wstring
  // untouched.
  std::wstring image_path() const;

  // GetProcessTimes creation time, combined from the FILETIME: 100 ns units
  // since 1601-01-01 UTC. 0 on failure — the caller maps it to
  // Completeness::PartialMetadata. The epoch conversion and the 10 ms
  // quantisation are the backend's job (Decision 4), not the transport's.
  std::uint64_t creation_time_100ns() const;

 private:
  // The HANDLE, stored as void* so this header stays free of Windows types
  // (ADR-0007's platform-free rule applied to the transport surface too).
  void* handle_{nullptr};
};

}  // namespace synsight::windows10
