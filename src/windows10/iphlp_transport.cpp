// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and <windows.h>/<iphlpapi.h> do not exist on this host. An
// empty TU passes the naming gate; the definitions below compile only under
// MSVC on the Windows CI job, where CMake selects this file under WIN32
// (design.md Decision 7).
#ifdef _WIN32

#include "iphlp_transport.hpp"

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

namespace synsight::windows10 {

namespace {

// Table-class selection (design.md Decision 1, Risks): one unconditional
// constant per table — TCP_TABLE_OWNER_PID_ALL and UDP_TABLE_OWNER_PID —
// returns the FULL connection set at both elevation levels (ADR-0020;
// live-verified in task 4.3 on the owner's machines); the unelevated-vs-
// elevated difference is attribution only. No elevation-dependent selection.
constexpr TCP_TABLE_CLASS tcp_table_class = TCP_TABLE_OWNER_PID_ALL;
constexpr UDP_TABLE_CLASS udp_table_class = UDP_TABLE_OWNER_PID;

// The documented GetExtended*Table sizing pattern (Decision 1): the first
// call carries a zero size and fails with ERROR_INSUFFICIENT_BUFFER while
// filling the required size; allocate, retry; repeat while the table grew
// between calls. The parser never allocates tables — the transport does
// (Decision 3).
template <typename FetchFn>
std::vector<std::uint8_t> fetch_with_sizing(FetchFn fetch) {
  ULONG size = 0;
  DWORD error = fetch(nullptr, &size);
  while (error == ERROR_INSUFFICIENT_BUFFER) {
    std::vector<std::uint8_t> buffer(size);
    error = fetch(buffer.data(), &size);
    if (error == ERROR_INSUFFICIENT_BUFFER) {
      continue;  // the table grew between calls: the new size is in `size`
    }
    if (error != NO_ERROR) {
      throw IphlpError{static_cast<std::uint32_t>(error)};
    }
    buffer.resize(size);  // on success `size` carries the bytes written
    return buffer;
  }
  // The sizing call itself failed with something other than the documented
  // ERROR_INSUFFICIENT_BUFFER: no required size, nothing to retry.
  throw IphlpError{static_cast<std::uint32_t>(error)};
}

}  // namespace

std::vector<std::uint8_t> fetch_owner_pid_table(IphlpTableKind kind) {
  switch (kind) {
    case IphlpTableKind::TcpV4:
      return fetch_with_sizing([&](void* table, ULONG* size) {
        return GetExtendedTcpTable(table, size, FALSE, AF_INET, tcp_table_class, 0);
      });
    case IphlpTableKind::TcpV6:
      return fetch_with_sizing([&](void* table, ULONG* size) {
        return GetExtendedTcpTable(table, size, FALSE, AF_INET6, tcp_table_class, 0);
      });
    case IphlpTableKind::UdpV4:
      return fetch_with_sizing([&](void* table, ULONG* size) {
        return GetExtendedUdpTable(table, size, FALSE, AF_INET, udp_table_class, 0);
      });
    case IphlpTableKind::UdpV6:
      return fetch_with_sizing([&](void* table, ULONG* size) {
        return GetExtendedUdpTable(table, size, FALSE, AF_INET6, udp_table_class, 0);
      });
  }
  return {};
}

IphlpProcess::IphlpProcess(std::int32_t pid) {
  const HANDLE handle =
      OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(pid));
  if (handle == nullptr) {
    throw IphlpError{static_cast<std::uint32_t>(GetLastError())};
  }
  handle_ = handle;
}

IphlpProcess::IphlpProcess(IphlpProcess&& other) noexcept : handle_(other.handle_) {
  other.handle_ = nullptr;
}

IphlpProcess& IphlpProcess::operator=(IphlpProcess&& other) noexcept {
  if (this != &other) {
    if (handle_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(handle_));
    }
    handle_ = other.handle_;
    other.handle_ = nullptr;
  }
  return *this;
}

IphlpProcess::~IphlpProcess() {
  if (handle_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(handle_));
  }
}

std::wstring IphlpProcess::image_path() const {
  // QueryFullProcessImageNameW has no documented "call with a NULL buffer to
  // learn the required size" contract (unlike GetModuleFileNameEx /
  // GetFinalPathNameByHandle): lpdwSize is the buffer size in characters on
  // input, and on success it receives the characters written, excluding the
  // terminating null. MSDN documents no insufficient-buffer error, so an
  // undersized buffer truncates rather than retrying — the buffer must be
  // sized right on the single call. It is sized once at the documented
  // long-path ceiling (32,767 UTF-16 units plus the terminating null, MSDN
  // "Maximum Path Length Limitation"), which no path the system can hold
  // exceeds, so a valid path can never truncate or silently fail here.
  constexpr DWORD max_path_units = 32768;  // 32,767 max path + terminating NUL
  std::wstring path(max_path_units, L'\0');
  DWORD size = max_path_units;
  if (QueryFullProcessImageNameW(static_cast<HANDLE>(handle_), 0, path.data(),
                                 &size) == 0) {
    return {};
  }
  path.resize(size);  // chars written, excluding the terminating null
  return path;
}

std::uint64_t IphlpProcess::creation_time_100ns() const {
  FILETIME creation{};
  FILETIME exit{};
  FILETIME kernel{};
  FILETIME user{};
  if (GetProcessTimes(static_cast<HANDLE>(handle_), &creation, &exit, &kernel,
                      &user) == 0) {
    return 0;
  }
  return (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32) |
         static_cast<std::uint64_t>(creation.dwLowDateTime);
}

}  // namespace synsight::windows10

#endif  // _WIN32
