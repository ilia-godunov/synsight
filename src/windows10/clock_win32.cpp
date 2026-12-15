// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and <windows.h> does not exist on this host. An empty TU
// passes the naming gate; the definitions below compile only under MSVC on
// the Windows CI job, where CMake selects this file under WIN32 (design.md
// Decision 5, Decision 7).
#ifdef _WIN32

#include "clock.hpp"

#include <cstdint>
#include <windows.h>

namespace synsight::detail {

// QueryInterruptTime: 100 ns units since boot, advancing through sleep and
// hibernation — CLOCK_BOOTTIME's defining property on Windows (ADR-0019).
// The source cannot fail, so the "returns 0" contract is never exercised.
std::uint64_t boottime_now_ns() noexcept {
  ULONGLONG ticks = 0;
  QueryInterruptTime(&ticks);
  return static_cast<std::uint64_t>(ticks) * 100ULL;
}

// FILETIME counts 100 ns units since 1601-01-01; subtract the 1601→1970
// epoch offset and scale by 100 for Unix-epoch nanoseconds (ADR-0003).
std::uint64_t realtime_now_ns() noexcept {
  FILETIME ft{};
  GetSystemTimePreciseAsFileTime(&ft);
  const ULONGLONG ticks = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) |
                          static_cast<ULONGLONG>(ft.dwLowDateTime);
  return (ticks - 116444736000000000ULL) * 100ULL;
}

std::int32_t current_pid() noexcept {
  return static_cast<std::int32_t>(GetCurrentProcessId());
}

std::uint64_t current_tid() noexcept {
  return static_cast<std::uint64_t>(GetCurrentThreadId());
}

}  // namespace synsight::detail

#endif  // _WIN32
