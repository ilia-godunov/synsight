// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace synsight::detail {

// The stream's single monotonic clock domain, in nanoseconds: a base that
// survives suspend (ADR-0003; ADR-0019 names the Windows source).
// CLOCK_BOOTTIME on Linux, QueryInterruptTime on Windows. Returns 0 when the
// clock cannot be read (the stream never sees the failure as an exception;
// callers of the timer treat 0 as a valid epoch point).
std::uint64_t boottime_now_ns() noexcept;

// Wall-clock nanoseconds, sampled beside boottime for the wall-clock anchor
// (ADR-0003): CLOCK_REALTIME on Linux, GetSystemTimePreciseAsFileTime on
// Windows. Returns 0 on failure.
std::uint64_t realtime_now_ns() noexcept;

// Process identity for the diagnostics record: getpid() on Linux,
// GetCurrentProcessId() on Windows.
std::int32_t current_pid() noexcept;

// Thread identity for the diagnostics record: gettid() on Linux,
// GetCurrentThreadId() on Windows.
std::uint64_t current_tid() noexcept;

// The four platform primitives above are declared here and defined per
// platform at link time — src/core/clock.cpp on Linux,
// src/windows10/clock_win32.cpp on Windows — so core has no platform include
// and no platform conditional in its clock code (ADR-0007).
}  // namespace synsight::detail
