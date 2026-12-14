// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace synsight::detail {

// CLOCK_BOOTTIME nanoseconds: the stream's single clock domain (ADR-0003).
// Returns 0 when the clock cannot be read (the stream never sees the failure
// as an exception; callers of the timer treat 0 as a valid epoch point).
std::uint64_t boottime_now_ns() noexcept;

// CLOCK_REALTIME nanoseconds, sampled beside boottime for the wall-clock
// anchor (ADR-0003). Returns 0 on failure.
std::uint64_t realtime_now_ns() noexcept;

}  // namespace synsight::detail
