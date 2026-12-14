// SPDX-License-Identifier: Apache-2.0
#include "clock.hpp"

#include <ctime>

namespace synsight::detail {

namespace {

std::uint64_t timespec_to_ns(const timespec& ts) noexcept {
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000u +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

}  // namespace

std::uint64_t boottime_now_ns() noexcept {
  timespec ts{};
  if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
    return 0;
  }
  return timespec_to_ns(ts);
}

std::uint64_t realtime_now_ns() noexcept {
  timespec ts{};
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
    return 0;
  }
  return timespec_to_ns(ts);
}

}  // namespace synsight::detail
