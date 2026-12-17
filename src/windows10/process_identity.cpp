// SPDX-License-Identifier: Apache-2.0
#include "process_identity.hpp"

namespace synsight::windows10 {

namespace {

// 1601-01-01 -> 1970-01-01 in 100 ns FILETIME units.
constexpr std::uint64_t filetime_unix_epoch_offset = 116444736000000000ULL;
constexpr std::uint64_t ns_per_filetime_tick = 100ULL;

}  // namespace

std::uint64_t quantise_creation_time(std::uint64_t filetime_100ns) {
  const std::uint64_t unix_ns =
      (filetime_100ns - filetime_unix_epoch_offset) * ns_per_filetime_tick;
  return (unix_ns / start_time_quantum_ns) * start_time_quantum_ns;
}

}  // namespace synsight::windows10
