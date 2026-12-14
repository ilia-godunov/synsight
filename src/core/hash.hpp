// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <span>

namespace synsight::detail {

// FNV-1a over raw bytes, seeded with a prior hash for combination. Used by
// the tracker's flow-key hash and the sync merge's identity-key hash.
inline std::size_t fnv1a_bytes(std::size_t seed, const void* data, std::size_t len) noexcept {
  std::size_t hash = seed;
  const std::span<const unsigned char> bytes(static_cast<const unsigned char*>(data), len);
  for (const unsigned char byte : bytes) {
    hash ^= byte;
    hash *= 1099511628211ull;
  }
  return hash;
}

}  // namespace synsight::detail
