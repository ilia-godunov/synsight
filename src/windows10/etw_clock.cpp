// SPDX-License-Identifier: Apache-2.0
#include "etw_clock.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>

// _umul128 / _udiv128 are MSVC x64 intrinsics; the header is included only in
// the MSVC branch so the TU stays Windows-header-free on Linux, where the
// portable unsigned __int128 path is compiled and fixture-tested.
#ifdef _MSC_VER
#include <intrin.h>
#endif

namespace synsight::windows10 {

namespace {

constexpr std::uint64_t ns_per_second = 1'000'000'000ULL;

// Computes floor(delta * 1e9 / qpf) with a 128-bit intermediate, saturating
// to UINT64_MAX when the quotient does not fit (qpf must be non-zero).
std::uint64_t scale_delta_to_ns(std::uint64_t delta, std::uint64_t qpf) {
#ifdef _MSC_VER
  // _umul128 returns the low 64 bits and writes the high 64 bits through the
  // out parameter; _udiv128 divides the 128-bit pair (high, low) by qpf.
  // high >= qpf means the quotient would not fit in 64 bits.
  std::uint64_t high = 0;
  const std::uint64_t low = _umul128(delta, ns_per_second, &high);
  if (high >= qpf) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  std::uint64_t remainder = 0;
  return _udiv128(high, low, qpf, &remainder);
#else
  // __extension__ keeps -Wpedantic quiet about the GNU 128-bit integer type.
  __extension__ const unsigned __int128 product =
      static_cast<unsigned __int128>(delta) * ns_per_second;
  __extension__ const unsigned __int128 quotient = product / qpf;
  if (quotient > std::numeric_limits<std::uint64_t>::max()) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return static_cast<std::uint64_t>(quotient);
#endif
}

}  // namespace

std::uint64_t qpc_to_interrupt_ns(std::uint64_t qpc, std::uint64_t qpc0,
                                  std::uint64_t interrupt_time0_ns,
                                  std::uint64_t qpf,
                                  std::uint64_t last_emitted_ns) {
  if (qpf == 0) {
    return last_emitted_ns;
  }

  // Before the anchor, clamp the translation to the anchor: no unsigned-wrap
  // subtraction (Decision 1's total-function edge).
  std::uint64_t translated = interrupt_time0_ns;
  if (qpc >= qpc0) {
    const std::uint64_t offset_ns = scale_delta_to_ns(qpc - qpc0, qpf);
    const std::uint64_t max = std::numeric_limits<std::uint64_t>::max();
    if (offset_ns > max - interrupt_time0_ns) {
      translated = max;
    } else {
      translated = interrupt_time0_ns + offset_ns;
    }
  }

  // The non-decreasing invariant backstop (Decision 1 refinement 2 (iii)).
  return std::max(translated, last_emitted_ns);
}

}  // namespace synsight::windows10
