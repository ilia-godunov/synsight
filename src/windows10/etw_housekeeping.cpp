// SPDX-License-Identifier: Apache-2.0
#include "etw_housekeeping.hpp"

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
constexpr std::uint64_t max_u64 = std::numeric_limits<std::uint64_t>::max();

// floor(delta * 1e9 / qpf) with a 128-bit intermediate, saturating to
// UINT64_MAX when the quotient does not fit (qpf must be non-zero). The same
// overflow class as etw_clock.cpp: 10 MHz * 60 min * 1e9 > 2^64.
std::uint64_t scale_delta_to_ns(std::uint64_t delta, std::uint64_t qpf) {
#ifdef _MSC_VER
  // _umul128 returns the low 64 bits and writes the high 64 bits through the
  // out parameter; _udiv128 divides the 128-bit pair (high, low) by qpf.
  // high >= qpf means the quotient would not fit in 64 bits.
  std::uint64_t high = 0;
  const std::uint64_t low = _umul128(delta, ns_per_second, &high);
  if (high >= qpf) {
    return max_u64;
  }
  std::uint64_t remainder = 0;
  return _udiv128(high, low, qpf, &remainder);
#else
  // __extension__ keeps -Wpedantic quiet about the GNU 128-bit integer type.
  __extension__ const unsigned __int128 product =
      static_cast<unsigned __int128>(delta) * ns_per_second;
  __extension__ const unsigned __int128 quotient = product / qpf;
  if (quotient > max_u64) {
    return max_u64;
  }
  return static_cast<std::uint64_t>(quotient);
#endif
}

// The periodic rule is "1 s of QPC ticks"; qpf counts per second, so the
// threshold is exactly qpf ticks only while the cadence is one second.
static_assert(housekeeping_interval_ns == ns_per_second,
              "periodic re-anchor assumes a 1 s housekeeping cadence");

}  // namespace

std::uint64_t anchor_discrepancy_ns(std::uint64_t qpc0, std::uint64_t it0_ns,
                                    std::uint64_t qpc1, std::uint64_t it1_ns,
                                    std::uint64_t qpf) noexcept {
  if (qpf == 0) {
    return max_u64;  // no usable frequency: agreement cannot be confirmed
  }
  if (qpc1 < qpc0 || it1_ns < it0_ns) {
    // A monotone counter pair moved backwards: not a linear agreement.
    return max_u64;
  }
  const std::uint64_t predicted_ns = scale_delta_to_ns(qpc1 - qpc0, qpf);
  if (predicted_ns == max_u64) {
    // The scaled QPC advance does not fit in 64 bits: treat as disagreement
    // rather than report a bogus small discrepancy.
    return max_u64;
  }
  const std::uint64_t observed_ns = it1_ns - it0_ns;
  return predicted_ns >= observed_ns ? predicted_ns - observed_ns
                                     : observed_ns - predicted_ns;
}

bool anchor_pairs_agree(std::uint64_t qpc0, std::uint64_t it0_ns,
                        std::uint64_t qpc1, std::uint64_t it1_ns,
                        std::uint64_t qpf) noexcept {
  return anchor_discrepancy_ns(qpc0, it0_ns, qpc1, it1_ns, qpf) <=
         anchor_agreement_tolerance_ns;
}

ReanchorReason reanchor_reason(std::uint64_t anchor_qpc,
                               std::uint64_t anchor_it_ns,
                               std::uint64_t sample_qpc,
                               std::uint64_t sample_it_ns,
                               std::uint64_t qpf) noexcept {
  if (qpf == 0) {
    return ReanchorReason::None;
  }
  if (sample_qpc < anchor_qpc) {
    return ReanchorReason::None;  // QPC moved backwards: no elapsed time
  }
  const std::uint64_t delta_qpc = sample_qpc - anchor_qpc;

  // Suspend episode (Decision 1 refinement 2 (i)): the interrupt clock
  // advanced far beyond what the QPC advance predicts. Only a forward
  // interrupt-time move can exceed the prediction.
  if (sample_it_ns > anchor_it_ns) {
    const std::uint64_t delta_it_ns = sample_it_ns - anchor_it_ns;
    const std::uint64_t predicted_ns = scale_delta_to_ns(delta_qpc, qpf);
    if (predicted_ns != max_u64 && delta_it_ns > predicted_ns &&
        delta_it_ns - predicted_ns >= suspend_detection_threshold_ns) {
      return ReanchorReason::Suspend;
    }
  }

  // Periodic cadence (Decision 1 refinement 2 (ii)): 1 s of QPC ticks.
  if (delta_qpc >= qpf) {
    return ReanchorReason::Periodic;
  }
  return ReanchorReason::None;
}

bool should_reanchor(std::uint64_t anchor_qpc, std::uint64_t anchor_it_ns,
                     std::uint64_t sample_qpc, std::uint64_t sample_it_ns,
                     std::uint64_t qpf) noexcept {
  return reanchor_reason(anchor_qpc, anchor_it_ns, sample_qpc, sample_it_ns,
                         qpf) != ReanchorReason::None;
}

}  // namespace synsight::windows10
