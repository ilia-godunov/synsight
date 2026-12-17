// SPDX-License-Identifier: Apache-2.0
#pragma once

// Pure housekeeping logic for the Windows ETW stream (design.md Decision 1
// refinements 1-2, tasks.md 3.3): the anchor double-read agreement check and
// the re-anchor decision predicate (periodic 1 s cadence + suspend-episode
// detection). Platform-free and total: no Windows header, no clock read, all
// inputs injected, so the Linux unit test exercises it directly.
//
// The transport and the stream source own the side effects: they read the
// clock pairs (QueryPerformanceCounter / QueryInterruptTime), arm the power
// notification, call EtwPipeline::set_anchor / housekeeping and push pending
// records. The arithmetic and the decision rules live here.
//
// Arithmetic (Decision 1 refinement 3): the QPC advance scaled to
// nanoseconds is
//   delta_ns = floor(delta_qpc * 1e9 / qpf)
// which needs a 128-bit intermediate for sessions of minutes: 10 MHz * 30 min
// * 1e9 ~ 1.8e19 > 2^63, and 60 min ~ 3.6e19 > 2^64. _umul128/_udiv128 under
// MSVC, unsigned __int128 otherwise, mirroring etw_clock.cpp. A quotient that
// does not fit in 64 bits saturates to UINT64_MAX.

#include <cstdint>

namespace synsight::windows10 {

// The anchor double-read agreement tolerance (Decision 1 refinement 1):
// two (QPC, QueryInterruptTime) pairs must agree linearly within 1 ms. The
// normal read skew is microseconds (the two user-mode reads are adjacent);
// a pair that straddles a suspend episode disagrees by the suspend duration.
inline constexpr std::uint64_t anchor_agreement_tolerance_ns = 1'000'000ULL;

// The housekeeping cadence (Decision 1 refinement 2 (ii), the Linux consumer's
// reap_interval_ms precedent): 1 s. Reaping and the periodic re-anchor both
// ride this cadence.
inline constexpr std::uint64_t housekeeping_interval_ns = 1'000'000'000ULL;

// Suspend-episode detection threshold (Decision 1 refinement 2 (i)): QPC is
// not specified to advance across suspend while QueryInterruptTime does, so an
// interrupt-time advance that exceeds the QPC-predicted advance by this much
// means the pair straddles a suspend episode. Normal QPC<->interrupt-time
// drift is sub-ppm (sub-ms over a cadence), so 100 ms separates the two cases.
inline constexpr std::uint64_t suspend_detection_threshold_ns = 100'000'000ULL;

// The absolute discrepancy in nanoseconds between the observed interrupt-time
// advance (it1_ns - it0_ns) and the QPC-predicted advance
// floor((qpc1 - qpc0) * 1e9 / qpf). Returns UINT64_MAX when qpf == 0, when
// either counter went backwards (qpc1 < qpc0 or it1_ns < it0_ns — a pair that
// is not linearly monotone), or when the scaled product does not fit in 64
// bits. Pure and total on every input.
std::uint64_t anchor_discrepancy_ns(std::uint64_t qpc0, std::uint64_t it0_ns,
                                    std::uint64_t qpc1, std::uint64_t it1_ns,
                                    std::uint64_t qpf) noexcept;

// True when the two (QPC, interrupt-time) pairs agree linearly within
// anchor_agreement_tolerance_ns (Decision 1 refinement 1).
bool anchor_pairs_agree(std::uint64_t qpc0, std::uint64_t it0_ns,
                        std::uint64_t qpc1, std::uint64_t it1_ns,
                        std::uint64_t qpf) noexcept;

// Why a housekeeping tick re-anchors (Decision 1 refinement 2).
enum class ReanchorReason : std::uint8_t {
  None,
  Periodic,  // the 1 s cadence elapsed in QPC time
  Suspend,   // a suspend episode was detected (IT advanced far beyond QPC)
};

// The re-anchor decision for one housekeeping tick against the anchor in
// effect (anchor_qpc, anchor_it_ns) and the freshly sampled pair
// (sample_qpc, sample_it_ns) at QPC frequency qpf:
//
//   * Suspend: the sample's interrupt-time advance exceeds the QPC-predicted
//     advance (floor(delta_qpc * 1e9 / qpf)) by at least
//     suspend_detection_threshold_ns. QPC does not advance across suspend
//     (ADR-0019's reason for rejecting it as the stored base) while
//     QueryInterruptTime does, so the excess is the suspend duration.
//   * Periodic: at least housekeeping_interval_ns (1 s = qpf ticks) of QPC
//     elapsed since the anchor — the drift-bounding cadence (Decision 1
//     refinement 2 (ii)).
//
// Suspend takes precedence when both apply. Returns None when qpf == 0 or the
// sample moved backwards in QPC (no elapsed time); a backwards interrupt time
// yields no suspend signal (the periodic rule still applies). Pure and total.
ReanchorReason reanchor_reason(std::uint64_t anchor_qpc,
                               std::uint64_t anchor_it_ns,
                               std::uint64_t sample_qpc,
                               std::uint64_t sample_it_ns,
                               std::uint64_t qpf) noexcept;

// Convenience wrapper: reanchor_reason(...) != ReanchorReason::None.
bool should_reanchor(std::uint64_t anchor_qpc, std::uint64_t anchor_it_ns,
                     std::uint64_t sample_qpc, std::uint64_t sample_it_ns,
                     std::uint64_t qpf) noexcept;

}  // namespace synsight::windows10
