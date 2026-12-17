// SPDX-License-Identifier: Apache-2.0
#pragma once

// QPC -> QueryInterruptTime conversion: the product-domain translation applied
// at decode (design.md Decision 1, tasks.md 1.2).
//
// The ETW session stamps every event in the session clock, which the stream
// sets to QPC (ClientContext = 1). The product stores ts_ns in the
// QueryInterruptTime domain (100 ns ticks since boot, advancing through
// suspend; ADR-0019), so every decoded timestamp goes through this linear map
// before it crosses the seam:
//
//   interrupt_ns(t) = IT0 + (t - QPC0) * 1e9 / qpf
//
// where (QPC0, IT0) is the anchor pair read immediately before the providers
// are enabled, `qpf` is QueryPerformanceFrequency (counts per second) and IT0
// is in nanoseconds (QueryInterruptTime 100 ns ticks * 100). All inputs are
// injected: the Windows reads and the double-read anchor agreement check
// (design.md Decision 1 refinement 1), the resume/periodic re-anchoring
// (refinement 2) and the session's PerfFreq cross-check belong to the session
// transport and the housekeeping timer (slice 3) and are NOT implemented here.
//
// Pure and total, no UB on any input:
//   * qpf == 0: the frequency is unusable -> returns last_emitted_ns.
//   * t < QPC0: the translation is clamped to IT0 before the non-decreasing
//     clamp; no unsigned-wrap subtraction is performed.
//   * delta * 1e9 needs a 128-bit intermediate (10 MHz * 30 min * 1e9 ~ 1.8e19
//     > 2^63, Decision 1 refinement 3): _umul128/_udiv128 under MSVC,
//     unsigned __int128 on the portable path. A quotient or sum that does not
//     fit in 64 bits saturates to UINT64_MAX.
//   * Non-decreasing invariant (Decision 1 refinement 2 (iii)): the result is
//     max(translated, last_emitted_ns) — pass 0 when nothing has been emitted
//     yet.

#include <cstdint>

namespace synsight::windows10 {

// Translates one QPC timestamp `qpc` (session clock ticks) into
// QueryInterruptTime nanoseconds. `qpc0` and `interrupt_time0_ns` are the
// session anchor pair, `qpf` the QPC frequency in counts/s, and
// `last_emitted_ns` the previous emitted timestamp (0 = none). The result is
// non-decreasing with respect to last_emitted_ns.
std::uint64_t qpc_to_interrupt_ns(std::uint64_t qpc, std::uint64_t qpc0,
                                  std::uint64_t interrupt_time0_ns,
                                  std::uint64_t qpf, std::uint64_t last_emitted_ns);

}  // namespace synsight::windows10
