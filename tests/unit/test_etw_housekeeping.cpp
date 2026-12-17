// SPDX-License-Identifier: Apache-2.0
// Task 3.3: the pure ETW housekeeping logic (design.md Decision 1 refinements
// 1-2). Covers the anchor double-read agreement check (exact small values,
// tolerance edges, the minutes-long 128-bit boundary that a naive 64-bit
// multiply gets wrong, backward-counter and zero-frequency edges) and the
// re-anchor decision predicate (periodic 1 s cadence, suspend-episode
// detection and its threshold, precedence, the 60-minute boundary).
#include <cstdint>
#include <limits>

#include "etw_housekeeping.hpp"
#include "test_util.hpp"

namespace {

using synsight::windows10::anchor_agreement_tolerance_ns;
using synsight::windows10::anchor_discrepancy_ns;
using synsight::windows10::anchor_pairs_agree;
using synsight::windows10::housekeeping_interval_ns;
using synsight::windows10::reanchor_reason;
using synsight::windows10::ReanchorReason;
using synsight::windows10::should_reanchor;
using synsight::windows10::suspend_detection_threshold_ns;

constexpr std::uint64_t ten_mhz = 10'000'000ULL;
constexpr std::uint64_t anchor_qpc = 1'000'000'000ULL;
constexpr std::uint64_t anchor_it_ns = 5'000'000'000ULL;
constexpr std::uint64_t max_u64 = std::numeric_limits<std::uint64_t>::max();

// Portable test-side reference for floor(delta * 1e9 / qpf), written without
// 128-bit integers so it compiles under MSVC as well as GCC/Clang (the
// test_etw_clock.cpp fixture pattern). Independent of the production 128-bit
// intermediate, it still yields the exact boundary values.
std::uint64_t reference_ns_delta(std::uint64_t delta, std::uint64_t qpf) {
  const std::uint64_t ns_per_second = 1'000'000'000ULL;
  return (delta / qpf) * ns_per_second +
         ((delta % qpf) * ns_per_second) / qpf;
}

// The naive 64-bit computation the 128-bit intermediate exists to avoid:
// delta * 1e9 wraps modulo 2^64 for long sessions. Used only to prove the
// boundary fixtures actually exercise the 128-bit path.
std::uint64_t naive_ns_delta(std::uint64_t delta, std::uint64_t qpf) {
  return (delta * 1'000'000'000ULL) / qpf;
}

void test_agreement_passes_within_tolerance() {
  // Identical pairs: zero discrepancy, agreement.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc, anchor_it_ns,
                              ten_mhz) == 0);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns, anchor_qpc, anchor_it_ns,
                           ten_mhz));

  // 1 tick at 10 MHz = 100 ns.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                              anchor_it_ns + 100, ten_mhz) == 0);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                           anchor_it_ns + 100, ten_mhz));
  // A small discrepancy is reported exactly.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                              anchor_it_ns + 250, ten_mhz) == 150);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                           anchor_it_ns + 250, ten_mhz));

  // 0.1 s at 10 MHz = 1'000'000 ticks = 100'000'000 ns, exact.
  constexpr std::uint64_t tenth_second_ticks = 1'000'000ULL;
  constexpr std::uint64_t tenth_second_ns = 100'000'000ULL;
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + tenth_second_ticks,
                              anchor_it_ns + tenth_second_ns, ten_mhz) == 0);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + tenth_second_ticks,
                           anchor_it_ns + tenth_second_ns, ten_mhz));

  // Tolerance edges: a discrepancy of exactly the tolerance passes.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + tenth_second_ticks,
                              anchor_it_ns + tenth_second_ns +
                                  anchor_agreement_tolerance_ns,
                              ten_mhz) == anchor_agreement_tolerance_ns);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + tenth_second_ticks,
                           anchor_it_ns + tenth_second_ns +
                               anchor_agreement_tolerance_ns,
                           ten_mhz));
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + tenth_second_ticks,
                              anchor_it_ns + tenth_second_ns -
                                  anchor_agreement_tolerance_ns,
                              ten_mhz) == anchor_agreement_tolerance_ns);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + tenth_second_ticks,
                           anchor_it_ns + tenth_second_ns -
                               anchor_agreement_tolerance_ns,
                           ten_mhz));

  // Integer division floors: 1 tick at 3 Hz = 333'333'333 ns.
  CHECK(reference_ns_delta(1, 3) == 333'333'333ULL);
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                              anchor_it_ns + 333'333'333ULL, 3) == 0);
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                              anchor_it_ns + 333'333'334ULL, 3) == 1);
}

void test_agreement_fails_outside_tolerance() {
  constexpr std::uint64_t tenth_second_ticks = 1'000'000ULL;
  constexpr std::uint64_t tenth_second_ns = 100'000'000ULL;

  // One nanosecond past the bound, on either side, disagrees.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + tenth_second_ticks,
                              anchor_it_ns + tenth_second_ns +
                                  anchor_agreement_tolerance_ns + 1,
                              ten_mhz) == anchor_agreement_tolerance_ns + 1);
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                            anchor_qpc + tenth_second_ticks,
                            anchor_it_ns + tenth_second_ns +
                                anchor_agreement_tolerance_ns + 1,
                            ten_mhz));

  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + tenth_second_ticks,
                              anchor_it_ns + tenth_second_ns -
                                  anchor_agreement_tolerance_ns - 1,
                              ten_mhz) == anchor_agreement_tolerance_ns + 1);
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                            anchor_qpc + tenth_second_ticks,
                            anchor_it_ns + tenth_second_ns -
                                anchor_agreement_tolerance_ns - 1,
                            ten_mhz));

  // Zero QPC advance with a > tolerance interrupt-time advance.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc,
                              anchor_it_ns + anchor_agreement_tolerance_ns + 1,
                              ten_mhz) == anchor_agreement_tolerance_ns + 1);
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns, anchor_qpc,
                            anchor_it_ns + anchor_agreement_tolerance_ns + 1,
                            ten_mhz));
}

void test_128_bit_minutes_long_boundary() {
  // 30 min at 10 MHz = 1.8e10 ticks: delta * 1e9 = 1.8e19 exceeds 2^63 (a
  // signed 64-bit intermediate would overflow); the true advance is 1.8e12 ns.
  constexpr std::uint64_t thirty_minutes_ticks = 1'800'000'000ULL * 10ULL;
  CHECK(thirty_minutes_ticks == 18'000'000'000ULL);
  constexpr std::uint64_t thirty_minutes_ns = 1'800'000'000'000ULL;
  CHECK(reference_ns_delta(thirty_minutes_ticks, ten_mhz) == thirty_minutes_ns);
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + thirty_minutes_ticks,
                              anchor_it_ns + thirty_minutes_ns, ten_mhz) == 0);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + thirty_minutes_ticks,
                           anchor_it_ns + thirty_minutes_ns, ten_mhz));

  // 60 min at 10 MHz = 3.6e10 ticks: delta * 1e9 = 3.6e19 exceeds 2^64, so a
  // naive 64-bit multiply wraps; the 128-bit path still yields the exact
  // advance 3.6e12 ns and the pairs agree exactly.
  constexpr std::uint64_t sixty_minutes_ticks = 3'600'000'000ULL * 10ULL;
  CHECK(sixty_minutes_ticks == 36'000'000'000ULL);
  constexpr std::uint64_t sixty_minutes_ns = 3'600'000'000'000ULL;
  CHECK(reference_ns_delta(sixty_minutes_ticks, ten_mhz) == sixty_minutes_ns);

  // Prove the fixture discriminates: the naive wrapped product gives a
  // wrong, much smaller predicted advance.
  const std::uint64_t naive_predicted =
      naive_ns_delta(sixty_minutes_ticks, ten_mhz);
  CHECK(naive_predicted != sixty_minutes_ns);
  CHECK(naive_predicted < sixty_minutes_ns);
  CHECK(sixty_minutes_ns - naive_predicted >=
        suspend_detection_threshold_ns);

  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + sixty_minutes_ticks,
                              anchor_it_ns + sixty_minutes_ns, ten_mhz) == 0);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + sixty_minutes_ticks,
                           anchor_it_ns + sixty_minutes_ns, ten_mhz));

  // The same boundary with a 5 us observed skew: exact discrepancy, still
  // within tolerance; one nanosecond past the tolerance fails.
  constexpr std::uint64_t five_us_ns = 5'000ULL;
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns,
                              anchor_qpc + sixty_minutes_ticks,
                              anchor_it_ns + sixty_minutes_ns + five_us_ns,
                              ten_mhz) == five_us_ns);
  CHECK(anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                           anchor_qpc + sixty_minutes_ticks,
                           anchor_it_ns + sixty_minutes_ns + five_us_ns,
                           ten_mhz));
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns,
                            anchor_qpc + sixty_minutes_ticks,
                            anchor_it_ns + sixty_minutes_ns +
                                anchor_agreement_tolerance_ns + 1,
                            ten_mhz));
}

void test_discrepancy_edges() {
  // qpf == 0: no usable frequency, agreement cannot be confirmed.
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                              anchor_it_ns + 100, 0) == max_u64);
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns, anchor_qpc + 1,
                            anchor_it_ns + 100, 0));

  // Backwards QPC or interrupt time: not a linear agreement.
  CHECK(anchor_discrepancy_ns(anchor_qpc + 1, anchor_it_ns, anchor_qpc,
                              anchor_it_ns + 100, ten_mhz) == max_u64);
  CHECK(!anchor_pairs_agree(anchor_qpc + 1, anchor_it_ns, anchor_qpc,
                            anchor_it_ns + 100, ten_mhz));
  CHECK(anchor_discrepancy_ns(anchor_qpc, anchor_it_ns + 100, anchor_qpc + 1,
                              anchor_it_ns, ten_mhz) == max_u64);
  CHECK(!anchor_pairs_agree(anchor_qpc, anchor_it_ns + 100, anchor_qpc + 1,
                            anchor_it_ns, ten_mhz));

  // Scaled product overflow: treated as disagreement, never a small
  // discrepancy.
  CHECK(anchor_discrepancy_ns(0, 0, max_u64, 0, 1) == max_u64);
  CHECK(!anchor_pairs_agree(0, 0, max_u64, 0, 1));
}

void test_reanchor_periodic_cadence() {
  constexpr std::uint64_t one_second_ns = 1'000'000'000ULL;
  CHECK(housekeeping_interval_ns == one_second_ns);

  // 1 s of QPC ticks since the anchor, interrupts consistent: periodic.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz,
                        anchor_it_ns + one_second_ns, ten_mhz) ==
        ReanchorReason::Periodic);
  CHECK(should_reanchor(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz,
                        anchor_it_ns + one_second_ns, ten_mhz));

  // One tick short of the cadence: no re-anchor, interrupts consistent.
  const std::uint64_t just_under_ns = reference_ns_delta(ten_mhz - 1, ten_mhz);
  CHECK(just_under_ns == 999'999'900ULL);
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz - 1,
                        anchor_it_ns + just_under_ns, ten_mhz) ==
        ReanchorReason::None);
  CHECK(!should_reanchor(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz - 1,
                         anchor_it_ns + just_under_ns, ten_mhz));

  // No elapsed time: no re-anchor.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc, anchor_it_ns,
                        ten_mhz) == ReanchorReason::None);

  // Odd frequency: qpf counts per second, so 3 ticks = 1 s at 3 Hz.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + 3,
                        anchor_it_ns + one_second_ns, 3) ==
        ReanchorReason::Periodic);
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + 2,
                        anchor_it_ns + reference_ns_delta(2, 3), 3) ==
        ReanchorReason::None);
}

void test_reanchor_suspend_episode() {
  // QPC advanced 50 ms while interrupt time advanced 60 s: a suspend episode.
  constexpr std::uint64_t fifty_ms_ticks = 500'000ULL;
  constexpr std::uint64_t fifty_ms_ns = 50'000'000ULL;
  constexpr std::uint64_t sixty_s_ns = 60'000'000'000ULL;
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns,
                        anchor_qpc + fifty_ms_ticks,
                        anchor_it_ns + sixty_s_ns, ten_mhz) ==
        ReanchorReason::Suspend);
  CHECK(should_reanchor(anchor_qpc, anchor_it_ns,
                        anchor_qpc + fifty_ms_ticks,
                        anchor_it_ns + sixty_s_ns, ten_mhz));

  // Normal 50 ms tick with consistent interrupt time: not a suspend.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns,
                        anchor_qpc + fifty_ms_ticks,
                        anchor_it_ns + fifty_ms_ns, ten_mhz) ==
        ReanchorReason::None);

  // Suspend threshold edges: 1 ms of QPC predicts 1'000'000 ns.
  constexpr std::uint64_t one_ms_ticks = 10'000ULL;
  constexpr std::uint64_t one_ms_ns = 1'000'000ULL;
  CHECK(reanchor_reason(
            anchor_qpc, anchor_it_ns, anchor_qpc + one_ms_ticks,
            anchor_it_ns + one_ms_ns + suspend_detection_threshold_ns,
            ten_mhz) == ReanchorReason::Suspend);
  CHECK(reanchor_reason(
            anchor_qpc, anchor_it_ns, anchor_qpc + one_ms_ticks,
            anchor_it_ns + one_ms_ns + suspend_detection_threshold_ns - 1,
            ten_mhz) == ReanchorReason::None);

  // Interrupt time advanced less than predicted: negative excess, not a
  // suspend signal.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + one_ms_ticks,
                        anchor_it_ns + 500'000ULL, ten_mhz) ==
        ReanchorReason::None);

  // Both rules apply: suspend takes precedence over periodic.
  constexpr std::uint64_t ten_s_ticks = 10ULL * ten_mhz;
  constexpr std::uint64_t ten_s_ns = 10'000'000'000ULL;
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + ten_s_ticks,
                        anchor_it_ns + ten_s_ns + sixty_s_ns, ten_mhz) ==
        ReanchorReason::Suspend);

  // Backwards interrupt time is not a suspend signal (periodic still rules).
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + one_ms_ticks,
                        anchor_it_ns - 1, ten_mhz) == ReanchorReason::None);
  // Backwards QPC: no elapsed time, no re-anchor even with an IT jump.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc - 1,
                        anchor_it_ns + sixty_s_ns, ten_mhz) ==
        ReanchorReason::None);
  // Zero frequency: no decision possible.
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz,
                        anchor_it_ns + 1'000'000'000ULL, 0) ==
        ReanchorReason::None);
  CHECK(!should_reanchor(anchor_qpc, anchor_it_ns, anchor_qpc + ten_mhz,
                         anchor_it_ns + 1'000'000'000ULL, 0));

  // 60-minute boundary through the predicate: the exact 128-bit advance has
  // zero excess, so the answer is Periodic, never Suspend — a naive 64-bit
  // multiply would read the wrapped prediction as a ~30-minute suspend.
  constexpr std::uint64_t sixty_minutes_ticks = 3'600'000'000ULL * 10ULL;
  constexpr std::uint64_t sixty_minutes_ns = 3'600'000'000'000ULL;
  const std::uint64_t naive_predicted =
      naive_ns_delta(sixty_minutes_ticks, ten_mhz);
  CHECK(naive_predicted < sixty_minutes_ns);
  CHECK(sixty_minutes_ns - naive_predicted >=
        suspend_detection_threshold_ns);
  CHECK(reanchor_reason(anchor_qpc, anchor_it_ns,
                        anchor_qpc + sixty_minutes_ticks,
                        anchor_it_ns + sixty_minutes_ns, ten_mhz) ==
        ReanchorReason::Periodic);
}

}  // namespace

int main() {
  test_agreement_passes_within_tolerance();
  test_agreement_fails_outside_tolerance();
  test_128_bit_minutes_long_boundary();
  test_discrepancy_edges();
  test_reanchor_periodic_cadence();
  test_reanchor_suspend_episode();
  return 0;
}
