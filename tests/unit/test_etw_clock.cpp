// SPDX-License-Identifier: Apache-2.0
// Task 1.2: QPC -> QueryInterruptTime conversion is a pure function, tested on
// Linux with injected anchor/frequency: delta = 0, small exact values, the
// minutes-long 128-bit boundary (delta * 1e9 > 2^63 and > 2^64), the
// non-decreasing clamp, the t < QPC0 and qpf == 0 edges, and saturation of
// out-of-range results.
#include <cstdint>
#include <limits>

#include "etw_clock.hpp"
#include "test_util.hpp"

namespace {

using synsight::windows10::qpc_to_interrupt_ns;

constexpr std::uint64_t ten_mhz = 10'000'000ULL;
constexpr std::uint64_t initial_qpc = 1'000'000'000ULL;
constexpr std::uint64_t initial_it_ns = 5'000'000'000ULL;

// Portable test-side reference for floor(delta * 1e9 / qpf), written without
// 128-bit integers so it compiles under MSVC as well as GCC/Clang:
//   floor(delta * 1e9 / qpf)
//     = (delta / qpf) * 1e9 + floor((delta % qpf) * 1e9 / qpf)
// The remainder term is exact in 64 bits in the test's frequency domain
// (qpf = 10 MHz -> (delta % qpf) * 1e9 < 10^16). Independent of the
// production 128-bit intermediate, it still yields the exact boundary values
// that a naive delta * 1e9 multiply would get wrong.
std::uint64_t reference_interrupt_ns(std::uint64_t delta, std::uint64_t qpf) {
  const std::uint64_t ns_per_second = 1'000'000'000ULL;
  const std::uint64_t whole_seconds = delta / qpf;
  const std::uint64_t remainder_ticks = delta % qpf;
  return whole_seconds * ns_per_second +
         (remainder_ticks * ns_per_second) / qpf;
}

void test_zero_delta_returns_anchor() {
  CHECK(qpc_to_interrupt_ns(initial_qpc, initial_qpc, initial_it_ns, ten_mhz, 0) ==
        initial_it_ns);
}

void test_small_exact_value() {
  // 0.1 s at 10 MHz = 1'000'000 ticks -> 100 ms = 100'000'000 ns.
  CHECK(qpc_to_interrupt_ns(initial_qpc + 1'000'000ULL, initial_qpc, initial_it_ns,
                            ten_mhz, 0) == initial_it_ns + 100'000'000ULL);
  // 1 tick at 10 MHz = 100 ns.
  CHECK(qpc_to_interrupt_ns(initial_qpc + 1, initial_qpc, initial_it_ns, ten_mhz, 0) ==
        initial_it_ns + 100ULL);
  // Integer division floors: 1 tick at 3 Hz = 333'333'333 ns.
  CHECK(qpc_to_interrupt_ns(initial_qpc + 1, initial_qpc, initial_it_ns, 3, 0) ==
        initial_it_ns + 333'333'333ULL);
}

void test_minutes_long_128_bit_boundary() {
  // 30 min at 10 MHz = 1'800 s * 10'000'000 = 1.8e10 ticks. The product
  // delta * 1e9 = 1.8e19 exceeds 2^63 (a signed 64-bit intermediate would
  // overflow), while the true offset is 1800 s = 1.8e12 ns.
  constexpr std::uint64_t thirty_minutes_ticks = 1'800'000'000ULL * 10ULL;
  CHECK(thirty_minutes_ticks == 18'000'000'000ULL);
  const std::uint64_t expected_offset =
      reference_interrupt_ns(thirty_minutes_ticks, ten_mhz);
  CHECK(expected_offset == 1'800'000'000'000ULL);
  CHECK(qpc_to_interrupt_ns(initial_qpc + thirty_minutes_ticks, initial_qpc,
                            initial_it_ns, ten_mhz, 0) ==
        initial_it_ns + expected_offset);

  // 60 min at 10 MHz = 3.6e10 ticks: delta * 1e9 = 3.6e19 exceeds 2^64 (even
  // an unsigned 64-bit intermediate overflows); the 128-bit path still yields
  // the exact offset 3600 s = 3.6e12 ns.
  constexpr std::uint64_t sixty_minutes_ticks = 3'600'000'000ULL * 10ULL;
  CHECK(sixty_minutes_ticks == 36'000'000'000ULL);
  const std::uint64_t long_offset =
      reference_interrupt_ns(sixty_minutes_ticks, ten_mhz);
  CHECK(long_offset == 3'600'000'000'000ULL);
  CHECK(qpc_to_interrupt_ns(initial_qpc + sixty_minutes_ticks, initial_qpc,
                            initial_it_ns, ten_mhz, 0) ==
        initial_it_ns + long_offset);
}

void test_non_decreasing_clamp() {
  const std::uint64_t last_emitted = initial_it_ns + 50'000'000ULL;  // +50 ms
  // Translation below last_emitted clamps up to it: delta 0 -> IT0, and a
  // 10 ms translation is still below the 50 ms last emitted value.
  CHECK(qpc_to_interrupt_ns(initial_qpc, initial_qpc, initial_it_ns, ten_mhz,
                            last_emitted) == last_emitted);
  CHECK(qpc_to_interrupt_ns(initial_qpc + 100'000ULL, initial_qpc, initial_it_ns, ten_mhz,
                            last_emitted) == last_emitted);
  // Translation equal to last_emitted passes through unchanged.
  CHECK(qpc_to_interrupt_ns(initial_qpc + 500'000ULL, initial_qpc, initial_it_ns, ten_mhz,
                            last_emitted) == last_emitted);
  // A normal translation above last_emitted passes through exactly (100 ms).
  CHECK(qpc_to_interrupt_ns(initial_qpc + 1'000'000ULL, initial_qpc, initial_it_ns, ten_mhz,
                            last_emitted) == initial_it_ns + 100'000'000ULL);
}

void test_time_before_anchor_clamps_to_anchor() {
  // t < QPC0: the translation clamps to IT0, with no unsigned-wrap
  // subtraction.
  CHECK(qpc_to_interrupt_ns(initial_qpc - 1, initial_qpc, initial_it_ns, ten_mhz, 0) ==
        initial_it_ns);
  CHECK(qpc_to_interrupt_ns(0, initial_qpc, initial_it_ns, ten_mhz, 0) ==
        initial_it_ns);
  // The non-decreasing clamp still applies after the anchor clamp.
  const std::uint64_t last_emitted = initial_it_ns + 1'000ULL;
  CHECK(qpc_to_interrupt_ns(initial_qpc - 1, initial_qpc, initial_it_ns, ten_mhz,
                            last_emitted) == last_emitted);
  CHECK(qpc_to_interrupt_ns(0, initial_qpc, initial_it_ns, ten_mhz, last_emitted) ==
        last_emitted);
}

void test_zero_frequency_returns_last_emitted() {
  CHECK(qpc_to_interrupt_ns(initial_qpc + 123, initial_qpc, initial_it_ns, 0, 0) == 0);
  CHECK(qpc_to_interrupt_ns(initial_qpc + 123, initial_qpc, initial_it_ns, 0, 777) == 777);
  CHECK(qpc_to_interrupt_ns(0, initial_qpc, initial_it_ns, 0, 777) == 777);
}

void test_saturation_on_overflow() {
  const std::uint64_t max = std::numeric_limits<std::uint64_t>::max();
  // Quotient overflow: delta * 1e9 / 1 exceeds 64 bits -> saturates.
  CHECK(qpc_to_interrupt_ns(max, 0, 0, 1, 0) == max);
  // Addition overflow: IT0 + 100 ms exceeds 64 bits -> saturates.
  CHECK(qpc_to_interrupt_ns(1'000'000ULL, 0, max - 1, ten_mhz, 0) == max);
  // The non-decreasing clamp still applies to a saturated translation.
  CHECK(qpc_to_interrupt_ns(max, 0, 0, 1, 123) == max);
}

}  // namespace

int main() {
  test_zero_delta_returns_anchor();
  test_small_exact_value();
  test_minutes_long_128_bit_boundary();
  test_non_decreasing_clamp();
  test_time_before_anchor_clamps_to_anchor();
  test_zero_frequency_returns_last_emitted();
  test_saturation_on_overflow();
  return 0;
}
