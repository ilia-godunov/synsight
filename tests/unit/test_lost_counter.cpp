// SPDX-License-Identifier: Apache-2.0
// Task 4.2 (unit): the perf-buffer lost-sample accounting. The kernel's
// PERF_RECORD_LOST records each carry a fresh delta (perf_output_begin swaps
// the ring buffer's lost counter to zero when it writes one — on this
// support target there is no perf_event_mmap_page.lost field to read at all,
// see lost_counter.hpp); SS-9 requires a dropped event counted exactly once,
// so each record is added exactly once and each sweep reports only the
// deltas that arrived since the previous sweep (design.md Decision 3).
#include <cstdint>

#include "lost_counter.hpp"
#include "test_util.hpp"

namespace {

using synsight::linux::LostCounterSet;

void test_records_accumulate_and_sweep_resets() {
  // Three records arrive between two sweeps: the sweep reports their sum,
  // the next sweep reports nothing — a re-read must not count the same
  // drops twice (the exact SS-9 defect the record semantics exist to
  // prevent).
  LostCounterSet counters;
  CHECK(counters.take_pending() == 0);  // no records yet: an empty sweep

  counters.record(10);
  counters.record(0);   // a lost record can carry zero (defensive)
  counters.record(20);
  CHECK(counters.take_pending() == 30);
  CHECK(counters.total() == 30);

  CHECK(counters.take_pending() == 0);  // the sweep consumed the deltas
  CHECK(counters.take_pending() == 0);  // idempotent
  CHECK(counters.total() == 30);
}

void test_records_across_sweeps() {
  LostCounterSet counters;
  counters.record(5);
  CHECK(counters.take_pending() == 5);
  counters.record(3);
  counters.record(150);
  CHECK(counters.take_pending() == 153);
  CHECK(counters.total() == 158);
}

void test_total_is_lifetime_cumulative() {
  // The lifetime total never resets: it is what the backend's atomic mirrors
  // for stats().dropped_os_buffer.
  LostCounterSet counters;
  counters.record(7);
  CHECK(counters.take_pending() == 7);
  CHECK(counters.total() == 7);
  counters.record(8);
  CHECK(counters.take_pending() == 8);
  CHECK(counters.total() == 15);
  CHECK(counters.take_pending() == 0);
  CHECK(counters.total() == 15);
}

void test_large_deltas_are_exact() {
  LostCounterSet counters;
  counters.record(std::uint64_t{0} - 3);  // 2^64 - 3
  counters.record(5);
  CHECK(counters.take_pending() == std::uint64_t{0} - 3 + 5);
  CHECK(counters.total() == std::uint64_t{0} - 3 + 5);
}

}  // namespace

int main() {
  test_records_accumulate_and_sweep_resets();
  test_records_across_sweeps();
  test_total_is_lifetime_cumulative();
  test_large_deltas_are_exact();
  return 0;
}
