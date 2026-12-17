// SPDX-License-Identifier: Apache-2.0
// Task 2.2: the process cache and temporal join, unit-tested with injected QPC
// clocks: PID reuse distinguished, short-lived process attributed while live
// and after stop, late event inside the tombstone window joins, stale event
// outside drops to the un-attributed rule, seed entries bounded by session
// start, seed/ProcessStart dedup, ProcessStop-for-unknown tumble, and reaping.
#include <cstdint>
#include <optional>
#include <string>

#include "etw_process_cache.hpp"
#include "process_identity.hpp"
#include "test_util.hpp"

namespace {

using synsight::ProcessInfo;
using synsight::windows10::ProcessCache;
using synsight::windows10::ProcessEvent;

constexpr std::uint64_t ten_mhz = 10'000'000ULL;
// Provisional W = 15 s at 10 MHz = 150 000 000 QPC ticks.
constexpr std::uint64_t window_ticks = 15ULL * ten_mhz;
// The spike exp-4 FILETIME (findings.md): 2026-12-17 00:25:44.315154800Z.
constexpr std::uint64_t spike_create_time = 134419407443151548ULL;
const std::string curl_image = "\\Device\\HarddiskVolume3\\curl.exe";

ProcessEvent process_event(std::uint32_t event_id, std::int32_t pid,
                           std::uint64_t sequence_number,
                           std::uint64_t create_time_100ns,
                           const std::string& image_name) {
  ProcessEvent event;
  event.event_id = event_id;
  event.pid = pid;
  event.process_sequence_number = sequence_number;
  event.create_time_100ns = create_time_100ns;
  event.image_name = image_name;
  return event;
}

std::uint64_t expected_start_ns(std::uint64_t create_time_100ns) {
  const std::uint64_t unix_ns = (create_time_100ns - 116444736000000000ULL) * 100ULL;
  return (unix_ns / 10'000'000ULL) * 10'000'000ULL;
}

void test_reuse_distinguished() {
  ProcessCache cache(ten_mhz);
  cache.on_process_start(process_event(1, 100, 1, 1000, "A.exe"), 1000);
  const std::optional<ProcessInfo> live = cache.attribute(100, 1500);
  CHECK(live.has_value());
  CHECK(live->instance.pid == 100);
  CHECK(live->instance.start_time_ns == expected_start_ns(1000));
  CHECK(live->exe_path == "A.exe");
  CHECK(live->short_name == "A.exe");

  // PID reuse: same PID, different sequence/create time -> the old live
  // instance is retired (Stop = the new start's QPC, tombstone active) and the
  // new instance is live.
  cache.on_process_start(process_event(1, 100, 2, 2000, "B.exe"), 5000);
  CHECK(cache.candidate_count(100) == 2);

  // Before the new start only the old instance contains the event (Start
  // inclusive).
  const auto at_1000 = cache.attribute(100, 1000);
  CHECK(at_1000.has_value());
  CHECK(at_1000->exe_path == "A.exe");
  const auto at_4999 = cache.attribute(100, 4999);
  CHECK(at_4999.has_value());
  CHECK(at_4999->exe_path == "A.exe");
  // Before either start: unresolved.
  CHECK(!cache.attribute(100, 999).has_value());

  // In the overlap (old tombstone window extends past the new start), the
  // newest-Start candidate wins: the new instance is selected.
  const auto at_5000 = cache.attribute(100, 5000);
  CHECK(at_5000.has_value());
  CHECK(at_5000->instance.pid == 100);
  CHECK(at_5000->instance.start_time_ns == expected_start_ns(2000));
  CHECK(at_5000->exe_path == "B.exe");
  const auto at_6000 = cache.attribute(100, 6000);
  CHECK(at_6000.has_value());
  CHECK(at_6000->exe_path == "B.exe");
  const auto at_late = cache.attribute(100, 5000 + window_ticks);
  CHECK(at_late.has_value());
  CHECK(at_late->exe_path == "B.exe");
}

void test_short_lived_attributed() {
  ProcessCache cache(ten_mhz);
  cache.on_process_start(
      process_event(1, 200, 1, spike_create_time, curl_image), 1000);

  // While live: Start inclusive.
  const auto at_start = cache.attribute(200, 1000);
  CHECK(at_start.has_value());
  CHECK(at_start->instance.pid == 200);
  CHECK(at_start->instance.start_time_ns == expected_start_ns(spike_create_time));
  CHECK(at_start->exe_path == curl_image);
  CHECK(at_start->short_name == "curl.exe");
  const auto at_live = cache.attribute(200, 3000);
  CHECK(at_live.has_value());
  CHECK(at_live->exe_path == curl_image);

  cache.on_process_stop(process_event(2, 200, 1, spike_create_time, curl_image),
                        5000);
  // After stop, still attributed inside [Start, Stop] and up to Stop + W.
  const auto at_3000 = cache.attribute(200, 3000);
  CHECK(at_3000.has_value());
  CHECK(at_3000->exe_path == curl_image);
  const auto at_stop = cache.attribute(200, 5000);
  CHECK(at_stop.has_value());
  CHECK(at_stop->instance.start_time_ns == expected_start_ns(spike_create_time));
  const auto at_window_edge = cache.attribute(200, 5000 + window_ticks);
  CHECK(at_window_edge.has_value());
  CHECK(at_window_edge->exe_path == curl_image);
  // Outside the tombstone window: the stale event does not join.
  CHECK(!cache.attribute(200, 5000 + window_ticks + 1).has_value());
  // Before the start: never joins.
  CHECK(!cache.attribute(200, 999).has_value());
}

void test_seed_session_start_bound() {
  ProcessCache cache(ten_mhz);
  // Seeded before the session-start setter: the setter moves still-seeded
  // entries' lower bound to the session-start QPC.
  cache.seed(300, 5000, "\\Device\\HarddiskVolume1\\svc.exe");
  cache.set_session_start_qpc(10'000);

  CHECK(!cache.attribute(300, 9'999).has_value());
  const auto at_session_start = cache.attribute(300, 10'000);
  CHECK(at_session_start.has_value());
  CHECK(at_session_start->instance.pid == 300);
  CHECK(at_session_start->instance.start_time_ns == expected_start_ns(5000));
  CHECK(at_session_start->exe_path == "\\Device\\HarddiskVolume1\\svc.exe");
  CHECK(at_session_start->short_name == "svc.exe");

  // Live seed entry has no upper bound until its ProcessStop arrives.
  const auto later = cache.attribute(300, 50'000'000);
  CHECK(later.has_value());
  CHECK(later->short_name == "svc.exe");

  cache.on_process_stop(
      process_event(2, 300, 0, 5000, "\\Device\\HarddiskVolume1\\svc.exe"),
      60'000'000);
  CHECK(cache.attribute(300, 60'000'000).has_value());
  CHECK(cache.attribute(300, 60'000'000 + window_ticks).has_value());
  CHECK(!cache.attribute(300, 60'000'000 + window_ticks + 1).has_value());
}

void test_process_start_merges_seed() {
  ProcessCache cache(ten_mhz);
  cache.set_session_start_qpc(1000);
  cache.seed(400, 777, curl_image);

  // Same (PID, CreateTime) as the live seed: the seed/gap duplicate is merged
  // — sequence adopted, no retirement, no duplicate entry.
  cache.on_process_start(process_event(1, 400, 42, 777, curl_image), 2000);
  CHECK(cache.candidate_count(400) == 1);

  // The seed's session-start lower bound is preserved by the merge.
  const auto at_1500 = cache.attribute(400, 1500);
  CHECK(at_1500.has_value());
  CHECK(at_1500->exe_path == curl_image);
  const auto at_2500 = cache.attribute(400, 2500);
  CHECK(at_2500.has_value());
  CHECK(at_2500->instance.start_time_ns == expected_start_ns(777));
  CHECK(at_2500->short_name == "curl.exe");

  // The merged entry is live (not retired): its ProcessStop applies to it.
  cache.on_process_stop(process_event(2, 400, 42, 777, curl_image), 5000);
  CHECK(cache.candidate_count(400) == 1);
  CHECK(cache.attribute(400, 5000).has_value());
  CHECK(!cache.attribute(400, 5000 + window_ticks + 1).has_value());
}

void test_process_stop_unknown_pid_inserts_tombstone() {
  ProcessCache cache(ten_mhz);
  cache.set_session_start_qpc(1000);

  // No ProcessStart was ever seen for PID 500; ProcessStop carries CreateTime
  // and ImageName, so a tombstone is inserted that late events can join.
  cache.on_process_stop(
      process_event(2, 500, 9, 888, "\\Device\\HarddiskVolume2\\gone.exe"),
      10'000);
  CHECK(cache.candidate_count(500) == 1);

  const auto at_stop = cache.attribute(500, 10'000);
  CHECK(at_stop.has_value());
  CHECK(at_stop->instance.pid == 500);
  CHECK(at_stop->instance.start_time_ns == expected_start_ns(888));
  CHECK(at_stop->exe_path == "\\Device\\HarddiskVolume2\\gone.exe");
  CHECK(at_stop->short_name == "gone.exe");

  // Late event before Stop and inside the tombstone window joins; the lower
  // bound is the session start (the unknown start's conservative bound).
  CHECK(cache.attribute(500, 9'000).has_value());
  CHECK(cache.attribute(500, 1000).has_value());
  CHECK(!cache.attribute(500, 999).has_value());
  CHECK(cache.attribute(500, 10'000 + window_ticks).has_value());
  CHECK(!cache.attribute(500, 10'000 + window_ticks + 1).has_value());
}

void test_reaping_and_horizon() {
  ProcessCache cache(ten_mhz);
  cache.on_process_start(process_event(1, 600, 1, 1000, "a.exe"), 1000);
  cache.on_process_stop(process_event(2, 600, 1, 1000, "a.exe"), 5000);
  CHECK(cache.attribute(600, 6000).has_value());

  // Horizon == Stop + W is not past the tombstone window (strict >).
  CHECK(cache.housekeeping(5000 + window_ticks) == 0);
  CHECK(cache.attribute(600, 6000).has_value());
  // Past Stop + W: the tombstone is reaped and subsequent lookups fail.
  CHECK(cache.housekeeping(5000 + window_ticks + 1) == 1);
  CHECK(cache.candidate_count(600) == 0);
  CHECK(!cache.attribute(600, 6000).has_value());
  CHECK(cache.horizon_qpc() == 5000 + window_ticks + 1);

  // The horizon is the max QPC observed on ingest even when housekeeping is
  // called with a smaller idle qpc_now.
  cache.on_process_start(process_event(1, 601, 1, 2000, "b.exe"), 1000);
  cache.on_process_stop(process_event(2, 601, 1, 2000, "b.exe"), 5000);
  cache.on_process_start(process_event(1, 602, 1, 3000, "c.exe"),
                         5000 + window_ticks + 10);
  CHECK(cache.housekeeping(0) == 1);
  CHECK(!cache.attribute(601, 6000).has_value());
  // A live entry is never reaped, however far the horizon advances.
  CHECK(cache.attribute(602, 5000 + window_ticks + 10).has_value());
  CHECK(cache.housekeeping(5000 + window_ticks + 10 + 10 * window_ticks) == 0);
  CHECK(cache.attribute(602, 5000 + window_ticks + 10).has_value());

  // A network lookup's QPC also advances the observed horizon.
  ProcessCache observed(ten_mhz);
  observed.on_process_start(process_event(1, 603, 1, 4000, "d.exe"), 1000);
  observed.on_process_stop(process_event(2, 603, 1, 4000, "d.exe"), 5000);
  CHECK(!observed.attribute(9999, 5000 + window_ticks + 5).has_value());
  CHECK(observed.housekeeping(0) == 1);
  CHECK(observed.candidate_count(603) == 0);
}

void test_same_create_different_sequence_is_reuse() {
  ProcessCache cache(ten_mhz);
  cache.on_process_start(
      process_event(1, 150, 10, spike_create_time, "old.exe"), 1000);
  // Same PID + same CreateTime, but both sequence numbers are known and
  // differ: the literal (PID, ProcessSequenceNumber, CreateTime) key treats
  // this as PID reuse, not a seed merge.
  cache.on_process_start(
      process_event(1, 150, 11, spike_create_time, "new.exe"), 5000);
  CHECK(cache.candidate_count(150) == 2);

  // Before the new start only the retired old instance contains t.
  const auto before = cache.attribute(150, 4999);
  CHECK(before.has_value());
  CHECK(before->instance.pid == 150);
  CHECK(before->instance.start_time_ns == expected_start_ns(spike_create_time));
  CHECK(before->exe_path == "old.exe");
  CHECK(before->short_name == "old.exe");

  // In the overlap (old tombstone Stop = the new start's QPC = 5000, window
  // extends past), the newest-Start candidate wins: the new instance.
  const auto overlap = cache.attribute(150, 5000);
  CHECK(overlap.has_value());
  CHECK(overlap->instance.pid == 150);
  CHECK(overlap->instance.start_time_ns == expected_start_ns(spike_create_time));
  CHECK(overlap->exe_path == "new.exe");
  CHECK(overlap->short_name == "new.exe");
  const auto later = cache.attribute(150, 5000 + window_ticks);
  CHECK(later.has_value());
  CHECK(later->exe_path == "new.exe");

  // A ProcessStop for the new sequence stops the live new instance; a later
  // stop for the old sequence is a duplicate and does not change the count.
  cache.on_process_stop(
      process_event(2, 150, 11, spike_create_time, "new.exe"), 6000);
  CHECK(cache.candidate_count(150) == 2);
  const auto at_new_stop = cache.attribute(150, 6000);
  CHECK(at_new_stop.has_value());
  CHECK(at_new_stop->exe_path == "new.exe");
  cache.on_process_stop(
      process_event(2, 150, 10, spike_create_time, "old.exe"), 7000);
  CHECK(cache.candidate_count(150) == 2);
}

void test_qpf_injected_window() {
  // W = 15 * qpf: with qpf = 4 ticks/s the window is 60 ticks.
  ProcessCache cache(4);
  CHECK(cache.tombstone_window_ticks() == 60);
  cache.on_process_start(process_event(1, 700, 1, 1, "d.exe"), 100);
  cache.on_process_stop(process_event(2, 700, 1, 1, "d.exe"), 200);
  // Within the tombstone window before reaping.
  CHECK(cache.attribute(700, 250).has_value());
  CHECK(cache.housekeeping(260) == 0);
  // Outside Stop + W before reaping: the stale event is rejected.
  CHECK(!cache.attribute(700, 261).has_value());
  CHECK(cache.housekeeping(261) == 1);
  // After the reap even an in-window timestamp no longer resolves.
  CHECK(!cache.attribute(700, 250).has_value());
}

}  // namespace

int main() {
  test_reuse_distinguished();
  test_short_lived_attributed();
  test_seed_session_start_bound();
  test_process_start_merges_seed();
  test_process_stop_unknown_pid_inserts_tombstone();
  test_reaping_and_horizon();
  test_same_create_different_sequence_is_reuse();
  test_qpf_injected_window();
  return 0;
}
