// SPDX-License-Identifier: Apache-2.0
#pragma once

// The ETW process cache and temporal join (design.md Decision 4, tasks.md
// 2.2). Pure and platform-free: no Windows header, no OS call, no clock read.
// Every timestamp is an injected QPC tick in the ETW session's native clock
// domain — the join compares QPC to QPC and never goes through the translated
// product domain (design.md Decision 1).
//
// Identity key: (PID, ProcessSequenceNumber, CreateTime); PID keys the lookup
// into a small candidate list (usually one entry) that disambiguates PID
// reuse. Entries:
//   * seed(pid, create_time, image_name): session-start seed entries (the
//     SystemProcessInformation snapshot), lower bound = the session-start QPC
//     (injected setter), upper bound their ProcessStop if one arrives;
//   * on_process_start(event, qpc): a live instance with the same (PID,
//     CreateTime) and an unknown (0, seed) or equal ProcessSequenceNumber is
//     the seed/gap duplicate and is merged (adopt the sequence number, do not
//     retire, do not duplicate); otherwise PID reuse retires any live
//     instance for that PID (its Stop becomes this start's QPC, the tombstone
//     stays active) and the new instance is live;
//   * on_process_stop(event, qpc): sets Stop and keeps the entry as a
//     tombstone (never evicts immediately); a ProcessStop for an unknown PID
//     still inserts a tombstone (the event carries CreateTime + ImageName) so
//     late network events can join and attribute.
//
// Containment join: a lookup for (PID p, QPC t) selects the candidate whose
// lifetime contains t — live: Start <= t; tombstoned: Start <= t <= Stop + W —
// examined newest-Start first. W is provisionally 15 s in QPC ticks (15 * qpf;
// the conservative end of the spike's 5-15 s window, to be replaced by the
// measured skew at slice 4, design.md Decision 4/6 — PROVISIONAL).
//
// Horizon + reaping: the horizon is the maximum QPC observed on ingest, or the
// current QPC when idle (housekeeping's qpc_now). Tombstones reap when
// horizon > Stop + W. Reaping rides the 1 s housekeeping cadence in the
// transport; here housekeeping is a pure injected-time call.
//
// `attribute(pid, qpc)` returns the resolved ProcessInfo (pid,
// quantise_creation_time(create_time_100ns), exe_path = image_name,
// short_name = basename(image_name)), or nullopt when no candidate contains t
// — the pipeline supplies the un-attributed mark, never a guessed process.
//
// Layout-independent: the cache consumes the decoded ProcessEvent fields only,
// so the Kernel-Process tail layout (specified-but-unpinned until the slice-4
// live fixture, design.md Decision 6) does not affect it.

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "etw_process_parse.hpp"
#include "synsight/connection.hpp"

namespace synsight::windows10 {

class ProcessCache {
 public:
  // qpf is QueryPerformanceFrequency (counts/s); the provisional tombstone
  // window is 15 * qpf ticks. A zero qpf yields a zero window (test-only
  // degenerate default); the pipeline sets the real frequency via set_qpf().
  explicit ProcessCache(std::uint64_t qpf = 0);

  void set_qpf(std::uint64_t qpf);
  std::uint64_t tombstone_window_ticks() const;

  // The session-start QPC that seeded entries use as their lower bound
  // (design.md Decision 4). Updating it also moves still-seeded entries'
  // lower bound, so seed-before-anchor ordering is forgiving.
  void set_session_start_qpc(std::uint64_t qpc);

  void seed(std::int32_t pid, std::uint64_t create_time_100ns,
            std::string image_name);

  void on_process_start(const ProcessEvent& event, std::uint64_t qpc);
  void on_process_stop(const ProcessEvent& event, std::uint64_t qpc);

  // Temporal join for (PID p, QPC t). nullopt when no candidate contains t.
  // Observes qpc for the horizon (the max QPC seen on any ingest/get).
  std::optional<ProcessInfo> attribute(std::int32_t pid, std::uint64_t qpc);

  // Advances the observed horizon without a lookup (e.g. a network event
  // whose payload PID is the unknown sentinel 0 and therefore never looks the
  // cache up).
  void observe_qpc(std::uint64_t qpc);

  // Reaps tombstones whose horizon has passed Stop + W; the effective horizon
  // is max(max QPC observed so far, qpc_now). Returns the number reaped.
  std::size_t housekeeping(std::uint64_t qpc_now);

  std::size_t candidate_count(std::int32_t pid) const;
  std::uint64_t horizon_qpc() const { return horizon_qpc_; }

 private:
  struct Entry {
    std::int32_t pid{0};
    std::uint64_t sequence_number{0};
    std::uint64_t create_time_100ns{0};
    std::string image_name;
    std::uint64_t start_qpc{0};
    std::uint64_t stop_qpc{0};
    bool has_stop{false};
    bool from_seed{false};
  };

  std::map<std::int32_t, std::vector<Entry>> by_pid_;
  std::uint64_t qpf_{0};
  std::uint64_t session_start_qpc_{0};
  std::uint64_t horizon_qpc_{0};
};

}  // namespace synsight::windows10
