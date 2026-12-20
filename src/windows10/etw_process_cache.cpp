// SPDX-License-Identifier: Apache-2.0
#include "etw_process_cache.hpp"

#include <algorithm>
#include <utility>

#include "iphlp_parse.hpp"
#include "process_identity.hpp"

namespace synsight::windows10 {

namespace {

// The tombstone window in seconds: W = 15 s, retained (windows-v2 design.md
// Decision 4, the conservative end of the spike's 5-15 s window). Its
// sufficiency is confirmed by the slice-4 containment measurement
// (windows-v2 Decision 6: 200 short-lived processes, 400/400 events
// attributed Complete, zero false attribution) — no point skew is measured.
// W in QPC ticks is this times the injected frequency.
constexpr std::uint64_t provisional_tombstone_window_seconds = 15ULL;

}  // namespace

ProcessCache::ProcessCache(std::uint64_t qpf) : qpf_(qpf) {}

void ProcessCache::set_qpf(std::uint64_t qpf) {
  qpf_ = qpf;
}

std::uint64_t ProcessCache::tombstone_window_ticks() const {
  return provisional_tombstone_window_seconds * qpf_;
}

void ProcessCache::set_session_start_qpc(std::uint64_t qpc) {
  session_start_qpc_ = qpc;
  horizon_qpc_ = std::max(horizon_qpc_, qpc);
  for (auto& item : by_pid_) {
    for (Entry& entry : item.second) {
      if (entry.from_seed) {
        entry.start_qpc = qpc;
      }
    }
  }
}

void ProcessCache::seed(std::int32_t pid, std::uint64_t create_time_100ns,
                        std::string image_name) {
  horizon_qpc_ = std::max(horizon_qpc_, session_start_qpc_);
  std::vector<Entry>& entries = by_pid_[pid];
  for (Entry& entry : entries) {
    if (!entry.has_stop && entry.create_time_100ns == create_time_100ns) {
      // Duplicate seed for the same live instance: keep one entry.
      if (entry.image_name.empty()) {
        entry.image_name = std::move(image_name);
      }
      return;
    }
  }
  Entry entry;
  entry.pid = pid;
  entry.sequence_number = 0;  // unknown at seed time; adopted on ProcessStart
  entry.create_time_100ns = create_time_100ns;
  entry.image_name = std::move(image_name);
  entry.start_qpc = session_start_qpc_;
  entry.has_stop = false;
  entry.from_seed = true;
  entries.push_back(std::move(entry));
}

void ProcessCache::on_process_start(const ProcessEvent& event,
                                    std::uint64_t qpc) {
  horizon_qpc_ = std::max(horizon_qpc_, qpc);
  std::vector<Entry>& entries = by_pid_[event.pid];

  // Seed/gap duplicate: a live instance with the same (PID, CreateTime) and
  // an unknown (0, seed) or equal ProcessSequenceNumber is the same process
  // seen by both the seed snapshot and ProcessStart. Merge (adopt the
  // sequence number, do not retire, do not duplicate). Same (PID, CreateTime)
  // with two known, differing sequence numbers is PID reuse.
  for (Entry& entry : entries) {
    if (!entry.has_stop &&
        entry.create_time_100ns == event.create_time_100ns &&
        (entry.sequence_number == 0 ||
         entry.sequence_number == event.process_sequence_number)) {
      entry.sequence_number = event.process_sequence_number;
      if (!event.image_name.empty()) {
        entry.image_name = event.image_name;
      }
      entry.start_qpc = std::min(entry.start_qpc, qpc);
      entry.from_seed = false;
      return;
    }
  }

  // PID reuse: every live instance for this PID is retired; its Stop becomes
  // the new start's QPC and the entry remains as an active tombstone.
  for (Entry& entry : entries) {
    if (!entry.has_stop) {
      entry.has_stop = true;
      entry.stop_qpc = qpc;
      entry.from_seed = false;
    }
  }

  Entry entry;
  entry.pid = event.pid;
  entry.sequence_number = event.process_sequence_number;
  entry.create_time_100ns = event.create_time_100ns;
  entry.image_name = event.image_name;
  entry.start_qpc = qpc;
  entry.has_stop = false;
  entry.from_seed = false;
  entries.push_back(std::move(entry));
}

void ProcessCache::on_process_stop(const ProcessEvent& event,
                                   std::uint64_t qpc) {
  horizon_qpc_ = std::max(horizon_qpc_, qpc);
  std::vector<Entry>& entries = by_pid_[event.pid];
  const auto sequence_compatible = [&](const Entry& entry) {
    return entry.sequence_number == 0 ||
           event.process_sequence_number == 0 ||
           entry.sequence_number == event.process_sequence_number;
  };

  // Prefer the live candidate whose sequence matches (a known sequence is the
  // discriminator when two instances share PID + CreateTime).
  for (Entry& entry : entries) {
    if (!entry.has_stop &&
        entry.create_time_100ns == event.create_time_100ns &&
        sequence_compatible(entry)) {
      entry.has_stop = true;
      entry.stop_qpc = qpc;
      entry.from_seed = false;
      if (entry.sequence_number == 0) {
        entry.sequence_number = event.process_sequence_number;
      }
      if (entry.image_name.empty()) {
        entry.image_name = event.image_name;
      }
      return;
    }
  }
  // A duplicate stop for an already-stopped instance updates only the image.
  for (Entry& entry : entries) {
    if (entry.create_time_100ns == event.create_time_100ns &&
        sequence_compatible(entry)) {
      if (entry.image_name.empty() && !event.image_name.empty()) {
        entry.image_name = event.image_name;
      }
      return;
    }
  }

  // Unknown PID: ProcessStop carries CreateTime + ImageName, so insert a
  // tombstone entry that late-arriving network events can still join. Its
  // start is unknown; the session start is the conservative lower bound.
  Entry entry;
  entry.pid = event.pid;
  entry.sequence_number = event.process_sequence_number;
  entry.create_time_100ns = event.create_time_100ns;
  entry.image_name = event.image_name;
  entry.start_qpc = std::min(session_start_qpc_, qpc);
  entry.stop_qpc = qpc;
  entry.has_stop = true;
  entry.from_seed = false;
  entries.push_back(std::move(entry));
}

std::optional<ProcessInfo> ProcessCache::attribute(std::int32_t pid,
                                                   std::uint64_t qpc) {
  horizon_qpc_ = std::max(horizon_qpc_, qpc);
  const auto found = by_pid_.find(pid);
  if (found == by_pid_.end()) {
    return std::nullopt;
  }

  const std::uint64_t window = tombstone_window_ticks();
  const Entry* best = nullptr;
  for (const Entry& entry : found->second) {
    // Containment: Start <= t <= Stop + W (live: only Start <= t).
    if (qpc < entry.start_qpc) {
      continue;
    }
    if (entry.has_stop && qpc > entry.stop_qpc &&
        qpc - entry.stop_qpc > window) {
      continue;
    }
    // Newest Start first; on equal Start the later-inserted (reused-PID)
    // candidate wins, so an overlap after PID reuse selects the new instance.
    if (best == nullptr || entry.start_qpc >= best->start_qpc) {
      best = &entry;
    }
  }
  if (best == nullptr) {
    return std::nullopt;
  }

  ProcessInfo info;
  info.instance.pid = best->pid;
  info.instance.start_time_ns = quantise_creation_time(best->create_time_100ns);
  info.exe_path = best->image_name;
  info.short_name = basename_of(best->image_name);
  return info;
}

std::size_t ProcessCache::housekeeping(std::uint64_t qpc_now) {
  const std::uint64_t horizon = std::max(horizon_qpc_, qpc_now);
  horizon_qpc_ = horizon;
  const std::uint64_t window = tombstone_window_ticks();

  std::size_t reaped = 0;
  for (auto it = by_pid_.begin(); it != by_pid_.end();) {
    std::vector<Entry>& entries = it->second;
    const auto new_end = std::remove_if(
        entries.begin(), entries.end(), [&](const Entry& entry) {
          if (!entry.has_stop) {
            return false;
          }
          // Reap when horizon > Stop + W; written as a difference to avoid
          // unsigned overflow at Stop + W.
          if (horizon > entry.stop_qpc &&
              horizon - entry.stop_qpc > window) {
            ++reaped;
            return true;
          }
          return false;
        });
    entries.erase(new_end, entries.end());
    if (entries.empty()) {
      it = by_pid_.erase(it);
    } else {
      ++it;
    }
  }
  return reaped;
}

void ProcessCache::observe_qpc(std::uint64_t qpc) {
  horizon_qpc_ = std::max(horizon_qpc_, qpc);
}

std::size_t ProcessCache::candidate_count(std::int32_t pid) const {
  const auto found = by_pid_.find(pid);
  if (found == by_pid_.end()) {
    return 0;
  }
  return found->second.size();
}

}  // namespace synsight::windows10
