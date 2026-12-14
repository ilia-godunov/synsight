// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <mutex>
#include <vector>

#include "synsight/diagnostics.hpp"

namespace synsight::detail {

// The bounded diagnostics tail (ADR-0015, design.md Decision 12): a fixed
// ring of DiagnosticsRecord, allocated once when enabled, overwrite-oldest.
// Bounded by construction (ADR-0006), and the overwrite is the defined tail
// semantics — deliberately NOT counted in Stats, whose counters belong to the
// event stream (SS-8/SS-9).
//
// One mutex guards the ring, held only for the append and for a snapshot
// copy; it is never held across a sink call (the sink is invoked by the
// trace path after the append has released it), so a sink that calls back
// into the monitor cannot deadlock on this lock.
class DiagnosticsRing {
 public:
  explicit DiagnosticsRing(std::size_t capacity);

  DiagnosticsRing(const DiagnosticsRing&) = delete;
  DiagnosticsRing& operator=(const DiagnosticsRing&) = delete;

  // Appends a copy of the record; once the ring is full the oldest record is
  // overwritten. The mutex is held only for the copy.
  void append(const DiagnosticsRecord& record);

  // A chronological snapshot (oldest first). The copy happens under the
  // mutex; the lock is released before the caller sees a byte (the same
  // snapshot discipline as stats(), design.md Decision 12).
  [[nodiscard]] std::vector<DiagnosticsRecord> snapshot() const;

 private:
  std::size_t capacity_;
  mutable std::mutex mutex_;
  std::vector<DiagnosticsRecord> records_;  // fixed size, allocated once
  std::size_t next_{0};  // index the next append lands at
  std::size_t count_{0};  // live records (<= capacity_)
};

}  // namespace synsight::detail
