// SPDX-License-Identifier: Apache-2.0
#pragma once

// Stream-side attribution (design.md Decision 6, task 4.4): the exec-cache
// lookup (populated by sched_process_exec, marked on exit with a grace
// window) first, /proc second (processes that predate the session), a
// completeness mark when both fail. The record is never dropped because
// enrichment failed — SS-2's rule applied to the stream path.
//
// The ProcessInstanceId is computed here as (pid, quantised start_boottime):
// the snapshot source (tick granularity) and the stream source
// (nanosecond-exact) produce the same identifier by construction (ADR-0003).

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

#include "proc_walk.hpp"
#include "synsight/connection.hpp"

namespace synsight::linux {

// What the exec-cache lookup returns (the cache lives in the BPF map; the
// real lookup is a bpf_map_lookup_elem, hermetic tests inject a lambda).
struct ExecCacheEntry {
  std::string path;
  bool truncated{false};  // the captured path was longer than the cap
};

// True when an exec-cache entry marked at exited_at_ns has spent its grace
// window and can be reaped (design.md Decision 6). Pure, unit-testable.
constexpr bool exec_entry_expired(std::uint64_t exited_at_ns, std::uint64_t now_ns,
                                  std::uint64_t grace_ns) {
  return exited_at_ns != 0 && now_ns - exited_at_ns > grace_ns;
}

class StreamAttributor {
 public:
  // The cache lookup receives the event's (pid, exact start_boottime) — the
  // same key the exec tracepoint wrote.
  using CacheLookup =
      std::function<std::optional<ExecCacheEntry>(std::int32_t pid, std::uint64_t start_boottime_ns)>;

  // proc is the /proc seam (a fixture tree in hermetic tests); tick_ns and
  // quantum_ns are the stat clock-tick duration and the start-time quantum
  // (ADR-0003). The fs reference must outlive the attributor.
  StreamAttributor(CacheLookup cache, ProcFs& proc, std::uint64_t tick_ns,
                   std::uint64_t quantum_ns);

  // Fills the record's ProcessInfo (identity, exe path, short name) and its
  // completeness marks. Never fails.
  void apply(ConnectionInfo& connection, std::int32_t pid,
             std::uint64_t start_boottime_ns) const;

 private:
  CacheLookup cache_;
  ProcFs& proc_;
  std::uint64_t tick_ns_;
  std::uint64_t quantum_ns_;
};

}  // namespace synsight::linux
