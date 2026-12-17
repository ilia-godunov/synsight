// SPDX-License-Identifier: Apache-2.0
#pragma once

// The platform-free ETW pipeline (design.md Decisions 1/3/4, tasks.md 2.3):
// composes the clock anchor, the process cache (temporal join), the connection
// state machine and the attribution output, turning decoded process/network
// events into seam BackendRecords.
//
// Pure with injected time: no Windows header, no OS call, no clock read. The
// transport (slice 3) owns the ETW session, the QPC/anchor reads, the seeds,
// the 1 s housekeeping cadence and the EventsLost counter; it feeds this
// pipeline and drains the emitted records.
//
// Clock domain (Decision 1): the cache join (`attribute(pid, qpc)`) compares
// QPC to QPC; translation to the QueryInterruptTime product domain happens
// once, at emission, via qpc_to_interrupt_ns with the injected anchor. The
// emitted stream is non-decreasing through the slice-1 clamp, tracking
// last_emitted_ns across all emitted records in event order.
//
// Attribution (Decision 4): every emitted record carries process attribution.
// The cache join resolves the payload PID at the event's QPC. An unresolvable
// owner is marked, never dropped and never guessed: pid 0 +
// Completeness::ProcessExited (the snapshot's pid-0 mark, windows-v1 Decision
// 2). For `Disconnect issued` only, the socket-outlives-process fallback runs
// in order:
//   1. the cache resolves the payload PID at the close's QPC -> attribute
//      normally;
//   2. else tuple-correlation: the state machine's entry for the four-tuple
//      carries its attempt-time attribution -> emit the close with it;
//   3. else -> pid 0 + Completeness::ProcessExited.
// A close is never dropped. Attempts, accepts and UDP sends use the cache
// join; a failed join gives them the pid-0 mark (never dropped). Payload pid 0
// is the "unknown" sentinel and never resolves via the cache: closes go
// straight to tuple-correlation (then the pid-0 mark), other opcodes to the
// pid-0 ProcessExited mark.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "etw_parse.hpp"
#include "etw_process_cache.hpp"
#include "etw_process_parse.hpp"
#include "etw_state_machine.hpp"
#include "platform_backend.hpp"

namespace synsight::windows10 {

class EtwPipeline {
 public:
  EtwPipeline() = default;

  // Installs (or re-installs) the QPC -> QueryInterruptTime anchor
  // (design.md Decision 1). The first call also fixes the session-start QPC
  // used as the seed entries' lower bound; a re-anchor (slice 3) only moves
  // the linear map for subsequent events and never resets last_emitted_ns.
  void set_anchor(std::uint64_t qpc0, std::uint64_t interrupt_time0_ns,
                  std::uint64_t qpf);

  // Session-start seed entry (SystemProcessInformation): lower bound is the
  // session-start QPC.
  void seed_process(std::int32_t pid, std::uint64_t create_time_100ns,
                    std::string image_name);

  // Feeds one decoded Kernel-Process event (event_id 1 = start, 2 = stop).
  void ingest_process_event(const ProcessEvent& event, std::uint64_t qpc);

  // Feeds one decoded Kernel-Network event stamped at QPC `qpc`; appends zero
  // or one attributed BackendRecord to `out` (in product-domain ts_ns).
  void ingest_network_event(const NetworkTaskEvent& event, std::uint64_t qpc,
                            std::vector<synsight::detail::BackendRecord>& out);

  // EventsLost: flushes the attempt table (Decision 3) — accepts after a loss
  // must be re-annotated by post-loss attempts. The loss counter itself
  // belongs to the transport's dropped_os_buffer() accounting.
  void on_events_lost();

  // 1 s housekeeping cadence (slice 3): tombstone reaping against
  // max(observed horizon, qpc_now). Returns the number reaped.
  std::size_t housekeeping(std::uint64_t qpc_now);

  ConnectionStateMachine& state_machine() { return state_machine_; }
  const ConnectionStateMachine& state_machine() const { return state_machine_; }
  ProcessCache& process_cache() { return process_cache_; }
  const ProcessCache& process_cache() const { return process_cache_; }

 private:
  ProcessAttribution resolve_attribution(const NetworkTaskEvent& event,
                                         std::uint64_t qpc);

  ConnectionStateMachine state_machine_;
  ProcessCache process_cache_;
  std::uint64_t qpc0_{0};
  std::uint64_t interrupt_time0_ns_{0};
  std::uint64_t qpf_{0};
  std::uint64_t last_emitted_ns_{0};
  bool anchored_{false};
};

}  // namespace synsight::windows10
