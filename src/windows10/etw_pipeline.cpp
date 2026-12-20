// SPDX-License-Identifier: Apache-2.0
#include "etw_pipeline.hpp"

#include <utility>
#include <variant>

#include "etw_clock.hpp"

namespace synsight::windows10 {

void EtwPipeline::set_anchor(std::uint64_t qpc0,
                             std::uint64_t interrupt_time0_ns,
                             std::uint64_t qpf) {
  qpc0_ = qpc0;
  interrupt_time0_ns_ = interrupt_time0_ns;
  qpf_ = qpf;
  process_cache_.set_qpf(qpf);
  if (!anchored_) {
    // The first anchor is the session start: seeded entries use it as their
    // lifetime lower bound (Decision 4). A re-anchor must not move them.
    process_cache_.set_session_start_qpc(qpc0);
    anchored_ = true;
  }
}

void EtwPipeline::seed_process(std::int32_t pid,
                               std::uint64_t create_time_100ns,
                               std::string image_name) {
  process_cache_.seed(pid, create_time_100ns, std::move(image_name));
}

void EtwPipeline::ingest_process_event(const ProcessEvent& event,
                                       std::uint64_t qpc) {
  switch (event.event_id) {
    case 1:
      process_cache_.on_process_start(event, qpc);
      break;
    case 2:
      process_cache_.on_process_stop(event, qpc);
      break;
    default:
      // The decoder yields only EventID 1/2; anything else is consumed.
      break;
  }
}

void EtwPipeline::ingest_network_event(
    const NetworkTaskEvent& event, std::uint64_t qpc,
    std::vector<synsight::detail::BackendRecord>& out) {
  const ProcessAttribution attribution = resolve_attribution(event, qpc);
  const std::uint64_t ts_ns = qpc_to_interrupt_ns(
      qpc, qpc0_, interrupt_time0_ns_, qpf_, last_emitted_ns_);

  const std::size_t before = out.size();
  state_machine_.handle(event, qpc, ts_ns, attribution, out);
  if (out.size() > before) {
    // One event produces at most one record; last_emitted_ns tracks the
    // emitted records in event order (consumed events do not advance it).
    last_emitted_ns_ = std::visit(
        [](const auto& record) { return record.ts_ns; }, out.back());
  }
}

void EtwPipeline::on_events_lost() {
  state_machine_.flush();
}

std::size_t EtwPipeline::housekeeping(std::uint64_t qpc_now) {
  return process_cache_.housekeeping(qpc_now);
}

ProcessAttribution EtwPipeline::resolve_attribution(
    const NetworkTaskEvent& event, std::uint64_t qpc) {
  // Observe the network event's QPC for the cache horizon even when the
  // payload PID is the unknown sentinel.
  process_cache_.observe_qpc(qpc);

  // Payload PID 0 is the "unknown" sentinel on network events, never a real
  // attribution: it must not resolve to a seeded PID-0 entry (System Idle is
  // normally present in SystemProcessInformation). Such events go straight to
  // the close fallback or the pid-0 mark.
  if (event.pid != 0) {
    if (std::optional<ProcessInfo> resolved =
            process_cache_.attribute(event.pid, qpc)) {
      return ProcessAttribution{std::move(*resolved), Completeness::Complete,
                                true};
    }
  }

  // Decision 4 socket-outlives-process fallback, close only: tuple-
  // correlation against the state-machine entry's established-time attribution.
  if (event.opcode == NetworkTaskOpcode::DisconnectIssued) {
    if (std::optional<ProcessAttribution> tracked =
            state_machine_.established_attribution_for(event.local, event.remote)) {
      return *tracked;
    }
  }

  return unattributed_attribution();
}

}  // namespace synsight::windows10
