// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Linux implementation of the platform seam (ADR-0007): SOCK_DIAG +
// /proc snapshot enumeration (ADR-0010) and the BPF event stream (ADR-0013,
// tasks 4.1–4.4), behind PlatformBackend. This is the default backend wired
// by make_backend() (task 3.4).
//
// take_snapshot() consults only the OS — never session state — so its output
// is identical with or without a running monitor (ADR-0010). It works
// unprivileged: SOCK_DIAG for the connection set and /proc for one's own
// processes need no capability; other processes' unreadable paths become
// completeness marks, not errors (SS-2, SPEC §7).
//
// start_stream() is the capability-gated path (SPEC §7): BtfNotAvailable
// without BTF, InsufficientPrivileges without CAP_BPF + CAP_PERFMON,
// PartialCapability when the UDP attach degrades while TCP still runs
// (ADR-0013).

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>

#include "platform_backend.hpp"

namespace synsight::linux {

class NetlinkDiag;
class ProcFs;

class LinuxBackend final : public synsight::detail::PlatformBackend {
 public:
  LinuxBackend();
  ~LinuxBackend() override;  // defined in the .cpp: members are incomplete here

  // The snapshot walk (design.md Decision 4): SOCK_DIAG dump first — the
  // connection set's common cut — then the /proc attribution pass. Returns
  // Ok with the records (each with its completeness mark), or
  // InsufficientPrivileges when the dump is denied.
  synsight::ErrorCode take_snapshot(synsight::Snapshot& snapshot) override;

  // The BPF stream (tasks 4.1–4.4, design.md Decisions 6/7): graded attach,
  // a perf-buffer consumer, stream-side attribution. On success out holds
  // the record source; the return code carries a degradation
  // (PartialCapability) per ADR-0013.
  synsight::ErrorCode start_stream(
      std::unique_ptr<synsight::detail::StreamSource>& out) override;

  // Closes the active stream (unblocks the collector). The source itself is
  // destroyed by the core when the session objects are reset.
  void stop_stream() override;

  // Kernel-side loss (SS-9): the cumulative total of the perf-buffer
  // lost-sample deltas the consumer reported (design.md Decision 3 — the
  // delta, never the absolute counter).
  std::uint64_t dropped_os_buffer() const override;

  // Observability wiring (design.md Decision 12): the monitor's diagnostics
  // context, so the "linux" module trace points reach the same ring and
  // sink. The context outlives the backend (MonitorImpl owns both).
  void set_diagnostics_context(
      const synsight::detail::DiagnosticsContext* context) override;

 private:
  // The backend serialises the netlink transport and the stream lifecycle;
  // take_snapshot is valid from any thread at any point of the monitor
  // lifecycle (ADR-0010).
  mutable std::mutex mutex_;

  std::unique_ptr<NetlinkDiag> diag_;
  std::unique_ptr<ProcFs> proc_;

  // The active stream source (non-owning: the core owns it; stop_stream
  // clears this before the core destroys the source). Guarded by mutex_.
  synsight::detail::StreamSource* active_stream_{nullptr};

  // The backend-owned lost-sample total: the consumer adds each sweep's
  // delta; stats() reads it from any thread (SS-9).
  std::atomic<std::uint64_t> dropped_os_total_{0};

  // Non-owning; set by MonitorImpl before the backend is used. The stream
  // trace points (graded attach result, detach, BtfNotAvailable,
  // PartialCapability, dropped_os_buffer) fire through the same context.
  const synsight::detail::DiagnosticsContext* diagnostics_context_{nullptr};

  // The stat clock-tick duration and the start-time quantum, derived from
  // sysconf(_SC_CLK_TCK) — never hard-coded (ADR-0003).
  std::uint64_t tick_ns_{0};
  std::uint64_t quantum_ns_{0};
};

}  // namespace synsight::linux
