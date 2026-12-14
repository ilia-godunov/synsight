// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Linux implementation of the platform seam (ADR-0007): SOCK_DIAG +
// /proc snapshot enumeration (ADR-0010), behind PlatformBackend. This is the
// default backend wired by make_backend() (task 3.4).
//
// take_snapshot() consults only the OS — never session state — so its output
// is identical with or without a running monitor (ADR-0010). It works
// unprivileged: SOCK_DIAG for the connection set and /proc for one's own
// processes need no capability; other processes' unreadable paths become
// completeness marks, not errors (SS-2, SPEC §7).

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

  // The event stream arrives with slice 4 (tasks 4.1–4.4). Until then the
  // stub's behaviour stays intact: this host has no unprivileged stream path,
  // so start_stream reports InsufficientPrivileges (SPEC §7).
  synsight::ErrorCode start_stream(
      std::unique_ptr<synsight::detail::StreamSource>& out) override;

  void stop_stream() override {}

  // Observability wiring (design.md Decision 12): the monitor's diagnostics
  // context, so the "linux" module trace points reach the same ring and
  // sink. The context outlives the backend (MonitorImpl owns both).
  void set_diagnostics_context(
      const synsight::detail::DiagnosticsContext* context) override;

 private:
  // take_snapshot is valid from any thread at any point of the monitor
  // lifecycle (ADR-0010); the backend serialises its netlink transport.
  mutable std::mutex mutex_;

  std::unique_ptr<NetlinkDiag> diag_;
  std::unique_ptr<ProcFs> proc_;

  // Non-owning; set by MonitorImpl before the backend is used. The stream
  // trace points of slice 4 (graded attach result, BtfNotAvailable,
  // PartialCapability, dropped_os_buffer) fire through the same context.
  const synsight::detail::DiagnosticsContext* diagnostics_context_{nullptr};

  // The stat clock-tick duration and the start-time quantum, derived from
  // sysconf(_SC_CLK_TCK) — never hard-coded (ADR-0003).
  std::uint64_t tick_ns_{0};
  std::uint64_t quantum_ns_{0};
};

}  // namespace synsight::linux
