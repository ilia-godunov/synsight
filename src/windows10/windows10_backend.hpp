// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Windows 10 IP Helper snapshot backend behind the platform seam
// (ADR-0007, ADR-0018): the OWNER_PID extended tables give the connection
// set's common cut (design.md Decision 1), OpenProcess +
// QueryFullProcessImageNameW resolve the owning process per distinct PID with
// a completeness mark on failure — never a drop (Decision 2, SS-2) — and
// GetProcessTimes supplies the (pid, creation time) instance identity
// (Decision 4). Network-namespace identity is zero on Windows (ADR-0009).
//
// The stream surface is the agreed absence convention (Decision 6):
// start_stream() reports InsufficientPrivileges until windows-v2 replaces the
// stub with the ETW stream. The header is platform-free — no Windows header —
// and the definitions live in windows10_backend.cpp, compiled only under the
// CMake WIN32 variable (Decision 7).

#include "platform_backend.hpp"

namespace synsight::windows10 {

class Windows10Backend final : public synsight::detail::PlatformBackend {
 public:
  Windows10Backend() = default;
  ~Windows10Backend() override = default;

  // The snapshot walk (design.md Decision 1): the four OWNER_PID table dumps
  // first (the connection set's common cut), then the attribution pass per
  // distinct PID (Decisions 2/4). Returns Ok with the records — each with its
  // completeness mark, SS-2: a record is never dropped because enrichment
  // failed — or InsufficientPrivileges when the enumeration itself is denied.
  synsight::ErrorCode take_snapshot(synsight::Snapshot& snapshot) override;

  // The agreed stream-absence convention (design.md Decision 6): the same
  // InsufficientPrivileges the Linux backend reports before a capability
  // check passes; there is no stream path on Windows until windows-v2. `out`
  // is left untouched.
  synsight::ErrorCode start_stream(
      std::unique_ptr<synsight::detail::StreamSource>& out) override;

  // No stream exists on Windows (Decision 6); nothing to close.
  void stop_stream() override;

  // Observability wiring (design.md Decision 12): the monitor's diagnostics
  // context, so the "windows10" module trace points reach the same ring and
  // sink as the core's.
  void set_diagnostics_context(
      const synsight::detail::DiagnosticsContext* context) override;

 private:
  // Non-owning; set by MonitorImpl before the backend is used (the same
  // contract as the Linux backend). The backend holds no transport state:
  // every GetExtended*Table call is stateless and the process handles live
  // for one attribution resolution, so no mutex is needed — take_snapshot is
  // valid from any thread at any point of the monitor lifecycle (ADR-0010).
  const synsight::detail::DiagnosticsContext* diagnostics_context_{nullptr};
};

}  // namespace synsight::windows10
