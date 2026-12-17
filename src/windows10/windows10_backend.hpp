// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Windows 10 backend behind the platform seam (ADR-0007, ADR-0018): the
// IP Helper snapshot path and the windows-v2 ETW event stream.
//
// Snapshot: the OWNER_PID extended tables give the connection set's common cut
// (windows-v1 design.md Decision 1), OpenProcess + QueryFullProcessImageNameW
// resolve the owning process per distinct PID with a completeness mark on
// failure — never a drop (Decision 2, SS-2) — and GetProcessTimes supplies the
// (pid, creation time) instance identity (Decision 4). Network-namespace
// identity is zero on Windows (ADR-0009).
//
// Stream (windows-v2, design.md Decisions 1/4/5): start_stream() runs one
// private real-time ETW session (QPC session clock, Kernel-Network and
// Kernel-Process providers), seeds the process cache from
// SystemProcessInformation, and hands out an EtwStreamSource. The privilege
// discriminator is EnableTraceEx2: an unelevated token fails there, the
// hollow session is stopped (ControlTrace(TRACE_CONTROL_STOP)), and
// start_stream() returns InsufficientPrivileges — never a session that
// reports running with no providers.
//
// The header is platform-free — no Windows header — and the definitions live
// in windows10_backend.cpp, compiled only under the CMake WIN32 variable
// (windows-v1 design.md Decision 7).

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>

#include "platform_backend.hpp"

namespace synsight::windows10 {

class Windows10Backend final : public synsight::detail::PlatformBackend {
 public:
  Windows10Backend() = default;
  ~Windows10Backend() override = default;

  // The snapshot walk (windows-v1 design.md Decision 1): the four OWNER_PID
  // table dumps first (the connection set's common cut), then the attribution
  // pass per distinct PID (Decisions 2/4). Returns Ok with the records — each
  // with its completeness mark, SS-2: a record is never dropped because
  // enrichment failed — or InsufficientPrivileges when the enumeration itself
  // is denied.
  synsight::ErrorCode take_snapshot(synsight::Snapshot& snapshot) override;

  // Starts the ETW stream (windows-v2 design.md Decisions 1/4/5): StartTrace,
  // the anchor double-read, EnableTraceEx2 both providers, the
  // SystemProcessInformation seed, then the collector and housekeeping
  // threads. Returns Ok with the source on success; InsufficientPrivileges on
  // any start/enable failure (ERROR_ACCESS_DENIED is the unelevated case),
  // with the session stopped so no hollow session is left running. `out` is
  // reset on entry and set only on success.
  synsight::ErrorCode start_stream(
      std::unique_ptr<synsight::detail::StreamSource>& out) override;

  // Closes the active stream source: stops the ETW session (unblocking
  // ProcessTrace), joins the source's threads, and lets the seam's next()
  // drain and return false. The source itself is owned by the core.
  void stop_stream() override;

  // Cumulative kernel-side loss (SS-9): the active stream's ETW EventsLost
  // deltas (one trace record per non-zero delta) plus per-event TDH
  // plan-compile failures (one per failing event, a Warn trace once per
  // failing key); the SS-9 seam is unchanged.
  std::uint64_t dropped_os_buffer() const override;

  // Observability wiring (ADR-0015): the monitor's diagnostics
  // context, so the "windows10" module trace points reach the same ring and
  // sink as the core's.
  void set_diagnostics_context(
      const synsight::detail::DiagnosticsContext* context) override;

 private:
  // Non-owning; set by MonitorImpl before the backend is used (the same
  // contract as the Linux backend). The snapshot path is stateless (every
  // GetExtended*Table call is stateless and the process handles live for one
  // attribution resolution), so take_snapshot is valid from any thread at any
  // point of the monitor lifecycle (ADR-0010); the stream state is guarded by
  // stream_mutex_.
  const synsight::detail::DiagnosticsContext* diagnostics_context_{nullptr};

  // Stream state (windows-v2): the active source is non-owning (the core owns
  // it; stop_stream closes it); the dropped counter is backend-owned and fed
  // by the source's EventsLost handling and per-event TDH decode failures.
  std::mutex stream_mutex_;
  synsight::detail::StreamSource* active_stream_{nullptr};
  std::atomic<std::uint64_t> dropped_os_total_{0};
};

}  // namespace synsight::windows10
