// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstdint>
#include <vector>

#include "synsight/connection.hpp"
#include "synsight/diagnostics.hpp"
#include "synsight/error_code.hpp"
#include "synsight/monitor_config.hpp"

namespace synsight {

// The wall-clock anchor (ADR-0003): wall time is derived, not stored —
// wall = wall_ns + (mono - mono_ns) for a BOOTTIME sample taken later.
struct ClockAnchor {
  // CLOCK_BOOTTIME sample, the stream's single clock domain.
  std::uint64_t mono_ns{0};
  // CLOCK_REALTIME sample taken at the same instant as mono_ns.
  std::uint64_t wall_ns{0};
};

// Monotonic session counters (ADR-0006, SS-8, SS-9). Every lost event is
// counted at exactly one ownership-transfer point, never twice.
struct Stats {
  // Kernel-side loss: the perf-buffer lost-sample counter reported as a
  // delta, not the absolute (SS-9, design.md Decision 3).
  std::uint64_t dropped_os_buffer{0};
  // Library-side loss: an enqueue failure into the bounded queue, counted at
  // the discard (SS-9, design.md Decision 3).
  std::uint64_t dropped_internal_queue{0};

  // Delivered events, per kind.
  std::uint64_t tcp_connect_attempt_delivered{0};
  std::uint64_t tcp_established_delivered{0};
  std::uint64_t tcp_close_delivered{0};
  std::uint64_t udp_flow_announced_delivered{0};
  std::uint64_t udp_flow_expired_delivered{0};

  // Callback exceptions caught and contained by the dispatcher (SS-8).
  std::uint64_t callback_exceptions{0};
};

// A monitoring session: the snapshot path, the stream, and the lifecycle
// (ADR-0004, design.md Decision 2).
//
// Lifecycle rules:
// - request_stop() is asynchronous, idempotent and safe from any thread,
//   including the dispatcher thread.
// - stop() and stop(timeout) are synchronous helpers built only on the
//   primitives; they return Ok only after the monitor has finished.
// - The destructor requests stop and joins. Destroying a monitor from inside
//   a callback violates a documented, debug-asserted precondition.
// - take_snapshot() is valid at any point in the lifecycle — before start,
//   during a session, after stop — because it consults only the backend's
//   enumeration path, never session state (ADR-0010).
class Monitor {
 public:
  explicit Monitor(MonitorConfig config);
  ~Monitor();

  Monitor(const Monitor&) = delete;
  Monitor& operator=(const Monitor&) = delete;
  Monitor(Monitor&&) = delete;
  Monitor& operator=(Monitor&&) = delete;

  // Starts the stream only. Returns Ok, or InsufficientPrivileges /
  // BtfNotAvailable, or PartialCapability when a subsystem degraded
  // (ADR-0013, SPEC §7).
  ErrorCode start();

  // Starts the stream with the initial-synchronisation handshake (SS-6,
  // design.md Decision 5): registers the buffers, attaches, walks the
  // snapshot, merges, and returns the snapshot synchronously. Stream events
  // flow through the callback afterwards. Returns like start().
  ErrorCode start_sync(Snapshot& snapshot);

  // Fills the caller-provided container with the current connection set
  // (SS-1). Works without a running session and without privileges, with
  // completeness marks where attribution fails (SS-2).
  ErrorCode take_snapshot(Snapshot& snapshot) const;

  // Always asynchronous. Safe from any thread, including the dispatcher
  // thread (ADR-0004).
  void request_stop() noexcept;

  // True while a session is started and has not finished stopping.
  [[nodiscard]] bool is_running() const noexcept;

  // Synchronous helpers (ADR-0004). stop(timeout) returns Timeout when the
  // monitor has not finished within the timeout — a normal outcome, not an
  // error; the monitor stays in the "stopping" state. Both return
  // InvalidContext immediately when called from the dispatcher thread.
  ErrorCode stop(std::chrono::milliseconds timeout);
  ErrorCode stop();

  // The clock anchor for wall-clock derivation (ADR-0003). The caller
  // refreshes it periodically to bound drift.
  [[nodiscard]] ClockAnchor clock_anchor() const noexcept;

  // Monotonic counters; a call returns a consistent snapshot of them.
  [[nodiscard]] Stats stats() const noexcept;

  // The bounded diagnostics tail (ADR-0015, design.md Decision 12): a
  // chronological snapshot of the ring, empty when diagnostics are disabled.
  // Safe from any thread; the copy happens under the ring lock and the lock
  // is released before the caller sees a byte.
  [[nodiscard]] std::vector<DiagnosticsRecord> diagnostics() const;
};

}  // namespace synsight
