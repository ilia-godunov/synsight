// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <variant>

#include "synsight/connection.hpp"
#include "synsight/error_code.hpp"
#include "synsight/network_event.hpp"

namespace synsight::detail {

struct DiagnosticsContext;

// --- Internal stream records -------------------------------------------------
//
// The platform seam (ADR-0007, design.md Decision 1) delivers normalised
// intermediate records to the core; the public NetworkEvent family is the
// core-side projection. These types live beside src/core/, not under
// include/, so the fake backend, the Linux backend and the hermetic tests
// share them without polluting the installed surface (design.md Decision 1).

// Which TCP state transition the backend observed (tcp-events spec).
enum class TcpTransitionKind : std::uint8_t {
  Attempt,      // SYN_SENT (outbound attempt)
  Established,  // ESTABLISHED
  Close,        // the connection closed
};

struct TcpTransition {
  TcpTransitionKind kind{TcpTransitionKind::Attempt};
  std::uint64_t ts_ns{0};  // BOOTTIME (ADR-0003)
  ConnectionInfo connection;
};

// One outbound UDP datagram; flows are aggregated by the core tracker
// (design.md Decision 8), not by the backend.
struct UdpDatagram {
  std::uint64_t ts_ns{0};  // BOOTTIME (ADR-0003)
  ConnectionInfo connection;
};

using BackendRecord = std::variant<TcpTransition, UdpDatagram>;

// --- The seam -----------------------------------------------------------------
//
// Two of ADR-0007's three capability groups are exercised by this slice;
// process-metadata lookup arrives with the Linux backend (slice 3/4), because
// attribution is the backend's job and the core never touches it.

// Blocking pump of backend stream records. One consumer (the collector
// thread); close() unblocks a pending next().
class StreamSource {
 public:
  virtual ~StreamSource() = default;

  // Blocks until a record is available. Returns false when the source is
  // closed and drained; the collector then exits.
  virtual bool next(BackendRecord& record) = 0;

  // Requests shutdown: a blocked next() must return false promptly.
  virtual void close() = 0;
};

// The platform seam itself. The core owns no #include that names a platform
// (ADR-0007); the fake backend in tests/unit/ is the second consumer that
// keeps the abstraction honest.
class PlatformBackend {
 public:
  virtual ~PlatformBackend() = default;

  // Snapshot enumeration (ADR-0010): fills the caller's container with the
  // current connection set. Must never consult session state, so the snapshot
  // is identical with or without a running session.
  virtual ErrorCode take_snapshot(Snapshot& snapshot) = 0;

  // Stream lifecycle. On success, out holds the record source.
  virtual ErrorCode start_stream(std::unique_ptr<StreamSource>& out) = 0;

  // Stops the stream; the source's close() is invoked by the backend.
  virtual void stop_stream() = 0;

  // Kernel-side loss counter (SS-9): the backend's cumulative lost-sample
  // count. The delta reporting lives in the Linux backend consumer
  // (slice 4.2); the core just forwards the backend's number.
  virtual std::uint64_t dropped_os_buffer() const { return 0; }

  // Observability wiring (design.md Decision 12): MonitorImpl hands the
  // backend a pointer to its diagnostics context, so the "linux" module
  // trace points reach the same ring and sink as the core's. The context is
  // non-owning and outlives the backend (MonitorImpl owns both). The default
  // is a no-op: a backend that never traces needs nothing.
  virtual void set_diagnostics_context(const DiagnosticsContext* /*context*/) {}
};

// --- Backend construction (test seam) ----------------------------------------

using BackendFactory = std::function<std::unique_ptr<PlatformBackend>()>;

// Installs a factory for hermetic tests (SS-15). An empty factory restores
// the default backend. Not part of the public API.
void set_backend_factory(BackendFactory factory);

// Returns a fresh backend: the test factory when one is installed, otherwise
// the platform default (the Linux backend once src/linux/ lands; until then,
// the unprivileged stub documented in platform_backend.cpp).
std::unique_ptr<PlatformBackend> make_backend();

}  // namespace synsight::detail
