// SPDX-License-Identifier: Apache-2.0
#include "linux_backend.hpp"

#include <unistd.h>

#include <iterator>
#include <utility>
#include <vector>

#include "bpf_loader.hpp"
#include "bpf_stream.hpp"  // BpfStreamSource must be complete: start_stream
                           // hands the source out of the BpfStream wrapper
#include "diagnostics_trace.hpp"
#include "netlink_diag.hpp"
#include "proc_walk.hpp"

namespace synsight::linux {

namespace {

// The stat clock-tick duration from sysconf(_SC_CLK_TCK) (ADR-0003: read,
// never hard-coded; USER_HZ = 100 -> 10 ms on the support target). A hostile
// or broken sysconf answer falls back to the declared host value.
std::uint64_t tick_duration_ns() {
  const long ticks_per_second = ::sysconf(_SC_CLK_TCK);
  if (ticks_per_second <= 0) {
    return default_tick_ns;
  }
  return 1'000'000'000ull / static_cast<std::uint64_t>(ticks_per_second);
}

}  // namespace

LinuxBackend::LinuxBackend() {
  tick_ns_ = tick_duration_ns();
  quantum_ns_ = tick_ns_;  // the quantisation quantum is the tick duration
  try {
    diag_ = std::make_unique<NetlinkDiag>();
  } catch (const DiagError&) {
    // Opening the netlink socket cannot realistically fail on the support
    // target; when it does (a seccomp/LSM denial), take_snapshot reports
    // InsufficientPrivileges instead of throwing through the seam.
    diag_.reset();
  }
  proc_ = std::make_unique<RealProcFs>("/proc");
}

LinuxBackend::~LinuxBackend() = default;

void LinuxBackend::set_diagnostics_context(
    const synsight::detail::DiagnosticsContext* context) {
  diagnostics_context_ = context;
}

synsight::ErrorCode LinuxBackend::take_snapshot(synsight::Snapshot& snapshot) {
  snapshot.clear();
  // The boundary error is determined here and traced just after the backend
  // mutex is released: the sink is never invoked under a library lock, so a
  // sink that calls back into the monitor (e.g. into take_snapshot) cannot
  // deadlock (design.md Decision 12).
  const char* boundary_error = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    try {
      if (!diag_) {
        // The netlink socket could not be opened at construction, so
        // enumeration is denied outright.
        boundary_error = "SOCK_DIAG unavailable: snapshot enumeration denied "
                         "(InsufficientPrivileges)";
      } else {
        // The SOCK_DIAG dumps run first and give the connection set a common
        // cut; /proc resolution follows (design.md Decision 4).
        std::vector<SocketRecord> sockets = diag_->dump(Protocol::Tcp);
        std::vector<SocketRecord> udp = diag_->dump(Protocol::Udp);
        sockets.insert(sockets.end(), std::make_move_iterator(udp.begin()),
                       std::make_move_iterator(udp.end()));

        ProcAttribution attribution{*proc_, tick_ns_, quantum_ns_};
        attribution.apply(sockets);

        snapshot.reserve(sockets.size());
        for (const SocketRecord& socket : sockets) {
          snapshot.push_back(to_connection_info(socket));
        }
      }
    } catch (const DiagError&) {
      // The only realistic dump failure on the support target is a permission
      // denial; the frozen ErrorCode set has no operational-failure value, and
      // returning Ok with an empty snapshot would be silent loss (SS-9's
      // spirit: loss is never silent).
      boundary_error = "SOCK_DIAG dump denied: snapshot abandoned (InsufficientPrivileges)";
      snapshot.clear();
    }
  }
  if (boundary_error != nullptr) {
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "linux",
                   "LinuxBackend::take_snapshot", boundary_error);
    return synsight::ErrorCode::InsufficientPrivileges;
  }
  return synsight::ErrorCode::Ok;
}

synsight::ErrorCode LinuxBackend::start_stream(
    std::unique_ptr<synsight::detail::StreamSource>& out) {
  out.reset();
  // Outside the backend mutex: the loader's trace points must not invoke
  // the sink under a library lock (design.md Decision 12 — a sink that
  // calls back into the monitor cannot deadlock).
  std::unique_ptr<BpfStream> stream;
  const synsight::ErrorCode code =
      start_bpf_stream(stream, *proc_, tick_ns_, quantum_ns_, &dropped_os_total_,
                       diagnostics_context_);
  if (code != synsight::ErrorCode::Ok &&
      code != synsight::ErrorCode::PartialCapability) {
    return code;
  }
  out = std::unique_ptr<synsight::detail::StreamSource>(stream->source.release());
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (active_stream_ != nullptr) {
      // One session at a time (the core's lifecycle enforces this too); the
      // seam contract still closes the previous stream rather than leaking
      // it.
      active_stream_->close();
    }
    active_stream_ = out.get();
  }
  return code;
}

void LinuxBackend::stop_stream() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (active_stream_ != nullptr) {
    active_stream_->close();
    active_stream_ = nullptr;
  }
}

std::uint64_t LinuxBackend::dropped_os_buffer() const {
  return dropped_os_total_.load(std::memory_order_relaxed);
}

}  // namespace synsight::linux
