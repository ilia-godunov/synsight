// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and the transport/parser dependencies do not compile on
// this host without the Windows SDK. An empty TU passes the naming gate; the
// definitions below compile only under MSVC on the Windows CI job, where
// CMake selects this file under WIN32 (design.md Decision 7).
#ifdef _WIN32

#include "windows10_backend.hpp"

#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "diagnostics_trace.hpp"
#include "etw_housekeeping.hpp"
#include "etw_stream_source.hpp"
#include "etw_transport.hpp"
#include "iphlp_parse.hpp"
#include "iphlp_transport.hpp"
#include "process_identity.hpp"

namespace synsight::windows10 {

namespace {

// The per-distinct-PID resolution memo (design.md Decision 2): one
// OpenProcess per PID within the snapshot call, the Windows analogue of the
// Linux walk's in-call reuse. The outcome — success or failure — is cached,
// so an unopenable PID costs one open, not one per row. The handle itself is
// released once the two queries it exists for have run; nothing needs it
// afterwards.
struct ResolvedProcess {
  ProcessInfo process;
  Completeness completeness{Completeness::Complete};
};

ResolvedProcess resolve_process(std::int32_t pid) {
  ResolvedProcess result;
  result.process.instance.pid = pid;
  try {
    IphlpProcess process(pid);
    const std::wstring wpath = process.image_path();
    if (wpath.empty()) {
      // "Any other failure of the image-name query" (Decision 2).
      result.completeness = Completeness::PartialMetadata;
    } else {
      // wchar_t is 16-bit on the Windows target; the UTF-16 -> UTF-8
      // conversion is the parser layer's pure function (Decision 3) — no
      // hand-rolled conversion in the backend.
      const auto* units = reinterpret_cast<const std::uint16_t*>(wpath.data());
      result.process.exe_path =
          utf16le_to_utf8(std::span<const std::uint16_t>(units, wpath.size()));
      result.process.short_name = basename_of(result.process.exe_path);
      const std::uint64_t creation_100ns = process.creation_time_100ns();
      if (creation_100ns == 0) {
        // Only part of the process metadata resolved (Decision 2).
        result.completeness = Completeness::PartialMetadata;
      } else {
        result.process.instance.start_time_ns =
            quantise_creation_time(creation_100ns);
      }
    }
  } catch (const IphlpError& error) {
    // ERROR_ACCESS_DENIED -> AccessDenied (protected processes included —
    // the expected mark, not a defect, Decision 2), ERROR_INVALID_PARAMETER
    // -> ProcessExited, anything else -> PartialMetadata. The record is
    // returned marked, never dropped (SS-2).
    result.completeness = win32_error_to_completeness(error.win32_error);
  }
  return result;
}

// The projection of one decoded row + its resolution onto the shared
// connection shape (design.md Decision 2). The netns identity stays at the
// struct's zero defaults — netns_inode 0, netns_cookie 0, is_container false
// (ADR-0009: no network namespaces on Windows); cgroup_id stays 0 (reserved,
// SPEC §5) and is_external false (the core classifies).
ConnectionInfo to_connection_info(const IphlpTableRow& row,
                                  const ResolvedProcess& resolved) {
  ConnectionInfo info;
  info.local = row.local;
  info.remote = row.remote;
  info.protocol = row.protocol;
  info.tcp_state = row.tcp_state;  // Unknown for UDP rows (Decision 1)
  info.process = resolved.process;
  info.completeness = resolved.completeness;
  return info;
}

// One table: fetch through the transport, decode with the pure parser
// (Decision 3 — the transport never decodes, the parser never allocates).
std::vector<IphlpTableRow> fetch_and_parse(IphlpTableKind kind) {
  switch (kind) {
    case IphlpTableKind::TcpV4:
      return parse_tcp_table_owner_pid(fetch_owner_pid_table(kind));
    case IphlpTableKind::TcpV6:
      return parse_tcp6_table_owner_pid(fetch_owner_pid_table(kind));
    case IphlpTableKind::UdpV4:
      return parse_udp_table_owner_pid(fetch_owner_pid_table(kind));
    case IphlpTableKind::UdpV6:
      return parse_udp6_table_owner_pid(fetch_owner_pid_table(kind));
  }
  return {};
}

}  // namespace

void Windows10Backend::set_diagnostics_context(
    const synsight::detail::DiagnosticsContext* context) {
  diagnostics_context_ = context;
}

synsight::ErrorCode Windows10Backend::take_snapshot(synsight::Snapshot& snapshot) {
  snapshot.clear();
  const char* boundary_error = nullptr;
  try {
    // The four dumps first — the connection set's common cut (Decision 1) —
    // then the attribution pass, mirroring the Linux walk's order
    // (dump, then resolve).
    std::vector<IphlpTableRow> rows;
    const IphlpTableKind kinds[] = {IphlpTableKind::TcpV4, IphlpTableKind::TcpV6,
                                    IphlpTableKind::UdpV4, IphlpTableKind::UdpV6};
    for (const IphlpTableKind kind : kinds) {
      std::vector<IphlpTableRow> table = fetch_and_parse(kind);
      rows.insert(rows.end(), std::make_move_iterator(table.begin()),
                  std::make_move_iterator(table.end()));
    }

    std::map<std::int32_t, ResolvedProcess> memo;
    snapshot.reserve(rows.size());
    for (const IphlpTableRow& row : rows) {
      auto found = memo.find(row.pid);
      if (found == memo.end()) {
        found = memo.emplace(row.pid, resolve_process(row.pid)).first;
      }
      snapshot.push_back(to_connection_info(row, found->second));
    }
  } catch (const IphlpError&) {
    // The enumeration boundary, mirroring the Linux backend's treatment of a
    // denied dump: any table-call failure abandons the snapshot as
    // InsufficientPrivileges. ERROR_ACCESS_DENIED is the realistic case on
    // the support target; the frozen ErrorCode set has no operational-failure
    // value, and returning Ok with an empty snapshot would be silent loss
    // (SS-9's spirit), so every other failure takes the same honest path
    // rather than pretending the enumeration succeeded.
    boundary_error = "IP Helper enumeration failed: snapshot abandoned "
                     "(InsufficientPrivileges)";
    snapshot.clear();
  }
  if (boundary_error != nullptr) {
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "windows10",
                   "Windows10Backend::take_snapshot", boundary_error);
    return synsight::ErrorCode::InsufficientPrivileges;
  }
  return synsight::ErrorCode::Ok;
}

synsight::ErrorCode Windows10Backend::start_stream(
    std::unique_ptr<synsight::detail::StreamSource>& out) {
  out.reset();

  // The ETW session lifecycle order (windows-v2 design.md Decisions 1/4/5):
  //   1. StartTrace — private real-time session, QPC session clock;
  //   2. anchor double-read immediately before the providers are enabled;
  //   3. pipeline anchor (qpf + session-start QPC lower bound);
  //   4. EnableTraceEx2 both providers (the privilege discriminator);
  //   5. SystemProcessInformation seed (after enable, per Decision 4);
  //   6. spawn the collector and housekeeping threads (source->start()).
  auto transport = std::make_unique<EtwTransport>();
  const std::uint32_t start_error = transport->start_session();
  if (start_error != 0) {
    // StartTrace failed, so no session is active. The frozen ErrorCode set
    // has no operational-failure value; the boundary path is
    // InsufficientPrivileges (Decision 5, the windows-v1 take_snapshot
    // precedent).
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "windows10",
                   "Windows10Backend::start_stream",
                   "StartTrace failed: win32=" + std::to_string(start_error) +
                       " (InsufficientPrivileges)");
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  const std::uint64_t qpf = query_performance_frequency();
  if (qpf == 0) {
    transport->stop_session();  // no hollow session left behind
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "windows10",
                   "Windows10Backend::start_stream",
                   "QueryPerformanceFrequency failed: stream abandoned "
                   "(InsufficientPrivileges)");
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  // Decision 1 refinement 1: read the anchor pair twice immediately before
  // enabling the providers (events can only be stamped from now on). Take the
  // first pair; the agreement check detects a pair straddling a suspend
  // episode — trace it and proceed, because the 1 s cadence re-anchors.
  const ClockSample first = read_clock_sample();
  const ClockSample second = read_clock_sample();
  if (!anchor_pairs_agree(first.qpc, first.interrupt_time_ns, second.qpc,
                          second.interrupt_time_ns, qpf)) {
    const std::uint64_t discrepancy = anchor_discrepancy_ns(
        first.qpc, first.interrupt_time_ns, second.qpc,
        second.interrupt_time_ns, qpf);
    SYNSIGHT_TRACE(
        diagnostics_context_, DiagnosticsSeverity::Warn, "windows10",
        "Windows10Backend::start_stream",
        "anchor double-read disagrees by " + std::to_string(discrepancy) +
            " ns (tolerance " +
            std::to_string(anchor_agreement_tolerance_ns) +
            " ns): using the first pair; the 1 s cadence re-anchors");
  }

  auto source = std::make_unique<EtwStreamSource>(
      std::move(transport), &dropped_os_total_, diagnostics_context_, qpf);
  // EtwPipeline::set_anchor installs the anchor, sets the cache's qpf, and on
  // this first call fixes the session-start QPC as the seeded entries'
  // lifetime lower bound (Decision 4).
  source->set_anchor(first.qpc, first.interrupt_time_ns);

  const std::uint32_t enable_error = source->enable_providers();
  if (enable_error != 0) {
    // Decision 5's hollow-session guard: enable_providers() already stopped
    // the session (ControlTrace(TRACE_CONTROL_STOP)), so no session reporting
    // running with no providers is left behind. ERROR_ACCESS_DENIED is the
    // unelevated case; every other start/enable failure takes the same
    // boundary path.
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "windows10",
                   "Windows10Backend::start_stream",
                   "EnableTraceEx2 failed: win32=" +
                       std::to_string(enable_error) +
                       "; session stopped (InsufficientPrivileges)");
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  // Decision 4's seed ordering: providers are enabled before the seed, so a
  // process born in the gap appears twice (seed row + ProcessStart) and the
  // cache merges the duplicate, while a process that died in the gap is
  // covered by the cache-on-stop rule.
  const std::optional<std::size_t> seeded =
      seed_system_processes(source->pipeline());
  if (!seeded) {
    SYNSIGHT_TRACE(
        diagnostics_context_, DiagnosticsSeverity::Warn, "windows10",
        "Windows10Backend::start_stream",
        "SystemProcessInformation seed failed: attribution starts from "
        "ProcessStart events");
  }

  if (!source->start()) {
    // source->start() stopped the session and cleaned up on failure (the
    // hollow-session guard also covers an OpenTrace/thread failure).
    SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Error, "windows10",
                   "Windows10Backend::start_stream",
                   "ETW stream consumer failed to start (InsufficientPrivileges)");
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  synsight::detail::StreamSource* previous = nullptr;
  {
    std::lock_guard<std::mutex> lock(stream_mutex_);
    previous = active_stream_;
    active_stream_ = source.get();
  }
  if (previous != nullptr) {
    // One session at a time (the core's lifecycle enforces this too); the
    // seam contract still closes the previous stream rather than leaking it.
    // Closed outside stream_mutex_ so its trace never runs under a lock.
    previous->close();
  }
  out = std::move(source);
  SYNSIGHT_TRACE(diagnostics_context_, DiagnosticsSeverity::Info, "windows10",
                 "Windows10Backend::start_stream",
                 "ETW stream started: providers enabled, " +
                     std::to_string(seeded ? *seeded : 0) +
                     " processes seeded");
  return synsight::ErrorCode::Ok;
}

void Windows10Backend::stop_stream() {
  synsight::detail::StreamSource* stream = nullptr;
  {
    std::lock_guard<std::mutex> lock(stream_mutex_);
    stream = active_stream_;
    active_stream_ = nullptr;
  }
  if (stream != nullptr) {
    // Outside stream_mutex_: close() joins the ETW threads and traces; the
    // sink must never be invoked under a library lock (design.md Decision 12).
    stream->close();
  }
}

std::uint64_t Windows10Backend::dropped_os_buffer() const {
  return dropped_os_total_.load(std::memory_order_relaxed);
}

}  // namespace synsight::windows10

#endif  // _WIN32
