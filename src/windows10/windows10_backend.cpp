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
#include <span>
#include <vector>

#include "diagnostics_trace.hpp"
#include "iphlp_parse.hpp"
#include "iphlp_transport.hpp"

namespace synsight::windows10 {

namespace {

// The ADR-0003 start-time quantum, used directly on Windows: the 10 ms
// normalisation constant (design.md Decision 4). Linux derives the quantum
// from sysconf(_SC_CLK_TCK) because the tick is architecture-dependent; the
// Windows quantum is fixed by the ADR's agreement with the future ETW stream
// (windows-v2), which derives creation time from the same FILETIME source.
constexpr std::uint64_t start_time_quantum_ns = 10'000'000ull;

// Creation FILETIME (100 ns units since 1601-01-01 UTC) -> Unix-epoch
// nanoseconds, quantised DOWN to the 10 ms quantum (Decision 4). Wall-epoch
// on Windows on purpose: both the snapshot and the future stream read the
// same FILETIME source, so the identity value is immune to NTP steps that a
// derived boot-epoch value would be corrupted by. The field's epoch differs
// per platform; its purpose — PID-reuse discrimination and snapshot/stream
// agreement — holds on each host.
std::uint64_t quantise_creation_time(std::uint64_t filetime_100ns) {
  const std::uint64_t unix_ns = (filetime_100ns - 116444736000000000ull) * 100ull;
  return (unix_ns / start_time_quantum_ns) * start_time_quantum_ns;
}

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
// SPEC §5) and is_external false (the core classifies, Decision 9).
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
    std::unique_ptr<synsight::detail::StreamSource>&) {
  // The agreed stream-absence convention (design.md Decision 6): the same
  // code the Linux backend reports before a capability check passes; no
  // stream path exists on Windows until windows-v2 (ETW) replaces this stub.
  // `out` is deliberately untouched.
  return synsight::ErrorCode::InsufficientPrivileges;
}

void Windows10Backend::stop_stream() {
  // No stream exists on Windows (Decision 6); nothing to close.
}

}  // namespace synsight::windows10

#endif  // _WIN32
