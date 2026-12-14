// SPDX-License-Identifier: Apache-2.0
#pragma once

// The stream-start decision points (task 4.3, ADR-0013, SPEC §7) as pure
// functions over probe inputs and attach outcomes, so the grading is
// unit-testable without a kernel. The loaders feed them; bpf_loader.cpp owns
// the actual probes and attaches.

#include <string>

#include "synsight/error_code.hpp"

namespace synsight::linux {

// Which UDP attach path succeeded (ADR-0013's graded attach).
enum class UdpAttachPath : std::uint8_t { None, Fentry, Kprobe };

// What the attach sequence achieved. The tracepoints are required (a stable
// ABI, no fallback need per ADR-0013); the UDP pair degrades.
struct AttachOutcome {
  bool tcp_attached{false};
  bool exec_attached{false};
  bool exit_attached{false};
  UdpAttachPath udp_path{UdpAttachPath::None};
  std::string error;  // the failing step, carried into the boundary trace
};

// The stream-start prerequisite: BTF is the delivery contract (ADR-0013,
// SS-14), and CAP_BPF + CAP_PERFMON are the minimum that can load and attach
// anything on this host (SPEC §7). The remaining capabilities the SPEC names
// (NET_ADMIN, DAC_READ_SEARCH, SYS_PTRACE) serve the snapshot/attribution
// paths and degrade to completeness marks rather than failing the start.
constexpr ErrorCode stream_prerequisite(bool btf_available, bool cap_bpf,
                                        bool cap_perfmon) {
  if (!btf_available) {
    return ErrorCode::BtfNotAvailable;
  }
  if (!cap_bpf || !cap_perfmon) {
    return ErrorCode::InsufficientPrivileges;
  }
  return ErrorCode::Ok;
}

// Grades the attach outcome: a missing required tracepoint fails the start;
// a missing UDP path degrades to PartialCapability (TCP monitoring still
// runs, ADR-0013).
inline ErrorCode grade_attach(const AttachOutcome& outcome) {
  if (!outcome.tcp_attached || !outcome.exec_attached || !outcome.exit_attached) {
    return ErrorCode::InsufficientPrivileges;
  }
  if (outcome.udp_path == UdpAttachPath::None) {
    return ErrorCode::PartialCapability;
  }
  return ErrorCode::Ok;
}

}  // namespace synsight::linux
