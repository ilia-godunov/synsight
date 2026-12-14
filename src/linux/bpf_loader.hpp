// SPDX-License-Identifier: Apache-2.0
#pragma once

// The stream start path (task 4.3, ADR-0013, SPEC §7): probe BTF and the
// capability minimum, load the embedded skeleton (CO-RE relocations against
// the running kernel's BTF), graded attach — the tracepoints are required, the
// UDP send path is fentry primary with a kprobe-by-symbol fallback — and hand
// the consumer a BpfStreamSource wired to a perf buffer. The taken path and
// the boundary errors are traced through the "linux" module (design.md
// Decision 12).

#include <atomic>
#include <memory>

#include "synsight/error_code.hpp"

struct synsight_skel;  // the generated skeleton (synsight.skel.h)

namespace synsight::detail {
struct DiagnosticsContext;
}

namespace synsight::linux {

class BpfStreamSource;
class ProcFs;

struct BpfStream {
  std::unique_ptr<BpfStreamSource> source;
};

// The host probes, exposed for the loader and the CLI's check (slice 5).
bool btf_available(const char* btf_path);
bool cap_bpf_perfmon_effective();

// Loads, attaches (graded) and wires the perf buffer. Returns Ok,
// BtfNotAvailable, InsufficientPrivileges, or PartialCapability per ADR-0013
// and SPEC §7. proc/tick/quantum feed the stream attribution (Decision 6);
// dropped_total (backend-owned, outlives the source) accumulates the
// lost-sample deltas (SS-9).
synsight::ErrorCode start_bpf_stream(std::unique_ptr<BpfStream>& out, ProcFs& proc,
                                     std::uint64_t tick_ns, std::uint64_t quantum_ns,
                                     std::atomic<std::uint64_t>* dropped_total,
                                     const synsight::detail::DiagnosticsContext* diagnostics);

}  // namespace synsight::linux
