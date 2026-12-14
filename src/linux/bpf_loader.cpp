// SPDX-License-Identifier: Apache-2.0
#include "bpf_loader.hpp"

#include <linux/capability.h>
#include <sys/capability.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "bpf_grade.hpp"
#include "bpf_stream.hpp"
#include "diagnostics_trace.hpp"
#include "proc_walk.hpp"
#include "stream_attribution.hpp"
#include "synsight.skel.h"
#include "synsight_bpf.h"  // the exec-cache key/value wire types

namespace synsight::linux {

namespace {

// CAP_BPF (39) and CAP_PERFMON (38): the minimum that can load programs and
// attach them through perf_event_open on this host (perf_event_paranoid = 4).
constexpr unsigned int capability_bpf = 39;
constexpr unsigned int capability_perfmon = 38;

// The boundary error message for an attach failure, carrying the failing
// step and the libbpf errno.
std::string attach_failure_message(const char* step, int error) {
  return std::string(step) + " failed: " +
         (error != 0 ? std::strerror(error) : std::string("attach refused"));
}

}  // namespace

bool btf_available(const char* btf_path) {
  return ::access(btf_path, R_OK) == 0;
}

// Whether one capability (0..63) is in the caller's effective set.
bool cap_effective(unsigned int cap) {
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct data[2]{};
  if (::capget(&header, data) != 0) {
    return false;
  }
  const __u32 mask = 1u << (cap & 31);
  return (data[cap / 32].effective & mask) != 0;
}

bool cap_bpf_perfmon_effective() {
  return cap_effective(capability_bpf) && cap_effective(capability_perfmon);
}

synsight::ErrorCode start_bpf_stream(
    std::unique_ptr<BpfStream>& out, ProcFs& proc, std::uint64_t tick_ns,
    std::uint64_t quantum_ns, std::atomic<std::uint64_t>* dropped_total,
    const synsight::detail::DiagnosticsContext* diagnostics) {
  out.reset();

  // Probe first: the explicit gates of ADR-0013 and SPEC §7, before anything
  // is loaded or attached.
  const synsight::ErrorCode prerequisite =
      stream_prerequisite(btf_available("/sys/kernel/btf/vmlinux"),
                          cap_effective(capability_bpf),
                          cap_effective(capability_perfmon));
  switch (prerequisite) {
    case synsight::ErrorCode::BtfNotAvailable:
      SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                     "LinuxBackend::start_stream",
                     "BtfNotAvailable: /sys/kernel/btf/vmlinux is absent — the "
                     "host is outside the support range (ADR-0013)");
      return prerequisite;
    case synsight::ErrorCode::InsufficientPrivileges:
      SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                     "LinuxBackend::start_stream",
                     "InsufficientPrivileges: the stream needs CAP_BPF and "
                     "CAP_PERFMON; neither is held (SPEC §7)");
      return prerequisite;
    default:
      break;
  }

  synsight_skel* skeleton = synsight_skel__open();
  if (skeleton == nullptr) {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                   "LinuxBackend::start_stream", "skeleton open failed");
    return synsight::ErrorCode::InsufficientPrivileges;
  }
  // CO-RE relocations run against the running kernel's BTF at load time
  // (ADR-0013: build once, run everywhere).
  if (synsight_skel__load(skeleton) != 0) {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                   "LinuxBackend::start_stream", "skeleton load failed (CO-RE)");
    synsight_skel__destroy(skeleton);
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  // Phase 1 of the handshake (design.md Decision 5): the perf buffer is
  // registered BEFORE anything attaches, so no event can be lost between
  // attach and the first poll. The source takes ownership of the skeleton
  // (its destructor detaches on teardown); the loader keeps using the raw
  // pointer for the attach below and must not touch it after out is reset.
  const auto cache_lookup = [fd = bpf_map__fd(skeleton->maps.exec_cache)](
                                std::int32_t pid, std::uint64_t start_boottime_ns)
      -> std::optional<ExecCacheEntry> {
    synsight_process_key key{};
    key.pid = static_cast<__u32>(pid);
    key.start_boottime_ns = start_boottime_ns;
    synsight_exec_entry entry{};
    if (bpf_map_lookup_elem(fd, &key, &entry) != 0) {
      return std::nullopt;
    }
    entry.path[sizeof(entry.path) - 1] = '\0';  // defensive: never unterminated
    ExecCacheEntry result;
    result.path = entry.path;
    result.truncated = entry.truncated != 0;
    return result;
  };
  out = std::make_unique<BpfStream>();
  out->source = BpfStreamSource::create(
      skeleton, std::make_unique<StreamAttributor>(cache_lookup, proc, tick_ns,
                                                   quantum_ns),
      dropped_total, diagnostics);
  if (out->source == nullptr) {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                   "LinuxBackend::start_stream", "perf buffer creation failed");
    out.reset();  // destroys the skeleton
    return synsight::ErrorCode::InsufficientPrivileges;
  }

  // Phase 2: graded attach (ADR-0013). The tracepoints are a stable ABI
  // with no fallback need; the UDP pair degrades fentry -> kprobe ->
  // PartialCapability.
  AttachOutcome outcome;
  int tcp_error = 0;
  int exec_error = 0;
  int exit_error = 0;
  int fentry_error = 0;
  int kprobe_error = 0;
  skeleton->links.tcp_set_state = bpf_program__attach(skeleton->progs.tcp_set_state);
  outcome.tcp_attached = skeleton->links.tcp_set_state != nullptr;
  if (!outcome.tcp_attached) {
    tcp_error = errno;
  }
  skeleton->links.sched_exec = bpf_program__attach(skeleton->progs.sched_exec);
  outcome.exec_attached = skeleton->links.sched_exec != nullptr;
  if (!outcome.exec_attached) {
    exec_error = errno;
  }
  skeleton->links.sched_exit = bpf_program__attach(skeleton->progs.sched_exit);
  outcome.exit_attached = skeleton->links.sched_exit != nullptr;
  if (!outcome.exit_attached) {
    exit_error = errno;
  }

  skeleton->links.udp_sendmsg_fentry =
      bpf_program__attach(skeleton->progs.udp_sendmsg_fentry);
  if (skeleton->links.udp_sendmsg_fentry != nullptr) {
    outcome.udp_path = UdpAttachPath::Fentry;
  } else {
    fentry_error = errno;
    skeleton->links.udp_sendmsg_kprobe =
        bpf_program__attach(skeleton->progs.udp_sendmsg_kprobe);
    if (skeleton->links.udp_sendmsg_kprobe != nullptr) {
      outcome.udp_path = UdpAttachPath::Kprobe;
    } else {
      kprobe_error = errno;
    }
  }

  const synsight::ErrorCode grade = grade_attach(outcome);
  if (grade == synsight::ErrorCode::InsufficientPrivileges) {
    const int error = !outcome.tcp_attached   ? tcp_error
                      : !outcome.exec_attached ? exec_error
                                               : exit_error;
    const char* step = !outcome.tcp_attached   ? "tcp tracepoint attach"
                       : !outcome.exec_attached ? "exec tracepoint attach"
                                                : "exit tracepoint attach";
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Error, "linux",
                   "LinuxBackend::start_stream", attach_failure_message(step, error));
    out.reset();  // destroys the source and, with it, the skeleton (detach)
    return grade;
  }
  if (outcome.udp_path == UdpAttachPath::None) {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Warn, "linux", "attach",
                   std::string("UDP attach degraded: fentry and kprobe both failed (") +
                       attach_failure_message("udp_sendmsg",
                                              kprobe_error != 0 ? kprobe_error : fentry_error) +
                       ") — PartialCapability, TCP monitoring still runs");
  } else if (outcome.udp_path == UdpAttachPath::Kprobe) {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Info, "linux", "attach",
                   std::string("udp_sendmsg attached via kprobe fallback (fentry "
                               "failed: ") + attach_failure_message("fentry", fentry_error) + ")");
  } else {
    SYNSIGHT_TRACE(diagnostics, DiagnosticsSeverity::Info, "linux", "attach",
                   "attach: tcp tracepoint, exec/exit tracepoints, "
                   "udp_sendmsg fentry");
  }

  return grade;
}

}  // namespace synsight::linux
