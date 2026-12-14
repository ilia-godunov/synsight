// SPDX-License-Identifier: Apache-2.0
// Task 4.3 (unit): the graded-attach decision — the stream prerequisites
// (BTF, CAP_BPF + CAP_PERFMON) and the attach-outcome grading (required
// tracepoints, UDP fentry -> kprobe -> PartialCapability), as pure functions
// (ADR-0013, SPEC §7).
#include "bpf_grade.hpp"
#include "synsight/error_code.hpp"
#include "test_util.hpp"

namespace {

using synsight::ErrorCode;
using synsight::linux::AttachOutcome;
using synsight::linux::UdpAttachPath;
using synsight::linux::grade_attach;
using synsight::linux::stream_prerequisite;

void test_prerequisite_btf_first() {
  // BTF is the delivery contract: absent BTF refuses the start regardless of
  // the capability set (ADR-0013, SS-14).
  CHECK(stream_prerequisite(false, true, true) == ErrorCode::BtfNotAvailable);
  CHECK(stream_prerequisite(false, false, false) == ErrorCode::BtfNotAvailable);
  CHECK(stream_prerequisite(true, true, true) == ErrorCode::Ok);
}

void test_prerequisite_capability_minimum() {
  // Without CAP_BPF or CAP_PERFMON the stream cannot load or attach
  // anything on this host (perf_event_paranoid = 4, SPEC §7); the remaining
  // capabilities of the SPEC set degrade, they do not fail the start.
  CHECK(stream_prerequisite(true, false, true) == ErrorCode::InsufficientPrivileges);
  CHECK(stream_prerequisite(true, true, false) == ErrorCode::InsufficientPrivileges);
  CHECK(stream_prerequisite(true, false, false) == ErrorCode::InsufficientPrivileges);
}

AttachOutcome all_attached(UdpAttachPath udp) {
  AttachOutcome outcome;
  outcome.tcp_attached = true;
  outcome.exec_attached = true;
  outcome.exit_attached = true;
  outcome.udp_path = udp;
  return outcome;
}

void test_grade_udp_paths() {
  CHECK(grade_attach(all_attached(UdpAttachPath::Fentry)) == ErrorCode::Ok);
  CHECK(grade_attach(all_attached(UdpAttachPath::Kprobe)) == ErrorCode::Ok);
  // Neither UDP path attached: TCP monitoring still runs, degraded
  // (ADR-0013).
  CHECK(grade_attach(all_attached(UdpAttachPath::None)) ==
        ErrorCode::PartialCapability);
}

void test_grade_required_tracepoints() {
  // The tracepoints are a stable ABI with no fallback need (ADR-0013): a
  // missing one fails the start even when UDP attached.
  AttachOutcome missing_tcp = all_attached(UdpAttachPath::Fentry);
  missing_tcp.tcp_attached = false;
  CHECK(grade_attach(missing_tcp) == ErrorCode::InsufficientPrivileges);
  AttachOutcome missing_exec = all_attached(UdpAttachPath::Fentry);
  missing_exec.exec_attached = false;
  CHECK(grade_attach(missing_exec) == ErrorCode::InsufficientPrivileges);
  AttachOutcome missing_exit = all_attached(UdpAttachPath::Fentry);
  missing_exit.exit_attached = false;
  CHECK(grade_attach(missing_exit) == ErrorCode::InsufficientPrivileges);
  // A missing tracepoint fails the start even when nothing else attached.
  AttachOutcome nothing;
  CHECK(grade_attach(nothing) == ErrorCode::InsufficientPrivileges);
}

}  // namespace

int main() {
  test_prerequisite_btf_first();
  test_prerequisite_capability_minimum();
  test_grade_udp_paths();
  test_grade_required_tracepoints();
  return 0;
}
