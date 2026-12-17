// SPDX-License-Identifier: Apache-2.0
// windows-v2 task 4.1 (design.md Decision 5): the pure elevation -> stream
// support mapping in the Windows `check` probe and the platform-independent
// stream refusal wording used by the shared monitor/sync path. No POSIX
// headers: the test also runs on the Windows CI job.
#include <string_view>

#include "cli/stream_refusal.hpp"
#include "test_util.hpp"
#include "windows10_probe.hpp"

namespace {

using synsight::cli::insufficient_privileges_detail;
using synsight::windows10::stream_supported_from_elevation;

void test_stream_supported_mapping() {
  // Elevated with a successful token query: supported.
  CHECK(stream_supported_from_elevation(true, true) == true);
  // Unelevated: unsupported.
  CHECK(stream_supported_from_elevation(true, false) == false);
  // Token query failed: elevation is unknown, so it must never claim support,
  // even when the elevated flag is set.
  CHECK(stream_supported_from_elevation(false, true) == false);
  CHECK(stream_supported_from_elevation(false, false) == false);
}

void test_windows_refusal_detail() {
  const std::string_view detail = insufficient_privileges_detail(true);
  // Names the stream absence and the elevation requirement (Decision 5).
  CHECK(detail.find("stream") != std::string_view::npos);
  CHECK(detail.find("unavailable") != std::string_view::npos);
  CHECK(detail.find("elevated") != std::string_view::npos);
  CHECK(detail.find("Administrator") != std::string_view::npos);
}

void test_linux_refusal_detail_verbatim() {
  // The Linux diagnostic text is kept verbatim: e2e scripts reference its
  // capability wording (CAP_BPF, scripts/apply-caps.sh).
  const std::string_view detail = insufficient_privileges_detail(false);
  CHECK(detail ==
        "the event stream needs the capability set (CAP_BPF, CAP_PERFMON, "
        "...); apply scripts/apply-caps.sh build (ADR-0005, SPEC §7)");
  CHECK(detail.find("CAP_BPF") != std::string_view::npos);
  CHECK(detail.find("CAP_PERFMON") != std::string_view::npos);
  CHECK(detail.find("apply-caps.sh") != std::string_view::npos);
}

}  // namespace

int main() {
  test_stream_supported_mapping();
  test_windows_refusal_detail();
  test_linux_refusal_detail_verbatim();
  return 0;
}
