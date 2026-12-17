// SPDX-License-Identifier: Apache-2.0
#pragma once

// Platform-independent wording for the CLI's stream refusal diagnostics
// (windows-v2 task 4.1, design.md Decision 5). A pure header-only function:
// no OS header, so the Linux unit test exercises both the Linux and the
// Windows message variants and the same header compiles under MSVC.
//
// The Linux text is kept verbatim — the Linux e2e scripts reference its
// capability wording (CAP_BPF, scripts/apply-caps.sh). The Windows text names
// the stream absence and the elevation requirement: under Decision 5
// InsufficientPrivileges means "the event stream needs an elevated token".

#include <string_view>

namespace synsight::cli {

inline std::string_view insufficient_privileges_detail(bool windows) {
  if (windows) {
    return "the event stream is unavailable without an elevated "
           "(Administrator) token; run from an elevated prompt "
           "(windows-v2 design.md Decision 5)";
  }
  return "the event stream needs the capability set (CAP_BPF, CAP_PERFMON, "
         "...); apply scripts/apply-caps.sh build (ADR-0005, SPEC §7)";
}

}  // namespace synsight::cli
