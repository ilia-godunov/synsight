// SPDX-License-Identifier: Apache-2.0
#pragma once

// Process instance identity shared by the Windows snapshot backend and the
// ETW stream (design.md Decision 4, tasks.md 2.3): the 10 ms start-time quantum
// (ADR-0003) and the FILETIME -> Unix-epoch nanosecond conversion, quantised
// down. The rule lives in one pure, platform-free TU so both collection paths
// produce the same ProcessInstanceId for the same process:
//
//   unix_ns = (filetime_100ns - 116444736000000000) * 100
//   start_time_ns = (unix_ns / 10'000'000) * 10'000'000
//
// The offset is the 1601-01-01 -> 1970-01-01 interval in 100 ns units. The
// Windows quantum is fixed by the ADR's agreement with the ETW stream, which
// reads the same FILETIME source (EPROCESS.CreateTime).

#include <cstdint>

namespace synsight::windows10 {

// The ADR-0003 start-time quantum for Windows: 10 ms in nanoseconds. Linux
// derives the quantum from sysconf(_SC_CLK_TCK) because the tick is
// architecture-dependent; the Windows quantum is fixed.
inline constexpr std::uint64_t start_time_quantum_ns = 10'000'000ULL;

// Creation FILETIME (100 ns units since 1601-01-01 UTC) -> Unix-epoch
// nanoseconds, quantised DOWN to the 10 ms quantum. Wall-epoch on Windows on
// purpose: both the snapshot and the stream read the same FILETIME source, so
// the identity value is immune to NTP steps that a derived boot-epoch value
// would be corrupted by. The field's epoch differs per platform; its purpose —
// PID-reuse discrimination and snapshot/stream agreement — holds on each host.
std::uint64_t quantise_creation_time(std::uint64_t filetime_100ns);

}  // namespace synsight::windows10
