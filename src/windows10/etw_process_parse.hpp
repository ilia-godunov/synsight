// SPDX-License-Identifier: Apache-2.0
#pragma once

// Microsoft-Windows-Kernel-Process EventID 1/2 payload decoder (design.md
// Decision 4, tasks.md 1.3).
//
// Pure function of bytes -> record, platform-free: no Windows header, no OS
// call. Decodes the documented manifest layouts for EventID 1 (ProcessStart)
// and EventID 2 (ProcessStop). `ImageName` is converted from UTF-16LE to
// UTF-8 by reusing synsight::windows10::utf16le_to_utf8 from iphlp_parse.hpp.
//
// HONESTY MARKERS — no .etl capture is in this repo (the spike read field
// values via tracerpt, which hides payload offsets):
//   * FIXED HEAD (high-confidence documented manifest layout): PID u32 LE @0
//     and CreateTime u64 LE @4 (the raw 100 ns FILETIME, findings.md
//     correction 5) on both events; the remaining fixed offsets are listed
//     below.
//   * TAIL (manifest-specified but UNPINNED by any live capture): the
//     UnicodeString length-prefix encoding (2-byte LE byte count + UTF-16LE
//     code units), the SID blob shape (parsed only to skip), the tail field
//     order (ImageName -> UserSID -> CommandLine), and the trailing
//     ProcessSequenceNumber position/type (u64 LE). `ProcessSequenceNumber`
//     is live-verified present on both events on Win10 22H2 (findings.md
//     correction 4), but its binary position/type has not been observed on
//     this repo's wire. Every such constant is marked `// UNPINNED —` in the
//     implementation; the slice-4 live fixture (tasks.md 4.3/4.4) pins them
//     and each becomes a one-line constant correction.
//
// Documented manifest layouts:
//   ProcessStart (EventID 1): ProcessID u32 @0 | CreateTime u64 @4 |
//     ParentProcessID u32 @12 | SessionID u32 @16 | ImageName UnicodeString
//     @20 | UserSID SID | CommandLine UnicodeString | ProcessSequenceNumber
//     u64 LE (trailing).
//   ProcessStop (EventID 2): ProcessID u32 @0 | CreateTime u64 @4 |
//     ExitTime u64 @12 | ExitCode u32 @20 | TokenElevationType u32 @24 |
//     HandleCount u32 @28 | CommitCharge u64 @32 | CommitPeakCharge u64 @40 |
//     CPUCycleCount u64 @48 | ReadOperationCount u64 @56 |
//     WriteOperationCount u64 @64 | ReadTransferKiloBytes u64 @72 |
//     WriteTransferKiloBytes u64 @80 | HardFaultCount u32 @88 | ImageName
//     UnicodeString @92 | UserSID SID | CommandLine UnicodeString |
//     ProcessSequenceNumber u64 LE (trailing).
//
// Returns nullopt on an event id other than 1/2, any truncation, a
// UnicodeString byte count that is odd, a SID blob that does not fit, or
// unconsumed trailing bytes.

#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace synsight::windows10 {

struct ProcessEvent {
  std::uint32_t event_id{0};  // 1 = ProcessStart, 2 = ProcessStop
  std::int32_t pid{0};
  std::uint64_t process_sequence_number{0};
  std::uint64_t create_time_100ns{0};  // raw FILETIME (100 ns ticks)
  std::string image_name;              // UTF-8
};

// Decodes one Microsoft-Windows-Kernel-Process payload. `event_id` selects
// the EventID 1 (ProcessStart) or EventID 2 (ProcessStop) layout; any other
// id returns nullopt.
std::optional<ProcessEvent> decode_process_event(
    std::uint32_t event_id, std::span<const std::uint8_t> payload);

}  // namespace synsight::windows10
