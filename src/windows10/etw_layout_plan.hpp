// SPDX-License-Identifier: Apache-2.0
#pragma once

// The OS-independent EventLayoutPlan model (design.md Decision 3, tasks.md
// 1.1/1.3). The Windows-only TDH schema compiler turns TRACE_EVENT_INFO into
// a plan keyed by (ProviderGuid, EventId, Version, Is64Bit); the platform-free
// payload parser executes the plan over raw UserData. No hand-transcribed
// offset reaches the parser: every field comes from TDH at runtime.
//
// `fixed_length` mirrors the dump's Len column: for fixed-width kinds it is
// the reported byte length, and Binary with fixed_length > 0 is read as
// exactly that many bytes (v6 daddr/saddr are Binary Len=16). Binary with
// fixed_length == 0 is the length-prefixed form (u16 LE count + bytes).
//
// Wire kinds:
//   UInt8/16/32/64  little-endian unsigned integers (FileTime is UInt64)
//   NetworkUInt16/32 big-endian ports / IPv4 addresses
//   Pointer          width 4 on x86 / 8 on x64, from is_64_bit at parse time
//   UnicodeString    NUL-terminated UTF-16LE, no length prefix
//   AnsiString       NUL-terminated bytes, no length prefix
//   Sid              revision + count + 6-byte authority + count x u32 LE
//   Binary           GUID and IPv6 addresses are Binary

#include <array>
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>

namespace synsight::windows10 {

enum class WireKind {
  UInt8,
  UInt16,
  UInt32,
  UInt64,
  NetworkUInt16,
  NetworkUInt32,
  Pointer,
  UnicodeString,
  AnsiString,
  Sid,
  Binary,
};

struct PlanField {
  std::string name;
  WireKind kind;
  std::uint32_t fixed_length{0};
};

// The cache key: (ProviderGuid, EventId, Version, Is64Bit).
struct EventLayoutPlanKey {
  std::array<std::uint8_t, 16> provider_guid{};
  std::uint16_t event_id{0};
  std::uint8_t version{0};
  bool is_64_bit{false};

  bool operator==(const EventLayoutPlanKey&) const = default;
  bool operator<(const EventLayoutPlanKey& rhs) const {
    return std::tie(provider_guid, event_id, version, is_64_bit) <
           std::tie(rhs.provider_guid, rhs.event_id, rhs.version, rhs.is_64_bit);
  }
};

struct EventLayoutPlan {
  std::array<std::uint8_t, 16> provider_guid{};
  std::uint16_t event_id{0};
  std::uint8_t version{0};
  bool is_64_bit{false};
  std::vector<PlanField> fields;
};

// The key of a plan, for the schema compiler's cache.
inline EventLayoutPlanKey layout_plan_key(const EventLayoutPlan& plan) {
  EventLayoutPlanKey key;
  key.provider_guid = plan.provider_guid;
  key.event_id = plan.event_id;
  key.version = plan.version;
  key.is_64_bit = plan.is_64_bit;
  return key;
}

}  // namespace synsight::windows10
