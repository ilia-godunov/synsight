// SPDX-License-Identifier: Apache-2.0
#pragma once

// Shared plan fixtures for the rewritten tasks 1.1/1.3 tests (design.md
// Decisions 3/4): EventLayoutPlans transcribed verbatim from
// openspec/changes/windows-v2/reference/kernel-network-process-tdh-schema.txt,
// plus explicit byte-builder helpers for synthetic layouts. The live raw
// UserData bytes live in etw_live_fixtures.hpp.

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "etw_layout_plan.hpp"

namespace etw_fixtures {

using synsight::windows10::EventLayoutPlan;
using synsight::windows10::PlanField;
using synsight::windows10::WireKind;

// Canonical provider GUID bytes (Data1/2/3 big-endian, Data4 verbatim) for
// Microsoft-Windows-Kernel-Network and Microsoft-Windows-Kernel-Process.
inline constexpr std::array<std::uint8_t, 16> network_provider_guid = {
    0x7d, 0xd4, 0x2a, 0x49, 0x53, 0x29, 0x48, 0x32,
    0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88};
inline constexpr std::array<std::uint8_t, 16> process_provider_guid = {
    0x22, 0xfb, 0x2c, 0xd6, 0x0e, 0x7b, 0x42, 0x2b,
    0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16};

// --- Byte builders -----------------------------------------------------------

inline void append_u8(std::vector<std::uint8_t>& out, std::uint8_t value) {
  out.push_back(value);
}

inline void append_u16_le(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
}

inline void append_u16_be(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
}

inline void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

inline void append_u64_le(std::vector<std::uint8_t>& out, std::uint64_t value) {
  for (std::size_t i = 0; i < 8; ++i) {
    out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xff));
  }
}

inline void append_bytes(std::vector<std::uint8_t>& out,
                         std::initializer_list<std::uint8_t> bytes) {
  out.insert(out.end(), bytes.begin(), bytes.end());
}

// NUL-terminated UTF-16LE with no length prefix (the live wire form).
inline void append_utf16le_nul(std::vector<std::uint8_t>& out,
                               std::span<const std::uint16_t> code_units) {
  for (const std::uint16_t unit : code_units) {
    append_u16_le(out, unit);
  }
  append_u16_le(out, 0);
}

inline std::vector<std::uint16_t> ascii_units(std::string_view text) {
  std::vector<std::uint16_t> units;
  units.reserve(text.size());
  for (const char ch : text) {
    units.push_back(static_cast<std::uint16_t>(static_cast<unsigned char>(ch)));
  }
  return units;
}

// NUL-terminated ANSI bytes with no length prefix.
inline void append_ascii_nul(std::vector<std::uint8_t>& out,
                             std::string_view text) {
  for (const char ch : text) {
    out.push_back(static_cast<std::uint8_t>(ch));
  }
  out.push_back(0);
}

// Windows SID blob: revision 1, sub-authority count, 6-byte big-endian
// authority, then count x u32 LE sub-authorities.
inline void append_sid(std::vector<std::uint8_t>& out, std::uint8_t revision,
                       std::uint64_t authority,
                       std::initializer_list<std::uint32_t> subauthorities) {
  out.push_back(revision);
  out.push_back(static_cast<std::uint8_t>(subauthorities.size()));
  for (int shift = 40; shift >= 0; shift -= 8) {
    out.push_back(static_cast<std::uint8_t>(
        (authority >> static_cast<unsigned>(shift)) & 0xff));
  }
  for (const std::uint32_t subauthority : subauthorities) {
    append_u32_le(out, subauthority);
  }
}

inline std::span<const std::byte> byte_span(
    const std::vector<std::uint8_t>& data) {
  return std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(data.data()), data.size());
}

// --- Plan builders (transcribed verbatim from the TDH dump) ------------------

inline PlanField make_field(std::string name, WireKind kind,
                            std::uint32_t fixed_length = 0) {
  return PlanField{std::move(name), kind, fixed_length};
}

inline std::vector<PlanField> network_v4_base_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::NetworkUInt32, 4),
      make_field("saddr", WireKind::NetworkUInt32, 4),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline std::vector<PlanField> network_v4_datasent_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::NetworkUInt32, 4),
      make_field("saddr", WireKind::NetworkUInt32, 4),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("startime", WireKind::UInt32, 4),
      make_field("endtime", WireKind::UInt32, 4),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline std::vector<PlanField> network_v4_attempt_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::NetworkUInt32, 4),
      make_field("saddr", WireKind::NetworkUInt32, 4),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("mss", WireKind::UInt16, 2),
      make_field("sackopt", WireKind::UInt16, 2),
      make_field("tsopt", WireKind::UInt16, 2),
      make_field("wsopt", WireKind::UInt16, 2),
      make_field("rcvwin", WireKind::UInt32, 4),
      make_field("rcvwinscale", WireKind::UInt16, 2),
      make_field("sndwinscale", WireKind::UInt16, 2),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline std::vector<PlanField> network_failure_fields() {
  return {
      make_field("Proto", WireKind::UInt16, 2),
      make_field("FailureCode", WireKind::UInt16, 2),
  };
}

inline std::vector<PlanField> network_v6_base_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::Binary, 16),
      make_field("saddr", WireKind::Binary, 16),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline std::vector<PlanField> network_v6_datasent_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::Binary, 16),
      make_field("saddr", WireKind::Binary, 16),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("startime", WireKind::UInt32, 4),
      make_field("endtime", WireKind::UInt32, 4),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline std::vector<PlanField> network_v6_attempt_fields() {
  return {
      make_field("PID", WireKind::UInt32, 4),
      make_field("size", WireKind::UInt32, 4),
      make_field("daddr", WireKind::Binary, 16),
      make_field("saddr", WireKind::Binary, 16),
      make_field("dport", WireKind::NetworkUInt16, 2),
      make_field("sport", WireKind::NetworkUInt16, 2),
      make_field("mss", WireKind::UInt16, 2),
      make_field("sackopt", WireKind::UInt16, 2),
      make_field("tsopt", WireKind::UInt16, 2),
      make_field("wsopt", WireKind::UInt16, 2),
      make_field("rcvwin", WireKind::UInt32, 4),
      make_field("rcvwinscale", WireKind::UInt16, 2),
      make_field("sndwinscale", WireKind::UInt16, 2),
      make_field("seqnum", WireKind::UInt32, 4),
      make_field("connid", WireKind::UInt32, 4),
  };
}

inline EventLayoutPlan network_plan_for(std::uint16_t event_id) {
  EventLayoutPlan plan;
  plan.provider_guid = network_provider_guid;
  plan.event_id = event_id;
  plan.version = 0;
  plan.is_64_bit = true;
  switch (event_id) {
    case 10:
      plan.fields = network_v4_datasent_fields();
      break;
    case 11:
    case 13:
    case 14:
    case 16:
    case 18:
    case 42:
    case 43:
      plan.fields = network_v4_base_fields();
      break;
    case 12:
    case 15:
      plan.fields = network_v4_attempt_fields();
      break;
    case 17:
    case 49:
      plan.fields = network_failure_fields();
      break;
    case 26:
      plan.fields = network_v6_datasent_fields();
      break;
    case 27:
    case 29:
    case 30:
    case 32:
    case 34:
    case 58:
    case 59:
      plan.fields = network_v6_base_fields();
      break;
    case 28:
    case 31:
      plan.fields = network_v6_attempt_fields();
      break;
    default:
      break;
  }
  return plan;
}

inline std::vector<PlanField> process_start_v0_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ParentProcessID", WireKind::UInt32, 4),
      make_field("SessionID", WireKind::UInt32, 4),
      make_field("ImageName", WireKind::UnicodeString, 0),
  };
}

inline std::vector<PlanField> process_start_v1_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ParentProcessID", WireKind::UInt32, 4),
      make_field("SessionID", WireKind::UInt32, 4),
      make_field("Flags", WireKind::UInt32, 4),
      make_field("ImageName", WireKind::UnicodeString, 0),
  };
}

inline std::vector<PlanField> process_start_v2_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ParentProcessID", WireKind::UInt32, 4),
      make_field("SessionID", WireKind::UInt32, 4),
      make_field("Flags", WireKind::UInt32, 4),
      make_field("ImageName", WireKind::UnicodeString, 0),
      make_field("ImageChecksum", WireKind::UInt32, 4),
      make_field("TimeDateStamp", WireKind::UInt32, 4),
      make_field("PackageFullName", WireKind::UnicodeString, 0),
      make_field("PackageRelativeAppId", WireKind::UnicodeString, 0),
  };
}

inline std::vector<PlanField> process_start_v3_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("ProcessSequenceNumber", WireKind::UInt64, 8),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ParentProcessID", WireKind::UInt32, 4),
      make_field("ParentProcessSequenceNumber", WireKind::UInt64, 8),
      make_field("SessionID", WireKind::UInt32, 4),
      make_field("Flags", WireKind::UInt32, 4),
      make_field("ProcessTokenElevationType", WireKind::UInt32, 4),
      make_field("ProcessTokenIsElevated", WireKind::UInt32, 4),
      make_field("MandatoryLabel", WireKind::Sid, 0),
      make_field("ImageName", WireKind::UnicodeString, 0),
      make_field("ImageChecksum", WireKind::UInt32, 4),
      make_field("TimeDateStamp", WireKind::UInt32, 4),
      make_field("PackageFullName", WireKind::UnicodeString, 0),
      make_field("PackageRelativeAppId", WireKind::UnicodeString, 0),
  };
}

inline std::vector<PlanField> process_stop_v0_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ExitTime", WireKind::UInt64, 8),
      make_field("ExitCode", WireKind::UInt32, 4),
      make_field("TokenElevationType", WireKind::UInt32, 4),
      make_field("HandleCount", WireKind::UInt32, 4),
      make_field("CommitCharge", WireKind::UInt64, 8),
      make_field("CommitPeak", WireKind::UInt64, 8),
      make_field("ImageName", WireKind::AnsiString, 0),
  };
}

inline std::vector<PlanField> process_stop_v1_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ExitTime", WireKind::UInt64, 8),
      make_field("ExitCode", WireKind::UInt32, 4),
      make_field("TokenElevationType", WireKind::UInt32, 4),
      make_field("HandleCount", WireKind::UInt32, 4),
      make_field("CommitCharge", WireKind::UInt64, 8),
      make_field("CommitPeak", WireKind::UInt64, 8),
      make_field("CPUCycleCount", WireKind::UInt64, 8),
      make_field("ReadOperationCount", WireKind::UInt32, 4),
      make_field("WriteOperationCount", WireKind::UInt32, 4),
      make_field("ReadTransferKiloBytes", WireKind::UInt32, 4),
      make_field("WriteTransferKiloBytes", WireKind::UInt32, 4),
      make_field("HardFaultCount", WireKind::UInt32, 4),
      make_field("ImageName", WireKind::AnsiString, 0),
  };
}

inline std::vector<PlanField> process_stop_v2_fields() {
  return {
      make_field("ProcessID", WireKind::UInt32, 4),
      make_field("ProcessSequenceNumber", WireKind::UInt64, 8),
      make_field("CreateTime", WireKind::UInt64, 8),
      make_field("ExitTime", WireKind::UInt64, 8),
      make_field("ExitCode", WireKind::UInt32, 4),
      make_field("TokenElevationType", WireKind::UInt32, 4),
      make_field("HandleCount", WireKind::UInt32, 4),
      make_field("CommitCharge", WireKind::UInt64, 8),
      make_field("CommitPeak", WireKind::UInt64, 8),
      make_field("CPUCycleCount", WireKind::UInt64, 8),
      make_field("ReadOperationCount", WireKind::UInt32, 4),
      make_field("WriteOperationCount", WireKind::UInt32, 4),
      make_field("ReadTransferKiloBytes", WireKind::UInt32, 4),
      make_field("WriteTransferKiloBytes", WireKind::UInt32, 4),
      make_field("HardFaultCount", WireKind::UInt32, 4),
      make_field("ImageName", WireKind::AnsiString, 0),
  };
}

inline EventLayoutPlan process_plan_for(std::uint32_t event_id,
                                        std::uint8_t version) {
  EventLayoutPlan plan;
  plan.provider_guid = process_provider_guid;
  plan.event_id = static_cast<std::uint16_t>(event_id);
  plan.version = version;
  plan.is_64_bit = true;
  if (event_id == 1) {
    switch (version) {
      case 0:
        plan.fields = process_start_v0_fields();
        break;
      case 1:
        plan.fields = process_start_v1_fields();
        break;
      case 2:
        plan.fields = process_start_v2_fields();
        break;
      case 3:
        plan.fields = process_start_v3_fields();
        break;
      default:
        break;
    }
  } else if (event_id == 2) {
    switch (version) {
      case 0:
        plan.fields = process_stop_v0_fields();
        break;
      case 1:
        plan.fields = process_stop_v1_fields();
        break;
      case 2:
        plan.fields = process_stop_v2_fields();
        break;
      default:
        break;
    }
  }
  return plan;
}

}  // namespace etw_fixtures
