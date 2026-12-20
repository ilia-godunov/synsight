// SPDX-License-Identifier: Apache-2.0
#pragma once

// The platform-free ETW payload parser (design.md Decision 3, tasks.md
// 1.1/1.3 rewritten onto the TDH-schema-compiled EventLayoutPlan model).
//
// Pure C++20 over std::span<const std::byte>: no Windows header, no OS call,
// no ntohs/arpa dependency. The parser executes a plan with a cursor walker
// and projects the decoded values by field name. Wire decoding:
//   * fixed-width integers are little-endian; NetworkUInt16/NetworkUInt32
//     (ports, IPv4 addresses) are big-endian (network byte order);
//   * Pointer width is 4 on x86 / 8 on x64 from the plan's is_64_bit;
//   * UnicodeString is NUL-terminated UTF-16LE with NO length prefix (the live
//     capture falsified the old 2-byte length-prefix assumption);
//   * AnsiString is NUL-terminated bytes with no length prefix;
//   * Sid is revision (1) + sub-authority count (1) + authority (6, big-endian)
//     + count x u32 LE, rendered canonically (e.g. "S-1-16-8192");
//   * Binary reads fixed_length bytes when declared, else a u16-LE length
//     prefix and that many bytes.
// Truncation or a malformed variable-length field fails the plan (nullopt
// everywhere); trailing unconsumed bytes are tolerated (documented).
//
// The address family comes from the EventId, NEVER from payload length
// (design.md Decision 3). The opcode map below also consumes events outside
// the lifecycle map with no record (nullopt opcode / nullopt result).

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "etw_event_types.hpp"
#include "etw_layout_plan.hpp"

namespace synsight::windows10 {

enum class DecodedValueKind : std::uint8_t {
  UInt,
  Bytes,
  Text,
};

// One decoded field value: an integer (fixed-width kinds and Pointer), raw
// bytes (Binary), or text (UnicodeString, AnsiString, Sid canonical string).
struct DecodedValue {
  DecodedValueKind kind{DecodedValueKind::UInt};
  std::uint64_t uint_value{0};
  std::vector<std::uint8_t> bytes;
  std::string text;
};

// The result of executing one EventLayoutPlan over a payload: every field by
// name plus the number of payload bytes consumed.
struct DecodedPayload {
  std::map<std::string, DecodedValue> fields;
  std::size_t consumed_bytes{0};

  const DecodedValue* find(std::string_view name) const {
    const auto it = fields.find(std::string(name));
    return it == fields.end() ? nullptr : &it->second;
  }

  std::optional<std::uint64_t> uint_field(std::string_view name) const {
    const DecodedValue* value = find(name);
    if (value == nullptr || value->kind != DecodedValueKind::UInt) {
      return std::nullopt;
    }
    return value->uint_value;
  }

  std::optional<std::vector<std::uint8_t>> bytes_field(std::string_view name) const {
    const DecodedValue* value = find(name);
    if (value == nullptr || value->kind != DecodedValueKind::Bytes) {
      return std::nullopt;
    }
    return value->bytes;
  }

  std::optional<std::string> text_field(std::string_view name) const {
    const DecodedValue* value = find(name);
    if (value == nullptr || value->kind != DecodedValueKind::Text) {
      return std::nullopt;
    }
    return value->text;
  }
};

// Executes `plan` over `payload` with a cursor walker. Returns nullopt on any
// truncation or malformed variable-length field.
std::optional<DecodedPayload> execute_event_layout_plan(
    const EventLayoutPlan& plan, std::span<const std::byte> payload);

// Family, transport protocol and optional lifecycle opcode for one
// Kernel-Network EventId (Decision 3's map, Variant A per Decision 2). nullopt
// for EventIds outside the manifest's family sets (unknown ids such as 0, 33,
// 50). A classified EventId whose event is consumed with no record (14, 15,
// 16, 17, 18, 30, 31, 32, 34, 49) has an empty opcode.
struct NetworkEventClassification {
  AddressFamily family;
  Protocol protocol;
  std::optional<NetworkTaskOpcode> opcode;
};

std::optional<NetworkEventClassification> classify_network_event(
    std::uint16_t event_id);

// Decodes one Kernel-Network event by classifying `event_id`, executing
// `plan` and projecting fields by name: PID -> pid; saddr/sport -> local and
// daddr/dport -> remote (outbound convention, Decision 2); ports in host byte
// order. Returns nullopt when the EventId has no opcode, the plan fails, or
// the plan lacks/mistypes the required fields (PID, saddr, sport, daddr,
// dport), e.g. the 17/49 Proto,FailureCode template.
std::optional<NetworkTaskEvent> decode_network_event(
    const EventLayoutPlan& plan, std::span<const std::byte> payload,
    std::uint16_t event_id);

// Decodes one Kernel-Process ProcessStart/ProcessStop (EventId 1/2) by
// executing `plan`. Projections: ProcessID -> pid, CreateTime ->
// create_time_100ns (raw 100 ns FILETIME), ProcessSequenceNumber ->
// process_sequence_number (absent from the plan -> 0, Decision 4), ImageName
// -> image_name (read by its runtime field kind, UnicodeString on Start and
// AnsiString on Stop). Returns nullopt for other EventIds, plan failure, or
// missing required fields (ProcessID, CreateTime, ImageName).
std::optional<ProcessEvent> decode_process_event(
    const EventLayoutPlan& plan, std::span<const std::byte> payload,
    std::uint32_t event_id);

}  // namespace synsight::windows10
