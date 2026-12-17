// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and the Windows SDK headers do not exist on this host. The
// definitions below compile only under MSVC on the Windows CI job, where
// CMake selects this file under WIN32.
#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "tdh_schema_compiler.hpp"

#include <windows.h>
#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "iphlp_parse.hpp"

namespace synsight::windows10 {

namespace {

// TDH InType / OutType values (tdh.h): only the kinds the providers emit are
// supported; any other wire type fails the compilation rather than guessing.
constexpr std::uint16_t tdh_intype_unicode_string = 1;
constexpr std::uint16_t tdh_intype_ansi_string = 2;
constexpr std::uint16_t tdh_intype_uint8 = 4;
constexpr std::uint16_t tdh_intype_uint16 = 6;
constexpr std::uint16_t tdh_intype_uint32 = 8;
constexpr std::uint16_t tdh_intype_uint64 = 10;
constexpr std::uint16_t tdh_intype_binary = 14;
constexpr std::uint16_t tdh_intype_guid = 15;
constexpr std::uint16_t tdh_intype_pointer = 16;
constexpr std::uint16_t tdh_intype_filetime = 17;
constexpr std::uint16_t tdh_intype_sid = 19;

constexpr std::uint16_t tdh_outtype_port = 22;
constexpr std::uint16_t tdh_outtype_ipv4 = 23;
constexpr std::uint16_t tdh_outtype_ipv6 = 24;

// Reverse of the transport's canonical 16-byte GUID encoding: Data1/Data2/
// Data3 big-endian (network order), Data4 verbatim.
GUID key_bytes_to_guid(const std::array<std::uint8_t, 16>& bytes) {
  GUID guid{};
  guid.Data1 = (static_cast<std::uint32_t>(bytes[0]) << 24) |
               (static_cast<std::uint32_t>(bytes[1]) << 16) |
               (static_cast<std::uint32_t>(bytes[2]) << 8) |
               static_cast<std::uint32_t>(bytes[3]);
  guid.Data2 = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(bytes[4]) << 8) | bytes[5]);
  guid.Data3 = static_cast<std::uint16_t>(
      (static_cast<std::uint16_t>(bytes[6]) << 8) | bytes[7]);
  for (std::size_t i = 0; i < 8; ++i) {
    guid.Data4[i] = bytes[8 + i];
  }
  return guid;
}

std::optional<WireKind> map_wire_kind(std::uint16_t in_type, std::uint16_t out_type) {
  if (out_type == tdh_outtype_port) {
    return WireKind::NetworkUInt16;
  }
  if (out_type == tdh_outtype_ipv4) {
    return WireKind::NetworkUInt32;
  }
  if (out_type == tdh_outtype_ipv6) {
    return WireKind::Binary;
  }
  switch (in_type) {
    case tdh_intype_unicode_string:
      return WireKind::UnicodeString;
    case tdh_intype_ansi_string:
      return WireKind::AnsiString;
    case tdh_intype_uint8:
      return WireKind::UInt8;
    case tdh_intype_uint16:
      return WireKind::UInt16;
    case tdh_intype_uint32:
      return WireKind::UInt32;
    case tdh_intype_uint64:
    case tdh_intype_filetime:
      return WireKind::UInt64;
    case tdh_intype_binary:
    case tdh_intype_guid:
      return WireKind::Binary;
    case tdh_intype_pointer:
      return WireKind::Pointer;
    case tdh_intype_sid:
      return WireKind::Sid;
    default:
      return std::nullopt;
  }
}

// The property name lives at NameOffset inside the TRACE_EVENT_INFO buffer as
// a NUL-terminated UTF-16LE string.
std::optional<std::string> read_property_name(const std::vector<std::uint8_t>& buffer,
                                              ULONG offset) {
  if (offset >= buffer.size()) {
    return std::nullopt;
  }
  std::vector<std::uint16_t> units;
  std::size_t cursor = offset;
  while (cursor + 1 < buffer.size()) {
    const std::uint16_t unit = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(buffer[cursor]) |
        static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(buffer[cursor + 1]) << 8));
    cursor += 2;
    if (unit == 0) {
      return utf16le_to_utf8(std::span<const std::uint16_t>(units));
    }
    units.push_back(unit);
  }
  return std::nullopt;
}

// Calls a TDH query with a growing buffer (ERROR_INSUFFICIENT_BUFFER reports
// the required size in `requested`).
template <typename Fetch>
std::optional<std::vector<std::uint8_t>> read_tdh_buffer(Fetch&& fetch) {
  ULONG size = 4096;
  std::vector<std::uint8_t> buffer(size);
  for (int attempt = 0; attempt < 8; ++attempt) {
    ULONG requested = size;
    const ULONG status =
        fetch(reinterpret_cast<PTRACE_EVENT_INFO>(buffer.data()), &requested);
    if (status == ERROR_SUCCESS) {
      if (requested > 0 && requested <= buffer.size()) {
        buffer.resize(requested);
      }
      return buffer;
    }
    if (status != ERROR_INSUFFICIENT_BUFFER || requested <= buffer.size()) {
      return std::nullopt;
    }
    size = requested;
    buffer.resize(size);
  }
  return std::nullopt;
}

std::optional<std::vector<std::uint8_t>> fetch_trace_event_info(
    const GUID& provider_guid, const EVENT_DESCRIPTOR& descriptor,
    bool is_64_bit) {
  // TdhGetManifestEventInformation takes an LPGUID (non-const GUID*) even
  // though it does not mutate the GUID: copy it once for the query.
  GUID mutable_guid = provider_guid;
  EVENT_DESCRIPTOR mutable_descriptor = descriptor;
  const std::optional<std::vector<std::uint8_t>> manifest = read_tdh_buffer(
      [&](PTRACE_EVENT_INFO buffer, ULONG* size) {
        return TdhGetManifestEventInformation(&mutable_guid, &mutable_descriptor,
                                              buffer, size);
      });
  if (manifest) {
    return manifest;
  }

  EVENT_RECORD record{};
  record.EventHeader.ProviderId = provider_guid;
  record.EventHeader.EventDescriptor = descriptor;
  if (is_64_bit) {
    record.EventHeader.Flags = EVENT_HEADER_FLAG_64_BIT_HEADER;
  }
  return read_tdh_buffer([&](PTRACE_EVENT_INFO buffer, ULONG* size) {
    return TdhGetEventInformation(&record, 0, nullptr, buffer, size);
  });
}

std::optional<EventLayoutPlan> build_layout_plan(
    const std::vector<std::uint8_t>& buffer, const EventLayoutPlanKey& key) {
  constexpr std::size_t header_size =
      offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray);
  if (buffer.size() < header_size) {
    return std::nullopt;
  }
  const auto* info = reinterpret_cast<const TRACE_EVENT_INFO*>(buffer.data());
  const std::size_t property_count = info->PropertyCount;
  if (property_count >
      (buffer.size() - header_size) / sizeof(EVENT_PROPERTY_INFO)) {
    return std::nullopt;
  }
  const auto* properties = reinterpret_cast<const EVENT_PROPERTY_INFO*>(
      buffer.data() + header_size);

  EventLayoutPlan plan;
  plan.provider_guid = key.provider_guid;
  plan.event_id = key.event_id;
  plan.version = key.version;
  plan.is_64_bit = key.is_64_bit;
  plan.fields.reserve(property_count);
  for (std::size_t i = 0; i < property_count; ++i) {
    const EVENT_PROPERTY_INFO& property = properties[i];
    const std::optional<WireKind> kind = map_wire_kind(
        static_cast<std::uint16_t>(property.nonStructType.InType),
        static_cast<std::uint16_t>(property.nonStructType.OutType));
    if (!kind) {
      return std::nullopt;
    }
    const std::optional<std::string> name = read_property_name(
        buffer, property.NameOffset);
    if (!name) {
      return std::nullopt;
    }
    PlanField field{};
    field.name = *name;
    field.kind = *kind;
    // The dump's Len column: fixed byte lengths for fixed-width kinds and
    // fixed Binary (v6 addresses = 16); 0 for variable-length kinds.
    field.fixed_length = static_cast<std::uint32_t>(property.length);
    plan.fields.push_back(std::move(field));
  }
  return plan;
}

}  // namespace

std::optional<EventLayoutPlan> compile_event_layout_plan(
    const EventLayoutPlanKey& key) {
  // The only caller is the collector thread (design.md Decision 3), so an
  // unsynchronized static cache is sufficient. Failures are not cached so a
  // transient TDH failure does not poison the key for the session's lifetime.
  static std::map<EventLayoutPlanKey, EventLayoutPlan> cache;
  if (const auto it = cache.find(key); it != cache.end()) {
    return it->second;
  }

  const GUID provider_guid = key_bytes_to_guid(key.provider_guid);
  EVENT_DESCRIPTOR descriptor{};
  descriptor.Id = key.event_id;
  descriptor.Version = key.version;

  const std::optional<std::vector<std::uint8_t>> raw =
      fetch_trace_event_info(provider_guid, descriptor, key.is_64_bit);
  if (!raw) {
    return std::nullopt;
  }
  const std::optional<EventLayoutPlan> plan = build_layout_plan(*raw, key);
  if (!plan) {
    return std::nullopt;
  }
  cache.emplace(key, *plan);
  return plan;
}

}  // namespace synsight::windows10

#endif  // _WIN32
