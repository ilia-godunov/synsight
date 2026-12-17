// SPDX-License-Identifier: Apache-2.0
#include "etw_process_parse.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "iphlp_parse.hpp"

namespace synsight::windows10 {

namespace {

// Event ids from the Microsoft-Windows-Kernel-Process manifest.
constexpr std::uint32_t process_start_event_id = 1;
constexpr std::uint32_t process_stop_event_id = 2;

// --- ProcessStart (EventID 1) documented manifest offsets -------------------
// One named constant per field so a live-fixture correction is a one-line
// change. PID@0 and CreateTime@4 are the high-confidence fixed head.
constexpr std::size_t start_process_id_offset = 0;
constexpr std::size_t start_create_time_offset = 4;
[[maybe_unused]] constexpr std::size_t start_parent_process_id_offset = 12;
[[maybe_unused]] constexpr std::size_t start_session_id_offset = 16;
constexpr std::size_t start_image_name_offset = 20;

// --- ProcessStop (EventID 2) documented manifest offsets --------------------
constexpr std::size_t stop_process_id_offset = 0;
constexpr std::size_t stop_create_time_offset = 4;
[[maybe_unused]] constexpr std::size_t stop_exit_time_offset = 12;
[[maybe_unused]] constexpr std::size_t stop_exit_code_offset = 20;
[[maybe_unused]] constexpr std::size_t stop_token_elevation_type_offset = 24;
[[maybe_unused]] constexpr std::size_t stop_handle_count_offset = 28;
[[maybe_unused]] constexpr std::size_t stop_commit_charge_offset = 32;
[[maybe_unused]] constexpr std::size_t stop_commit_peak_charge_offset = 40;
[[maybe_unused]] constexpr std::size_t stop_cpu_cycle_count_offset = 48;
[[maybe_unused]] constexpr std::size_t stop_read_operation_count_offset = 56;
[[maybe_unused]] constexpr std::size_t stop_write_operation_count_offset = 64;
[[maybe_unused]] constexpr std::size_t stop_read_transfer_kilobytes_offset = 72;
[[maybe_unused]] constexpr std::size_t stop_write_transfer_kilobytes_offset = 80;
[[maybe_unused]] constexpr std::size_t stop_hard_fault_count_offset = 88;
constexpr std::size_t stop_image_name_offset = 92;

// --- Tail encoding: UNPINNED by any live capture in this repo ---------------

// UNPINNED — ETW manifest UnicodeString encoding: a 2-byte little-endian
// length prefix holding the count in BYTES, followed by that many bytes of
// UTF-16LE code units. Pinned by the slice-4 live fixture.
constexpr std::size_t unicode_string_length_prefix_size = 2;
// UNPINNED — UTF-16LE code unit width (2 bytes) in the UnicodeString body.
constexpr std::size_t utf16_code_unit_size = 2;

// UNPINNED — Windows SID binary shape: 1-byte revision @0, 1-byte
// sub-authority count @1, 6-byte identifier authority @2, then 4 bytes per
// sub-authority. Parsed only to skip (the SID is not projected). Pinned by the
// slice-4 live fixture.
constexpr std::size_t sid_header_size = 8;
constexpr std::size_t sid_subauthority_count_offset = 1;
constexpr std::size_t sid_subauthority_size = 4;

// UNPINNED — ProcessSequenceNumber is a trailing u64 LE on both events
// (findings.md correction 4 confirms presence; its binary position/type is
// manifest-specified, not observed on this repo's wire). Pinned by the
// slice-4 live fixture.
constexpr std::size_t process_sequence_number_size = 8;

// Explicit little-endian reads: the decoder is platform-free, so words are
// composed by hand — no memcpy of a host-ordered value.
std::uint16_t read_le16(const std::uint8_t* bytes) {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[0]) |
                                    (static_cast<std::uint16_t>(bytes[1]) << 8));
}

std::uint32_t read_le32(const std::uint8_t* bytes) {
  return static_cast<std::uint32_t>(bytes[0]) |
         (static_cast<std::uint32_t>(bytes[1]) << 8) |
         (static_cast<std::uint32_t>(bytes[2]) << 16) |
         (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::uint64_t read_le64(const std::uint8_t* bytes) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) {
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  }
  return value;
}

// A raw UTF-16LE code-unit byte span located inside the payload.
struct Utf16Span {
  const std::uint8_t* bytes{nullptr};
  std::size_t byte_length{0};
};

// Reads one manifest UnicodeString at `cursor` and advances it past the
// field. An odd declared byte count is malformed (no record), and a declared
// byte count past the payload end is truncation.
std::optional<Utf16Span> read_unicode_string(std::span<const std::uint8_t> payload,
                                             std::size_t& cursor) {
  if (cursor > payload.size() ||
      payload.size() - cursor < unicode_string_length_prefix_size) {
    return std::nullopt;
  }
  const std::size_t byte_length = read_le16(payload.data() + cursor);
  cursor += unicode_string_length_prefix_size;
  if ((byte_length % utf16_code_unit_size) != 0) {
    return std::nullopt;
  }
  if (payload.size() - cursor < byte_length) {
    return std::nullopt;
  }
  Utf16Span span{payload.data() + cursor, byte_length};
  cursor += byte_length;
  return span;
}

std::string decode_utf16le_span(const Utf16Span& span) {
  std::vector<std::uint16_t> code_units;
  code_units.reserve(span.byte_length / utf16_code_unit_size);
  for (std::size_t offset = 0; offset < span.byte_length;
       offset += utf16_code_unit_size) {
    code_units.push_back(read_le16(span.bytes + offset));
  }
  return utf16le_to_utf8(std::span<const std::uint16_t>(code_units));
}

// Skips one SID blob at `cursor` (parsed only for its length).
bool skip_sid(std::span<const std::uint8_t> payload, std::size_t& cursor) {
  if (cursor > payload.size() || payload.size() - cursor < sid_header_size) {
    return false;
  }
  const std::size_t subauthority_count =
      static_cast<std::size_t>(payload[cursor + sid_subauthority_count_offset]);
  const std::size_t total_size =
      sid_header_size + sid_subauthority_size * subauthority_count;
  if (payload.size() - cursor < total_size) {
    return false;
  }
  cursor += total_size;
  return true;
}

// Shared variable-length tail: ImageName (decoded) -> UserSID (skipped) ->
// CommandLine (skipped) -> ProcessSequenceNumber (trailing). Requires the
// payload to be consumed exactly, so a mis-sized tail rejects instead of
// mis-parsing.
bool parse_tail(std::span<const std::uint8_t> payload, std::size_t image_name_offset,
                ProcessEvent& event) {
  std::size_t cursor = image_name_offset;
  const std::optional<Utf16Span> image_name = read_unicode_string(payload, cursor);
  if (!image_name) {
    return false;
  }
  event.image_name = decode_utf16le_span(*image_name);
  if (!skip_sid(payload, cursor)) {
    return false;
  }
  // CommandLine: parsed only to skip its byte span.
  if (!read_unicode_string(payload, cursor)) {
    return false;
  }
  if (cursor > payload.size() ||
      payload.size() - cursor < process_sequence_number_size) {
    return false;
  }
  event.process_sequence_number = read_le64(payload.data() + cursor);
  cursor += process_sequence_number_size;
  return cursor == payload.size();
}

std::optional<ProcessEvent> decode_process_start(std::span<const std::uint8_t> payload) {
  if (payload.size() < start_image_name_offset) {
    return std::nullopt;
  }
  ProcessEvent event;
  event.event_id = process_start_event_id;
  event.pid =
      static_cast<std::int32_t>(read_le32(payload.data() + start_process_id_offset));
  event.create_time_100ns =
      read_le64(payload.data() + start_create_time_offset);
  if (!parse_tail(payload, start_image_name_offset, event)) {
    return std::nullopt;
  }
  return event;
}

std::optional<ProcessEvent> decode_process_stop(std::span<const std::uint8_t> payload) {
  if (payload.size() < stop_image_name_offset) {
    return std::nullopt;
  }
  ProcessEvent event;
  event.event_id = process_stop_event_id;
  event.pid =
      static_cast<std::int32_t>(read_le32(payload.data() + stop_process_id_offset));
  event.create_time_100ns = read_le64(payload.data() + stop_create_time_offset);
  if (!parse_tail(payload, stop_image_name_offset, event)) {
    return std::nullopt;
  }
  return event;
}

}  // namespace

std::optional<ProcessEvent> decode_process_event(std::uint32_t event_id,
                                                 std::span<const std::uint8_t> payload) {
  switch (event_id) {
    case process_start_event_id:
      return decode_process_start(payload);
    case process_stop_event_id:
      return decode_process_stop(payload);
    default:
      return std::nullopt;
  }
}

}  // namespace synsight::windows10
