// SPDX-License-Identifier: Apache-2.0
// Task 1.3: the Microsoft-Windows-Kernel-Process EventID 1/2 decoder is a pure
// function of bytes -> record, unit-tested on Linux against hand-built byte
// fixtures for both event ids: LE pid, CreateTime as the raw 100 ns FILETIME
// (the spike's real-world constant), UTF-16LE ImageName -> UTF-8 (non-ASCII
// BMP + surrogate pair), ProcessSequenceNumber extracted on both, truncation,
// malformed tails, and unknown event ids.
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "etw_process_parse.hpp"
#include "test_util.hpp"

namespace {

using synsight::windows10::decode_process_event;
using synsight::windows10::ProcessEvent;

// The spike exp-4 bit-identical FILETIME (findings.md): 2026-12-17
// 00:25:44.315154800Z, the raw 100 ns value both GetProcessTimes and
// Kernel-Process ProcessStart.CreateTime report.
constexpr std::uint64_t spike_create_time = 134419407443151548ULL;

// --- Byte-blob builders (byte-stable, endian-explicit) ------------------------

void append_u16_le(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
}

void append_u32_le(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>(value & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xff));
  out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xff));
}

void append_u64_le(std::vector<std::uint8_t>& out, std::uint64_t value) {
  for (std::size_t i = 0; i < 8; ++i) {
    out.push_back(static_cast<std::uint8_t>((value >> (8 * i)) & 0xff));
  }
}

// ETW manifest UnicodeString: 2-byte LE length prefix (count in BYTES)
// followed by that many bytes of UTF-16LE code units.
void append_utf16le(std::vector<std::uint8_t>& out,
                    std::span<const std::uint16_t> code_units) {
  append_u16_le(out, static_cast<std::uint16_t>(code_units.size() * 2));
  for (const std::uint16_t unit : code_units) {
    append_u16_le(out, unit);
  }
}

// Windows SID blob: 1-byte revision (1), 1-byte sub-authority count, 6-byte
// identifier authority (NT authority = 5), then one u32 LE per sub-authority.
void append_sid(std::vector<std::uint8_t>& out, std::uint8_t subauthority_count) {
  out.push_back(1);  // revision
  out.push_back(subauthority_count);
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(5);
  for (std::uint8_t i = 0; i < subauthority_count; ++i) {
    append_u32_le(out, static_cast<std::uint32_t>(21 + i));
  }
}

// ProcessStart (EventID 1) payload: PID u32 @0, CreateTime u64 @4,
// ParentProcessID u32 @12, SessionID u32 @16, ImageName UnicodeString @20,
// UserSID SID, CommandLine UnicodeString, ProcessSequenceNumber u64 LE.
std::vector<std::uint8_t> make_process_start(
    std::uint32_t pid, std::uint64_t create_time, std::uint32_t parent_pid,
    std::uint32_t session_id, std::span<const std::uint16_t> image_name,
    std::uint8_t sid_subauthority_count, std::span<const std::uint16_t> command_line,
    std::uint64_t sequence_number) {
  std::vector<std::uint8_t> payload;
  append_u32_le(payload, pid);
  append_u64_le(payload, create_time);
  append_u32_le(payload, parent_pid);
  append_u32_le(payload, session_id);
  append_utf16le(payload, image_name);
  append_sid(payload, sid_subauthority_count);
  append_utf16le(payload, command_line);
  append_u64_le(payload, sequence_number);
  return payload;
}

// ProcessStop (EventID 2) payload: the fixed 92-byte head (PID u32 @0,
// CreateTime u64 @4, ExitTime u64 @12, ExitCode u32 @20, TokenElevationType
// u32 @24, HandleCount u32 @28, CommitCharge u64 @32, CommitPeakCharge u64 @40,
// CPUCycleCount u64 @48, ReadOperationCount u64 @56, WriteOperationCount u64
// @64, ReadTransferKiloBytes u64 @72, WriteTransferKiloBytes u64 @80,
// HardFaultCount u32 @88), then ImageName UnicodeString @92, UserSID SID,
// CommandLine UnicodeString, ProcessSequenceNumber u64 LE.
std::vector<std::uint8_t> make_process_stop(
    std::uint32_t pid, std::uint64_t create_time,
    std::span<const std::uint16_t> image_name,
    std::span<const std::uint16_t> command_line, std::uint64_t sequence_number,
    std::uint8_t sid_subauthority_count) {
  std::vector<std::uint8_t> payload;
  append_u32_le(payload, pid);                    // 0
  append_u64_le(payload, create_time);            // 4
  append_u64_le(payload, create_time + 1);        // 12 ExitTime
  append_u32_le(payload, 0x01020304);             // 20 ExitCode
  append_u32_le(payload, 1);                      // 24 TokenElevationType
  append_u32_le(payload, 42);                     // 28 HandleCount
  append_u64_le(payload, 0x1111111111111111ULL);  // 32 CommitCharge
  append_u64_le(payload, 0x2222222222222222ULL);  // 40 CommitPeakCharge
  append_u64_le(payload, 0x3333333333333333ULL);  // 48 CPUCycleCount
  append_u64_le(payload, 0x4444444444444444ULL);  // 56 ReadOperationCount
  append_u64_le(payload, 0x5555555555555555ULL);  // 64 WriteOperationCount
  append_u64_le(payload, 0x6666666666666666ULL);  // 72 ReadTransferKiloBytes
  append_u64_le(payload, 0x7777777777777777ULL);  // 80 WriteTransferKiloBytes
  append_u32_le(payload, 0x00000007);             // 88 HardFaultCount
  append_utf16le(payload, image_name);            // 92 ImageName
  append_sid(payload, sid_subauthority_count);
  append_utf16le(payload, command_line);
  append_u64_le(payload, sequence_number);
  return payload;
}

// --- Fixtures ------------------------------------------------------------------

// "C:\é中😀.exe": ASCII, a 2-byte BMP code point (é U+00E9), a 3-byte BMP code
// point (中 U+4E2D), and a surrogate pair (U+1F600 = D83D DE00, 4-byte UTF-8).
const std::vector<std::uint16_t> unicode_image = {
    0x0043, 0x003a, 0x005c,              // "C:\"
    0x00e9, 0x4e2d,                      // é, 中
    0xd83d, 0xde00,                      // U+1F600
    0x002e, 0x0065, 0x0078, 0x0065};     // ".exe"

const std::string expected_unicode_image = std::string("C:\\") + "\xc3\xa9" +
                                           "\xe4\xb8\xad" + "\xf0\x9f\x98\x80" +
                                           ".exe";

// "curl.exe --测试😀": contains non-ASCII code units and a surrogate pair so
// skipping CommandLine proves the skip is byte-length based, not unit-count
// based.
const std::vector<std::uint16_t> unicode_command_line = {
    0x0063, 0x0075, 0x0072, 0x006c, 0x002e, 0x0065, 0x0078, 0x0065,  // curl.exe
    0x0020, 0x002d, 0x002d,                                          // " --"
    0x6d4b, 0x8bd5, 0xd83d, 0xde00};                                 // 测试😀

// "\Device\HarddiskVolume3\curl.exe" (the NT device path the kernel reports).
const std::vector<std::uint16_t> ascii_image = {
    0x005c, 0x0044, 0x0065, 0x0076, 0x0069, 0x0063, 0x0065, 0x005c,
    0x0048, 0x0061, 0x0072, 0x0064, 0x0064, 0x0069, 0x0073, 0x006b,
    0x0056, 0x006f, 0x006c, 0x0075, 0x006d, 0x0065, 0x0033, 0x005c,
    0x0063, 0x0075, 0x0072, 0x006c, 0x002e, 0x0065, 0x0078, 0x0065};

const std::string expected_ascii_image = "\\Device\\HarddiskVolume3\\curl.exe";

// --- Tests ---------------------------------------------------------------------

void test_process_start_event() {
  const std::vector<std::uint8_t> payload = make_process_start(
      4242, spike_create_time, 1234, 1, unicode_image, 2, unicode_command_line,
      0x0102030405060708ULL);
  const std::optional<ProcessEvent> event =
      decode_process_event(1, std::span<const std::uint8_t>(payload));
  CHECK(event.has_value());
  CHECK(event->event_id == 1);
  CHECK(event->pid == 4242);  // 0x1092 LE on the wire (BE would be 0x9210)
  CHECK(event->create_time_100ns == spike_create_time);
  CHECK(event->create_time_100ns == 134419407443151548ULL);
  CHECK(event->process_sequence_number == 0x0102030405060708ULL);
  CHECK(event->image_name == expected_unicode_image);
}

void test_process_stop_event() {
  const std::vector<std::uint8_t> payload = make_process_stop(
      9001, 134419407443151549ULL, ascii_image, unicode_command_line,
      0xfedcba9876543210ULL, 1);
  const std::optional<ProcessEvent> event =
      decode_process_event(2, std::span<const std::uint8_t>(payload));
  CHECK(event.has_value());
  CHECK(event->event_id == 2);
  CHECK(event->pid == 9001);
  CHECK(event->create_time_100ns == 134419407443151549ULL);
  CHECK(event->process_sequence_number == 0xfedcba9876543210ULL);
  CHECK(event->image_name == expected_ascii_image);
}

void test_truncation_returns_nullopt() {
  const std::uint8_t start_subauthority_count = 2;
  const std::vector<std::uint8_t> start = make_process_start(
      4242, spike_create_time, 1234, 1, unicode_image, start_subauthority_count,
      unicode_command_line, 0x0102030405060708ULL);
  const std::size_t start_image_byte_count = unicode_image.size() * 2;
  const std::size_t start_image_end = 20 + 2 + start_image_byte_count;
  const std::size_t start_sid_size = 8 + 4 * start_subauthority_count;
  const std::size_t start_command_line_body = start_image_end + start_sid_size + 2;

  // Cut mid-ImageName: head (20) + length prefix (2) + 3 bytes of a declared
  // longer string.
  const std::vector<std::uint8_t> start_cut_image(
      start.begin(), start.begin() + static_cast<std::ptrdiff_t>(20 + 2 + 3));
  CHECK(!decode_process_event(1, std::span<const std::uint8_t>(start_cut_image)).has_value());
  // Cut inside the SID blob (only 4 of its 16 bytes present).
  const std::vector<std::uint8_t> start_cut_sid(
      start.begin(), start.begin() + static_cast<std::ptrdiff_t>(start_image_end + 4));
  CHECK(!decode_process_event(1, std::span<const std::uint8_t>(start_cut_sid)).has_value());
  // Cut inside the CommandLine.
  const std::vector<std::uint8_t> start_cut_command_line(
      start.begin(), start.begin() + static_cast<std::ptrdiff_t>(start_command_line_body + 1));
  CHECK(
      !decode_process_event(1, std::span<const std::uint8_t>(start_cut_command_line)).has_value());
  // Missing the last byte of the trailing ProcessSequenceNumber.
  const std::vector<std::uint8_t> start_no_sequence(start.begin(), start.end() - 1);
  CHECK(
      !decode_process_event(1, std::span<const std::uint8_t>(start_no_sequence)).has_value());

  // Short heads for both event ids, and an empty payload.
  const std::vector<std::uint8_t> empty;
  CHECK(!decode_process_event(1, std::span<const std::uint8_t>(empty)).has_value());
  CHECK(!decode_process_event(2, std::span<const std::uint8_t>(empty)).has_value());
  for (const std::size_t length : {std::size_t{0}, std::size_t{4}, std::size_t{19}}) {
    const std::vector<std::uint8_t> start_head(
        start.begin(), start.begin() + static_cast<std::ptrdiff_t>(length));
    CHECK(!decode_process_event(1, std::span<const std::uint8_t>(start_head)).has_value());
    CHECK(!decode_process_event(2, std::span<const std::uint8_t>(start_head)).has_value());
  }

  // ProcessStop: short head (91 < 92), cut mid-ImageName at the 92-byte head
  // boundary, and missing the last sequence byte.
  const std::vector<std::uint8_t> stop = make_process_stop(
      9001, 134419407443151549ULL, ascii_image, unicode_command_line,
      0xfedcba9876543210ULL, 1);
  const std::vector<std::uint8_t> stop_short_head(
      stop.begin(), stop.begin() + 91);
  CHECK(!decode_process_event(2, std::span<const std::uint8_t>(stop_short_head)).has_value());
  const std::vector<std::uint8_t> stop_cut_image(
      stop.begin(), stop.begin() + static_cast<std::ptrdiff_t>(92 + 2 + 3));
  CHECK(!decode_process_event(2, std::span<const std::uint8_t>(stop_cut_image)).has_value());
  const std::vector<std::uint8_t> stop_no_sequence(stop.begin(), stop.end() - 1);
  CHECK(!decode_process_event(2, std::span<const std::uint8_t>(stop_no_sequence)).has_value());
}

void test_malformed_tail_returns_nullopt() {
  const std::vector<std::uint8_t> start = make_process_start(
      4242, spike_create_time, 1234, 1, unicode_image, 2, unicode_command_line,
      0x0102030405060708ULL);

  // A UnicodeString length prefix with an odd byte count is malformed.
  std::vector<std::uint8_t> odd_prefix(start.begin(), start.begin() + 20);
  append_u16_le(odd_prefix, 3);
  odd_prefix.push_back(0x41);
  odd_prefix.push_back(0x00);
  odd_prefix.push_back(0x42);
  CHECK(!decode_process_event(1, std::span<const std::uint8_t>(odd_prefix)).has_value());

  // Unconsumed bytes after the trailing ProcessSequenceNumber are rejected.
  std::vector<std::uint8_t> extra = start;
  extra.push_back(0);
  CHECK(!decode_process_event(1, std::span<const std::uint8_t>(extra)).has_value());
}

void test_unknown_event_id_returns_nullopt() {
  const std::vector<std::uint8_t> start = make_process_start(
      4242, spike_create_time, 1234, 1, unicode_image, 2, unicode_command_line,
      0x0102030405060708ULL);
  const std::uint32_t unknown_ids[] = {0, 3, 4, 255, 0xffffffffU};
  for (const std::uint32_t event_id : unknown_ids) {
    CHECK(!decode_process_event(event_id, std::span<const std::uint8_t>(start)).has_value());
  }
}

void test_empty_strings_and_minimal_sid() {
  const std::vector<std::uint16_t> empty_units;
  const std::vector<std::uint8_t> start = make_process_start(
      1, spike_create_time, 0, 0, empty_units, 0, empty_units, 99);
  const std::optional<ProcessEvent> start_event =
      decode_process_event(1, std::span<const std::uint8_t>(start));
  CHECK(start_event.has_value());
  CHECK(start_event->event_id == 1);
  CHECK(start_event->pid == 1);
  CHECK(start_event->create_time_100ns == spike_create_time);
  CHECK(start_event->image_name.empty());
  CHECK(start_event->process_sequence_number == 99);

  const std::vector<std::uint8_t> stop =
      make_process_stop(2, 7, empty_units, empty_units, 123, 0);
  const std::optional<ProcessEvent> stop_event =
      decode_process_event(2, std::span<const std::uint8_t>(stop));
  CHECK(stop_event.has_value());
  CHECK(stop_event->event_id == 2);
  CHECK(stop_event->pid == 2);
  CHECK(stop_event->create_time_100ns == 7);
  CHECK(stop_event->image_name.empty());
  CHECK(stop_event->process_sequence_number == 123);
}

}  // namespace

int main() {
  test_process_start_event();
  test_process_stop_event();
  test_truncation_returns_nullopt();
  test_malformed_tail_returns_nullopt();
  test_unknown_event_id_returns_nullopt();
  test_empty_strings_and_minimal_sid();
  return 0;
}
