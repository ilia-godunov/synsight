// SPDX-License-Identifier: Apache-2.0
// Task 1.3 (rewritten on the TDH-schema-compiled EventLayoutPlan model,
// design.md Decision 4): the platform-free payload parser executes the
// per-(EventId, Version) Kernel-Process plan layouts transcribed from the
// runtime TDH dump over the live Win10 22H2 ProcessStart (Id=1 Ver=3) and
// ProcessStop (Id=2 Ver=2) raw-hex fixtures plus synthetic non-PSN versions.
// Covers per-version field sets, PSN presence only on Start Ver 3 / Stop Ver 2,
// UnicodeString on Start vs AnsiString on Stop, SID parsing, full payload
// consumption, truncation and unknown EventIds; also exercises every WireKind
// (including Pointer 32/64 and length-prefixed Binary).
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "etw_layout_plan.hpp"
#include "etw_live_fixtures.hpp"
#include "etw_payload_parser.hpp"
#include "etw_plan_fixtures.hpp"
#include "test_util.hpp"

namespace {

using etw_fixtures::append_ascii_nul;
using etw_fixtures::append_sid;
using etw_fixtures::append_u16_le;
using etw_fixtures::append_u32_le;
using etw_fixtures::append_u64_le;
using etw_fixtures::append_utf16le_nul;
using etw_fixtures::ascii_units;
using etw_fixtures::byte_span;
using synsight::windows10::decode_process_event;
using synsight::windows10::DecodedPayload;
using synsight::windows10::EventLayoutPlan;
using synsight::windows10::execute_event_layout_plan;
using synsight::windows10::PlanField;
using synsight::windows10::ProcessEvent;
using synsight::windows10::WireKind;

constexpr std::int32_t live_pid = 23584;
constexpr std::uint64_t live_psn = 119147;
constexpr std::uint64_t live_create_time = 0x01dd8e717eed78b1ULL;
constexpr const char* live_start_image =
    "\\Device\\HarddiskVolume3\\Program Files (x86)\\Microsoft\\Copilot\\"
    "Application\\copilotapp_proxy.exe";
constexpr const char* live_stop_image = "copilotapp_pro";
constexpr const char* live_package_full =
    "Microsoft.MicrosoftOfficeHub_159.0.4402.55_neutral__8wekyb3d8bbwe";
constexpr const char* live_package_app = "IdentityHelper";

void check_names(const EventLayoutPlan& plan,
                 std::initializer_list<std::string_view> expected) {
  CHECK(plan.fields.size() == expected.size());
  std::size_t index = 0;
  for (const std::string_view name : expected) {
    CHECK(plan.fields[index].name == name);
    ++index;
  }
  CHECK(plan.provider_guid == etw_fixtures::process_provider_guid);
  CHECK(plan.is_64_bit);
}

bool has_field(const EventLayoutPlan& plan, std::string_view name) {
  for (const PlanField& field : plan.fields) {
    if (field.name == name) {
      return true;
    }
  }
  return false;
}

// --- Tests ---------------------------------------------------------------------

void test_fixture_plans_match_tdh_dump() {
  const EventLayoutPlan start_v0 = etw_fixtures::process_plan_for(1, 0);
  check_names(start_v0, {"ProcessID", "CreateTime", "ParentProcessID",
                         "SessionID", "ImageName"});
  CHECK(start_v0.event_id == 1);
  CHECK(start_v0.version == 0);
  CHECK(start_v0.fields[1].kind == WireKind::UInt64);
  CHECK(start_v0.fields[4].kind == WireKind::UnicodeString);

  const EventLayoutPlan start_v1 = etw_fixtures::process_plan_for(1, 1);
  check_names(start_v1, {"ProcessID", "CreateTime", "ParentProcessID",
                         "SessionID", "Flags", "ImageName"});
  CHECK(start_v1.fields[1].kind == WireKind::UInt64);
  CHECK(start_v1.fields[4].kind == WireKind::UInt32);
  CHECK(start_v1.fields[5].kind == WireKind::UnicodeString);

  const EventLayoutPlan start_v2 = etw_fixtures::process_plan_for(1, 2);
  check_names(start_v2, {"ProcessID", "CreateTime", "ParentProcessID",
                         "SessionID", "Flags", "ImageName", "ImageChecksum",
                         "TimeDateStamp", "PackageFullName",
                         "PackageRelativeAppId"});
  CHECK(start_v2.fields[1].kind == WireKind::UInt64);
  CHECK(start_v2.fields[5].kind == WireKind::UnicodeString);
  CHECK(start_v2.fields[8].kind == WireKind::UnicodeString);
  CHECK(start_v2.fields[9].kind == WireKind::UnicodeString);

  const EventLayoutPlan start_v3 = etw_fixtures::process_plan_for(1, 3);
  check_names(start_v3, {"ProcessID", "ProcessSequenceNumber", "CreateTime",
                         "ParentProcessID", "ParentProcessSequenceNumber",
                         "SessionID", "Flags", "ProcessTokenElevationType",
                         "ProcessTokenIsElevated", "MandatoryLabel", "ImageName",
                         "ImageChecksum", "TimeDateStamp", "PackageFullName",
                         "PackageRelativeAppId"});
  CHECK(start_v3.version == 3);
  CHECK(start_v3.fields[1].kind == WireKind::UInt64);
  CHECK(start_v3.fields[2].kind == WireKind::UInt64);
  CHECK(start_v3.fields[9].kind == WireKind::Sid);
  CHECK(start_v3.fields[10].kind == WireKind::UnicodeString);

  const EventLayoutPlan stop_v0 = etw_fixtures::process_plan_for(2, 0);
  check_names(stop_v0, {"ProcessID", "CreateTime", "ExitTime", "ExitCode",
                        "TokenElevationType", "HandleCount", "CommitCharge",
                        "CommitPeak", "ImageName"});
  CHECK(stop_v0.event_id == 2);
  CHECK(stop_v0.fields[6].kind == WireKind::UInt64);
  CHECK(stop_v0.fields[8].kind == WireKind::AnsiString);

  const EventLayoutPlan stop_v1 = etw_fixtures::process_plan_for(2, 1);
  check_names(stop_v1, {"ProcessID", "CreateTime", "ExitTime", "ExitCode",
                        "TokenElevationType", "HandleCount", "CommitCharge",
                        "CommitPeak", "CPUCycleCount", "ReadOperationCount",
                        "WriteOperationCount", "ReadTransferKiloBytes",
                        "WriteTransferKiloBytes", "HardFaultCount",
                        "ImageName"});
  CHECK(stop_v1.fields[1].kind == WireKind::UInt64);
  CHECK(stop_v1.fields[9].kind == WireKind::UInt32);
  CHECK(stop_v1.fields[14].kind == WireKind::AnsiString);

  const EventLayoutPlan stop_v2 = etw_fixtures::process_plan_for(2, 2);
  check_names(stop_v2, {"ProcessID", "ProcessSequenceNumber", "CreateTime",
                        "ExitTime", "ExitCode", "TokenElevationType",
                        "HandleCount", "CommitCharge", "CommitPeak",
                        "CPUCycleCount", "ReadOperationCount",
                        "WriteOperationCount", "ReadTransferKiloBytes",
                        "WriteTransferKiloBytes", "HardFaultCount",
                        "ImageName"});
  CHECK(stop_v2.version == 2);
  CHECK(stop_v2.fields[1].kind == WireKind::UInt64);
  CHECK(stop_v2.fields[2].kind == WireKind::UInt64);
  CHECK(stop_v2.fields[15].kind == WireKind::AnsiString);

  // PSN is present only on Start Ver 3 and Stop Ver 2.
  for (const std::uint8_t version : {0, 1, 2}) {
    CHECK(!has_field(etw_fixtures::process_plan_for(1, version),
                     "ProcessSequenceNumber"));
  }
  CHECK(has_field(etw_fixtures::process_plan_for(1, 3), "ProcessSequenceNumber"));
  for (const std::uint8_t version : {0, 1}) {
    CHECK(!has_field(etw_fixtures::process_plan_for(2, version),
                     "ProcessSequenceNumber"));
  }
  CHECK(has_field(etw_fixtures::process_plan_for(2, 2), "ProcessSequenceNumber"));
}

void test_live_process_start_fixture() {
  const std::vector<std::uint8_t>& payload = etw_fixtures::process_start_id1_v3;
  CHECK(payload.size() == 420);
  const EventLayoutPlan plan = etw_fixtures::process_plan_for(1, 3);
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, byte_span(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == 420);
  CHECK(decoded->consumed_bytes == payload.size());

  CHECK(decoded->uint_field("ProcessID") == 23584);
  CHECK(decoded->uint_field("ProcessSequenceNumber") == 119147);
  CHECK(decoded->uint_field("CreateTime") == live_create_time);
  CHECK(decoded->uint_field("ParentProcessID") == 1328);
  CHECK(decoded->uint_field("ParentProcessSequenceNumber") == 15);
  CHECK(decoded->uint_field("SessionID") == 1);
  CHECK(decoded->uint_field("Flags") == 3);
  CHECK(decoded->uint_field("ProcessTokenElevationType") == 3);
  CHECK(decoded->uint_field("ProcessTokenIsElevated") == 0);
  CHECK(decoded->text_field("MandatoryLabel") == std::string("S-1-16-8192"));
  CHECK(decoded->text_field("ImageName") == std::string(live_start_image));
  CHECK(decoded->uint_field("ImageChecksum") == 0x002e1fb4U);
  CHECK(decoded->uint_field("TimeDateStamp") == 0x6b199f09U);
  CHECK(decoded->text_field("PackageFullName") ==
        std::string(live_package_full));
  CHECK(decoded->text_field("PackageRelativeAppId") ==
        std::string(live_package_app));

  const std::optional<ProcessEvent> event =
      decode_process_event(plan, byte_span(payload), 1);
  CHECK(event.has_value());
  CHECK(event->event_id == 1);
  CHECK(event->pid == live_pid);
  CHECK(event->process_sequence_number == live_psn);
  CHECK(event->create_time_100ns == live_create_time);
  CHECK(event->image_name == std::string(live_start_image));
}

void test_live_process_stop_fixture() {
  const std::vector<std::uint8_t>& payload = etw_fixtures::process_stop_id2_v2;
  CHECK(payload.size() == 99);
  const EventLayoutPlan plan = etw_fixtures::process_plan_for(2, 2);
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, byte_span(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == 99);
  CHECK(decoded->consumed_bytes == payload.size());

  CHECK(decoded->uint_field("ProcessID") == 23584);
  CHECK(decoded->uint_field("ProcessSequenceNumber") == 119147);
  CHECK(decoded->uint_field("CreateTime") == live_create_time);
  CHECK(decoded->uint_field("ExitCode") == 0);
  CHECK(decoded->uint_field("TokenElevationType") == 3);
  CHECK(decoded->uint_field("HandleCount") == 75);
  CHECK(decoded->uint_field("CommitCharge") == 0x228000U);
  CHECK(decoded->uint_field("CommitPeak") == 0x256000U);
  CHECK(decoded->uint_field("CPUCycleCount") == 0x04a98210U);
  CHECK(decoded->uint_field("ReadOperationCount") == 2);
  CHECK(decoded->uint_field("WriteOperationCount") == 1);
  CHECK(decoded->uint_field("ReadTransferKiloBytes") == 0);
  CHECK(decoded->uint_field("WriteTransferKiloBytes") == 0);
  CHECK(decoded->uint_field("HardFaultCount") == 0);
  CHECK(decoded->text_field("ImageName") == std::string(live_stop_image));

  const std::optional<ProcessEvent> event =
      decode_process_event(plan, byte_span(payload), 2);
  CHECK(event.has_value());
  CHECK(event->event_id == 2);
  CHECK(event->pid == live_pid);
  CHECK(event->process_sequence_number == live_psn);
  CHECK(event->create_time_100ns == live_create_time);
  CHECK(event->image_name == std::string(live_stop_image));
}

void test_synthetic_non_psn_versions() {
  // Start Ver 2: no ProcessSequenceNumber field -> unknown (0), UnicodeString
  // ImageName followed by checksum/timestamps/package strings.
  const std::vector<std::uint16_t> start_image_units =
      ascii_units("\\Device\\HarddiskVolume3\\app.exe");
  const std::vector<std::uint16_t> package_full_units =
      ascii_units("Pkg_1.0_neutral__abc");
  const std::vector<std::uint16_t> package_app_units = ascii_units("AppId");
  std::vector<std::uint8_t> start_v2;
  append_u32_le(start_v2, 777);                     // ProcessID
  append_u64_le(start_v2, 0x0102030405060708ULL);   // CreateTime
  append_u32_le(start_v2, 700);                     // ParentProcessID
  append_u32_le(start_v2, 2);                       // SessionID
  append_u32_le(start_v2, 1);                       // Flags
  append_utf16le_nul(start_v2, start_image_units);  // ImageName
  append_u32_le(start_v2, 0x11223344);              // ImageChecksum
  append_u32_le(start_v2, 0x55667788);              // TimeDateStamp
  append_utf16le_nul(start_v2, package_full_units);
  append_utf16le_nul(start_v2, package_app_units);

  const EventLayoutPlan start_plan = etw_fixtures::process_plan_for(1, 2);
  const std::optional<DecodedPayload> start_decoded =
      execute_event_layout_plan(start_plan, byte_span(start_v2));
  CHECK(start_decoded.has_value());
  CHECK(start_decoded->consumed_bytes == start_v2.size());
  CHECK(start_decoded->text_field("PackageFullName") == std::string("Pkg_1.0_neutral__abc"));
  CHECK(start_decoded->text_field("PackageRelativeAppId") == std::string("AppId"));

  const std::optional<ProcessEvent> start_event =
      decode_process_event(start_plan, byte_span(start_v2), 1);
  CHECK(start_event.has_value());
  CHECK(start_event->event_id == 1);
  CHECK(start_event->pid == 777);
  CHECK(start_event->process_sequence_number == 0);
  CHECK(start_event->create_time_100ns == 0x0102030405060708ULL);
  CHECK(start_event->image_name == "\\Device\\HarddiskVolume3\\app.exe");

  // Stop Ver 1: no ProcessSequenceNumber; AnsiString ImageName.
  std::vector<std::uint8_t> stop_v1;
  append_u32_le(stop_v1, 888);                     // ProcessID
  append_u64_le(stop_v1, 0x1112131415161718ULL);   // CreateTime
  append_u64_le(stop_v1, 0x2122232425262728ULL);   // ExitTime
  append_u32_le(stop_v1, 0x01020304);              // ExitCode
  append_u32_le(stop_v1, 2);                       // TokenElevationType
  append_u32_le(stop_v1, 123);                     // HandleCount
  append_u64_le(stop_v1, 0x1000);                  // CommitCharge
  append_u64_le(stop_v1, 0x2000);                  // CommitPeak
  append_u64_le(stop_v1, 0x3000);                  // CPUCycleCount
  append_u32_le(stop_v1, 4);                       // ReadOperationCount
  append_u32_le(stop_v1, 5);                       // WriteOperationCount
  append_u32_le(stop_v1, 6);                       // ReadTransferKiloBytes
  append_u32_le(stop_v1, 7);                       // WriteTransferKiloBytes
  append_u32_le(stop_v1, 8);                       // HardFaultCount
  append_ascii_nul(stop_v1, "app.exe");            // ImageName

  const EventLayoutPlan stop_plan = etw_fixtures::process_plan_for(2, 1);
  const std::optional<DecodedPayload> stop_decoded =
      execute_event_layout_plan(stop_plan, byte_span(stop_v1));
  CHECK(stop_decoded.has_value());
  CHECK(stop_decoded->consumed_bytes == stop_v1.size());
  CHECK(stop_decoded->uint_field("ReadOperationCount") == 4);
  CHECK(stop_decoded->uint_field("HardFaultCount") == 8);

  const std::optional<ProcessEvent> stop_event =
      decode_process_event(stop_plan, byte_span(stop_v1), 2);
  CHECK(stop_event.has_value());
  CHECK(stop_event->event_id == 2);
  CHECK(stop_event->pid == 888);
  CHECK(stop_event->process_sequence_number == 0);
  CHECK(stop_event->create_time_100ns == 0x1112131415161718ULL);
  CHECK(stop_event->image_name == "app.exe");
}

void test_truncation_returns_nullopt() {
  const std::vector<std::uint8_t>& start = etw_fixtures::process_start_id1_v3;
  const EventLayoutPlan start_plan = etw_fixtures::process_plan_for(1, 3);
  // Cut mid-PSN (10 bytes), mid-ImageName (100), before the ImageName NUL
  // (248 and 249), and mid-PackageFullName (300).
  for (const std::size_t length : {std::size_t{10}, std::size_t{100},
                                   std::size_t{248}, std::size_t{249},
                                   std::size_t{300}, std::size_t{419}}) {
    std::vector<std::uint8_t> cut(start.begin(),
                                  start.begin() + static_cast<std::ptrdiff_t>(length));
    CHECK(!execute_event_layout_plan(start_plan, byte_span(cut)).has_value());
    CHECK(!decode_process_event(start_plan, byte_span(cut), 1).has_value());
  }
  const std::vector<std::uint8_t> empty;
  CHECK(!decode_process_event(start_plan, byte_span(empty), 1).has_value());

  const std::vector<std::uint8_t>& stop = etw_fixtures::process_stop_id2_v2;
  const EventLayoutPlan stop_plan = etw_fixtures::process_plan_for(2, 2);
  // Cut mid-fixed-fields (50), at ImageName start (84), mid-AnsiString (90)
  // and before its NUL terminator (98).
  for (const std::size_t length : {std::size_t{50}, std::size_t{84},
                                   std::size_t{90}, std::size_t{98}}) {
    std::vector<std::uint8_t> cut(stop.begin(),
                                  stop.begin() + static_cast<std::ptrdiff_t>(length));
    CHECK(!execute_event_layout_plan(stop_plan, byte_span(cut)).has_value());
    CHECK(!decode_process_event(stop_plan, byte_span(cut), 2).has_value());
  }
  CHECK(!decode_process_event(stop_plan, byte_span(empty), 2).has_value());
}

void test_unknown_event_id_returns_nullopt() {
  const EventLayoutPlan start_plan = etw_fixtures::process_plan_for(1, 3);
  const EventLayoutPlan stop_plan = etw_fixtures::process_plan_for(2, 2);
  for (const std::uint32_t event_id : {0U, 3U, 4U, 255U, 0xffffffffU}) {
    CHECK(!decode_process_event(start_plan,
                                byte_span(etw_fixtures::process_start_id1_v3),
                                event_id)
               .has_value());
    CHECK(!decode_process_event(stop_plan,
                                byte_span(etw_fixtures::process_stop_id2_v2),
                                event_id)
               .has_value());
  }
  // Missing required fields (empty plan) yields no record.
  EventLayoutPlan empty = start_plan;
  empty.fields.clear();
  CHECK(!decode_process_event(empty, byte_span(etw_fixtures::process_start_id1_v3),
                              1)
             .has_value());
}

void test_plan_executor_wire_kinds() {
  // Every WireKind in one plan: integer widths, network-order kinds, 64-bit
  // Pointer, UnicodeString, AnsiString, Sid, fixed Binary, length-prefixed
  // Binary.
  EventLayoutPlan plan;
  plan.provider_guid = etw_fixtures::process_provider_guid;
  plan.event_id = 99;
  plan.is_64_bit = true;
  plan.fields = {
      etw_fixtures::make_field("u8", WireKind::UInt8, 1),
      etw_fixtures::make_field("u16", WireKind::UInt16, 2),
      etw_fixtures::make_field("u32", WireKind::UInt32, 4),
      etw_fixtures::make_field("u64", WireKind::UInt64, 8),
      etw_fixtures::make_field("net16", WireKind::NetworkUInt16, 2),
      etw_fixtures::make_field("net32", WireKind::NetworkUInt32, 4),
      etw_fixtures::make_field("ptr", WireKind::Pointer, 8),
      etw_fixtures::make_field("text16", WireKind::UnicodeString, 0),
      etw_fixtures::make_field("texta", WireKind::AnsiString, 0),
      etw_fixtures::make_field("sid", WireKind::Sid, 0),
      etw_fixtures::make_field("bin_fixed", WireKind::Binary, 3),
      etw_fixtures::make_field("bin_var", WireKind::Binary, 0),
  };

  std::vector<std::uint8_t> payload;
  etw_fixtures::append_u8(payload, 0xab);
  append_u16_le(payload, 0x1234);
  append_u32_le(payload, 0xdeadbeefU);
  append_u64_le(payload, 0x0102030405060708ULL);
  etw_fixtures::append_u16_be(payload, 0x1234);
  etw_fixtures::append_bytes(payload, {0x0a, 0x09, 0x09, 0x03});
  append_u64_le(payload, 0x0000000123456789ULL);
  const std::vector<std::uint16_t> unicode = {0x0048, 0x00e9, 0xd83d, 0xde00};
  append_utf16le_nul(payload, unicode);  // "Hé😀"
  append_ascii_nul(payload, "ok");
  append_sid(payload, 1, 16, {8192});
  etw_fixtures::append_bytes(payload, {1, 2, 3});
  append_u16_le(payload, 2);
  etw_fixtures::append_bytes(payload, {0xaa, 0xbb});

  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, byte_span(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == payload.size());
  CHECK(decoded->uint_field("u8") == 0xab);
  CHECK(decoded->uint_field("u16") == 0x1234);
  CHECK(decoded->uint_field("u32") == 0xdeadbeefU);
  CHECK(decoded->uint_field("u64") == 0x0102030405060708ULL);
  CHECK(decoded->uint_field("net16") == 0x1234);     // big-endian 12 34
  CHECK(decoded->uint_field("net32") == 0x0a090903U); // 10.9.9.3 octets
  CHECK(decoded->uint_field("ptr") == 0x0000000123456789ULL);
  CHECK(decoded->text_field("text16") == std::string("H\xc3\xa9\xf0\x9f\x98\x80"));
  CHECK(decoded->text_field("texta") == std::string("ok"));
  CHECK(decoded->text_field("sid") == std::string("S-1-16-8192"));
  CHECK(decoded->bytes_field("bin_fixed") ==
        (std::vector<std::uint8_t>{1, 2, 3}));
  CHECK(decoded->bytes_field("bin_var") ==
        (std::vector<std::uint8_t>{0xaa, 0xbb}));

  // Multi-subauthority SID.
  EventLayoutPlan sid_plan;
  sid_plan.provider_guid = etw_fixtures::process_provider_guid;
  sid_plan.is_64_bit = true;
  sid_plan.fields = {etw_fixtures::make_field("sid", WireKind::Sid, 0)};
  std::vector<std::uint8_t> sid_payload;
  append_sid(sid_payload, 1, 5, {21, 1000, 2000});
  const std::optional<DecodedPayload> sid_decoded =
      execute_event_layout_plan(sid_plan, byte_span(sid_payload));
  CHECK(sid_decoded.has_value());
  CHECK(sid_decoded->consumed_bytes == sid_payload.size());
  CHECK(sid_decoded->text_field("sid") == std::string("S-1-5-21-1000-2000"));

  // Pointer width from is_64_bit: 4 bytes on x86, 8 bytes on x64.
  EventLayoutPlan ptr32_plan;
  ptr32_plan.provider_guid = etw_fixtures::process_provider_guid;
  ptr32_plan.is_64_bit = false;
  ptr32_plan.fields = {
      etw_fixtures::make_field("ptr", WireKind::Pointer, 8),
      etw_fixtures::make_field("after", WireKind::UInt32, 4),
  };
  std::vector<std::uint8_t> ptr32_payload;
  append_u32_le(ptr32_payload, 0x11223344U);
  append_u32_le(ptr32_payload, 0x55667788U);
  const std::optional<DecodedPayload> ptr32_decoded =
      execute_event_layout_plan(ptr32_plan, byte_span(ptr32_payload));
  CHECK(ptr32_decoded.has_value());
  CHECK(ptr32_decoded->consumed_bytes == 8);
  CHECK(ptr32_decoded->uint_field("ptr") == 0x11223344U);
  CHECK(ptr32_decoded->uint_field("after") == 0x55667788U);

  // Variable-length truncation cases each fail with nullopt.
  const auto fails = [](const std::vector<PlanField>& fields,
                        const std::vector<std::uint8_t>& bytes) {
    EventLayoutPlan field_plan;
    field_plan.provider_guid = etw_fixtures::process_provider_guid;
    field_plan.is_64_bit = true;
    field_plan.fields = fields;
    return !execute_event_layout_plan(field_plan, byte_span(bytes)).has_value();
  };
  // UnicodeString without a NUL terminator.
  CHECK(fails({etw_fixtures::make_field("s", WireKind::UnicodeString, 0)},
              {0x48, 0x00, 0x69, 0x00}));
  // AnsiString without a NUL terminator.
  CHECK(fails({etw_fixtures::make_field("s", WireKind::AnsiString, 0)},
              {'o', 'k'}));
  // Sid truncated in header and in sub-authorities.
  CHECK(fails({etw_fixtures::make_field("s", WireKind::Sid, 0)}, {1, 1, 0, 0}));
  CHECK(fails({etw_fixtures::make_field("s", WireKind::Sid, 0)},
              {1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0}));
  // Fixed Binary truncated by one byte.
  CHECK(fails({etw_fixtures::make_field("b", WireKind::Binary, 3)}, {1, 2}));
  // Length-prefixed Binary with a missing length prefix or a short body.
  CHECK(fails({etw_fixtures::make_field("b", WireKind::Binary, 0)}, {1}));
  CHECK(fails({etw_fixtures::make_field("b", WireKind::Binary, 0)},
              {4, 0, 0xaa, 0xbb}));
  // Pointer truncated (64-bit and 32-bit widths).
  CHECK(fails({etw_fixtures::make_field("p", WireKind::Pointer, 8)},
              {1, 2, 3, 4, 5, 6, 7}));
  CHECK(fails({etw_fixtures::make_field("p", WireKind::Pointer, 0)},
              {1, 2, 3}));
}

}  // namespace

int main() {
  test_fixture_plans_match_tdh_dump();
  test_live_process_start_fixture();
  test_live_process_stop_fixture();
  test_synthetic_non_psn_versions();
  test_truncation_returns_nullopt();
  test_unknown_event_id_returns_nullopt();
  test_plan_executor_wire_kinds();
  return 0;
}
