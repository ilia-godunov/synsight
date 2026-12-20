// SPDX-License-Identifier: Apache-2.0
// Task 1.1 (rewritten on the TDH-schema-compiled EventLayoutPlan model,
// design.md Decision 3; Variant A per Decision 2): the platform-free payload
// parser executes plans transcribed from the runtime TDH dump over the live
// Win10 22H2 raw-hex UserData plus synthetic v6 / failure fixtures. Covers the
// corrected EventId-keyed family/opcode map (12/28 ConnectionEstablished;
// 15/31 accept-side, consumed with no record; 16/32 consumed), field-name
// projection (PID, saddr/sport -> local, daddr/dport -> remote, outbound
// convention), network-order ports and addresses, v4-mapped-v6 canonical
// preservation, consumed-without-record EventIds, malformed-plan projection
// and truncation.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "etw_layout_plan.hpp"
#include "etw_live_fixtures.hpp"
#include "etw_payload_parser.hpp"
#include "etw_plan_fixtures.hpp"
#include "test_util.hpp"

namespace {

using etw_fixtures::append_u16_be;
using etw_fixtures::append_u16_le;
using etw_fixtures::append_u32_le;
using etw_fixtures::byte_span;
using synsight::AddressFamily;
using synsight::IpAddress;
using synsight::Protocol;
using synsight::windows10::classify_network_event;
using synsight::windows10::decode_network_event;
using synsight::windows10::DecodedPayload;
using synsight::windows10::EventLayoutPlan;
using synsight::windows10::EventLayoutPlanKey;
using synsight::windows10::execute_event_layout_plan;
using synsight::windows10::layout_plan_key;
using synsight::windows10::NetworkEventClassification;
using synsight::windows10::NetworkTaskEvent;
using synsight::windows10::NetworkTaskOpcode;
using synsight::windows10::WireKind;

const std::array<std::uint8_t, 16> v6_local = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};  // ::1
const std::array<std::uint8_t, 16> v6_remote = {
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};  // 2001:db8::1
const std::array<std::uint8_t, 16> mapped_local = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 127, 0, 0, 1};  // ::ffff:127.0.0.1
const std::array<std::uint8_t, 16> mapped_remote = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 198, 51, 100, 7};  // ::ffff:198.51.100.7

// --- Helpers -------------------------------------------------------------------

void append_array(std::vector<std::uint8_t>& out,
                  const std::array<std::uint8_t, 16>& bytes) {
  out.insert(out.end(), bytes.begin(), bytes.end());
}

void check_ipv4(const IpAddress& address, std::uint8_t a, std::uint8_t b,
                std::uint8_t c, std::uint8_t d) {
  CHECK(address.family == AddressFamily::Ipv4);
  CHECK(address.bytes[0] == a);
  CHECK(address.bytes[1] == b);
  CHECK(address.bytes[2] == c);
  CHECK(address.bytes[3] == d);
  for (std::size_t i = 4; i < address.bytes.size(); ++i) {
    CHECK(address.bytes[i] == 0);
  }
}

void check_ipv6(const IpAddress& address,
                const std::array<std::uint8_t, 16>& expected) {
  CHECK(address.family == AddressFamily::Ipv6);
  CHECK(address.bytes == expected);
}

// Builds the 6-field v6 prefix (PID, size, daddr, saddr, dport, sport).
void append_v6_prefix(std::vector<std::uint8_t>& out, std::uint32_t pid,
                      const std::array<std::uint8_t, 16>& daddr,
                      const std::array<std::uint8_t, 16>& saddr,
                      std::uint16_t dport, std::uint16_t sport) {
  append_u32_le(out, pid);
  append_u32_le(out, 0x11223344);  // size (ignored)
  append_array(out, daddr);
  append_array(out, saddr);
  append_u16_be(out, dport);
  append_u16_be(out, sport);
}

std::vector<std::uint8_t> make_v6_base_payload(
    std::uint32_t pid, const std::array<std::uint8_t, 16>& daddr,
    const std::array<std::uint8_t, 16>& saddr, std::uint16_t dport,
    std::uint16_t sport) {
  std::vector<std::uint8_t> out;
  append_v6_prefix(out, pid, daddr, saddr, dport, sport);
  append_u32_le(out, 0x55667788);  // seqnum (ignored)
  append_u32_le(out, 0x99aabbcc);  // connid (ignored)
  return out;
}

std::vector<std::uint8_t> make_v6_datasent_payload(
    std::uint32_t pid, const std::array<std::uint8_t, 16>& daddr,
    const std::array<std::uint8_t, 16>& saddr, std::uint16_t dport,
    std::uint16_t sport) {
  std::vector<std::uint8_t> out;
  append_v6_prefix(out, pid, daddr, saddr, dport, sport);
  append_u32_le(out, 0x01020304);  // startime (ignored)
  append_u32_le(out, 0x05060708);  // endtime (ignored)
  append_u32_le(out, 0x55667788);  // seqnum (ignored)
  append_u32_le(out, 0x99aabbcc);  // connid (ignored)
  return out;
}

std::vector<std::uint8_t> make_v6_attempt_payload(
    std::uint32_t pid, const std::array<std::uint8_t, 16>& daddr,
    const std::array<std::uint8_t, 16>& saddr, std::uint16_t dport,
    std::uint16_t sport) {
  std::vector<std::uint8_t> out;
  append_v6_prefix(out, pid, daddr, saddr, dport, sport);
  append_u16_le(out, 1460);    // mss
  append_u16_le(out, 1);       // sackopt
  append_u16_le(out, 1);       // tsopt
  append_u16_le(out, 8);       // wsopt
  append_u32_le(out, 0x10000); // rcvwin
  append_u16_le(out, 7);       // rcvwinscale
  append_u16_le(out, 8);       // sndwinscale
  append_u32_le(out, 0x55667788);  // seqnum (ignored)
  append_u32_le(out, 0x99aabbcc);  // connid (ignored)
  return out;
}

std::vector<std::uint8_t> make_failure_payload(std::uint16_t proto,
                                               std::uint16_t failure_code) {
  std::vector<std::uint8_t> out;
  append_u16_le(out, proto);
  append_u16_le(out, failure_code);
  return out;
}

// Decodes a live fixture, asserting the plan executed and consumed every byte.
NetworkTaskEvent decode_and_check_full(std::uint16_t event_id,
                                       const std::vector<std::uint8_t>& payload) {
  const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, byte_span(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == payload.size());
  const std::optional<NetworkTaskEvent> event =
      decode_network_event(plan, byte_span(payload), event_id);
  CHECK(event.has_value());
  return *event;
}

// --- Tests ---------------------------------------------------------------------

void test_fixture_plans_match_tdh_dump() {
  const auto check_names = [](const EventLayoutPlan& plan,
                              std::initializer_list<std::string_view> expected) {
    CHECK(plan.fields.size() == expected.size());
    std::size_t index = 0;
    for (const std::string_view name : expected) {
      CHECK(plan.fields[index].name == name);
      ++index;
    }
    CHECK(plan.provider_guid == etw_fixtures::network_provider_guid);
    CHECK(plan.version == 0);
  };

  // Id 10: datasent template (10 fields, startime/endtime after sport).
  const EventLayoutPlan datasent = etw_fixtures::network_plan_for(10);
  check_names(datasent, {"PID", "size", "daddr", "saddr", "dport", "sport",
                         "startime", "endtime", "seqnum", "connid"});
  CHECK(datasent.event_id == 10);
  CHECK(datasent.fields[0].kind == WireKind::UInt32);
  CHECK(datasent.fields[2].kind == WireKind::NetworkUInt32);
  CHECK(datasent.fields[4].kind == WireKind::NetworkUInt16);
  CHECK(datasent.fields[6].kind == WireKind::UInt32);
  CHECK(datasent.fields[6].name == "startime");

  // Ids 11/13/14/16/18/42/43: 8-field base template.
  for (const std::uint16_t event_id : {11, 13, 14, 16, 18, 42, 43}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    check_names(plan, {"PID", "size", "daddr", "saddr", "dport", "sport",
                       "seqnum", "connid"});
    CHECK(plan.event_id == event_id);
    CHECK(plan.fields[2].kind == WireKind::NetworkUInt32);
    CHECK(plan.fields[4].kind == WireKind::NetworkUInt16);
  }

  // Ids 12/15: 15-field attempt template with mss..sndwinscale.
  for (const std::uint16_t event_id : {12, 15}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    check_names(plan, {"PID", "size", "daddr", "saddr", "dport", "sport",
                       "mss", "sackopt", "tsopt", "wsopt", "rcvwin",
                       "rcvwinscale", "sndwinscale", "seqnum", "connid"});
    CHECK(plan.event_id == event_id);
    CHECK(plan.fields[6].kind == WireKind::UInt16);
    CHECK(plan.fields[10].kind == WireKind::UInt32);
    CHECK(plan.fields[12].kind == WireKind::UInt16);
  }

  // Ids 17/49: 2-field Proto,FailureCode failure template.
  for (const std::uint16_t event_id : {17, 49}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    check_names(plan, {"Proto", "FailureCode"});
    CHECK(plan.event_id == event_id);
    CHECK(plan.fields[0].kind == WireKind::UInt16);
    CHECK(plan.fields[1].kind == WireKind::UInt16);
  }

  // Id 26: v6 datasent template with 16-byte Binary addresses.
  const EventLayoutPlan v6_datasent = etw_fixtures::network_plan_for(26);
  check_names(v6_datasent, {"PID", "size", "daddr", "saddr", "dport", "sport",
                            "startime", "endtime", "seqnum", "connid"});
  CHECK(v6_datasent.event_id == 26);
  CHECK(v6_datasent.fields[2].kind == WireKind::Binary);
  CHECK(v6_datasent.fields[2].fixed_length == 16);
  CHECK(v6_datasent.fields[3].kind == WireKind::Binary);
  CHECK(v6_datasent.fields[3].fixed_length == 16);
  CHECK(v6_datasent.fields[4].kind == WireKind::NetworkUInt16);

  // Ids 27/29/30/32/34/58/59: v6 base template.
  for (const std::uint16_t event_id : {27, 29, 30, 32, 34, 58, 59}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    check_names(plan, {"PID", "size", "daddr", "saddr", "dport", "sport",
                       "seqnum", "connid"});
    CHECK(plan.event_id == event_id);
    CHECK(plan.fields[2].kind == WireKind::Binary);
    CHECK(plan.fields[2].fixed_length == 16);
    CHECK(plan.fields[3].fixed_length == 16);
  }

  // Ids 28/31: v6 attempt template.
  for (const std::uint16_t event_id : {28, 31}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    check_names(plan, {"PID", "size", "daddr", "saddr", "dport", "sport",
                       "mss", "sackopt", "tsopt", "wsopt", "rcvwin",
                       "rcvwinscale", "sndwinscale", "seqnum", "connid"});
    CHECK(plan.event_id == event_id);
    CHECK(plan.fields[2].kind == WireKind::Binary);
    CHECK(plan.fields[2].fixed_length == 16);
    CHECK(plan.fields[10].kind == WireKind::UInt32);
  }
}

void test_live_v4_network_fixtures() {
  CHECK(etw_fixtures::network_id_10.size() == 36);
  CHECK(etw_fixtures::network_id_11.size() == 28);
  CHECK(etw_fixtures::network_id_12.size() == 44);
  CHECK(etw_fixtures::network_id_13.size() == 28);
  CHECK(etw_fixtures::network_id_15.size() == 44);
  CHECK(etw_fixtures::network_id_42.size() == 28);
  CHECK(etw_fixtures::network_id_43.size() == 28);

  // Id=10: DataSent, pid 1040, local 10.9.9.3:12000, remote 87.82.60.2:51413.
  const NetworkTaskEvent sent =
      decode_and_check_full(10, etw_fixtures::network_id_10);
  CHECK(sent.opcode == NetworkTaskOpcode::DataSent);
  CHECK(sent.protocol == Protocol::Tcp);
  CHECK(sent.pid == 1040);
  check_ipv4(sent.local.address, 10, 9, 9, 3);
  CHECK(sent.local.port == 12000);
  check_ipv4(sent.remote.address, 87, 82, 60, 2);
  CHECK(sent.remote.port == 51413);

  // Id=11: DataReceived, same endpoints.
  const NetworkTaskEvent received =
      decode_and_check_full(11, etw_fixtures::network_id_11);
  CHECK(received.opcode == NetworkTaskOpcode::DataReceived);
  CHECK(received.protocol == Protocol::Tcp);
  CHECK(received.pid == 1040);
  check_ipv4(received.local.address, 10, 9, 9, 3);
  CHECK(received.local.port == 12000);
  check_ipv4(received.remote.address, 87, 82, 60, 2);
  CHECK(received.remote.port == 51413);

  // Id=12: ConnectionEstablished (manifest "Connection attempted"), loopback,
  // dport 49350, sport 13930.
  const NetworkTaskEvent established =
      decode_and_check_full(12, etw_fixtures::network_id_12);
  CHECK(established.opcode == NetworkTaskOpcode::ConnectionEstablished);
  CHECK(established.protocol == Protocol::Tcp);
  CHECK(established.pid == 21892);
  check_ipv4(established.local.address, 127, 0, 0, 1);
  CHECK(established.local.port == 13930);
  check_ipv4(established.remote.address, 127, 0, 0, 1);
  CHECK(established.remote.port == 49350);

  // Id=15 (Connection accepted) is accept-side only under Variant A: the plan
  // executes and extracts the fields (dport/sport swapped relative to the
  // established event), but the event is consumed with no record.
  const EventLayoutPlan plan15 = etw_fixtures::network_plan_for(15);
  const std::optional<DecodedPayload> decoded15 =
      execute_event_layout_plan(plan15, byte_span(etw_fixtures::network_id_15));
  CHECK(decoded15.has_value());
  CHECK(decoded15->consumed_bytes == etw_fixtures::network_id_15.size());
  CHECK(decoded15->uint_field("PID") == 21892);
  CHECK(decoded15->uint_field("saddr") == 0x7f000001U);
  CHECK(decoded15->uint_field("daddr") == 0x7f000001U);
  CHECK(decoded15->uint_field("dport") == 13930);
  CHECK(decoded15->uint_field("sport") == 49350);
  CHECK(!decode_network_event(plan15, byte_span(etw_fixtures::network_id_15), 15)
             .has_value());
  const std::optional<NetworkEventClassification> classification15 =
      classify_network_event(15);
  CHECK(classification15.has_value());
  CHECK(classification15->family == AddressFamily::Ipv4);
  CHECK(classification15->protocol == Protocol::Tcp);
  CHECK(!classification15->opcode.has_value());

  // Id=13: DisconnectIssued.
  const NetworkTaskEvent disconnected =
      decode_and_check_full(13, etw_fixtures::network_id_13);
  CHECK(disconnected.opcode == NetworkTaskOpcode::DisconnectIssued);
  CHECK(disconnected.protocol == Protocol::Tcp);
  CHECK(disconnected.pid == 21892);
  check_ipv4(disconnected.local.address, 127, 0, 0, 1);
  CHECK(disconnected.local.port == 13930);
  check_ipv4(disconnected.remote.address, 127, 0, 0, 1);
  CHECK(disconnected.remote.port == 49350);

  // Id=42: UdpDataSent, pid 19884.
  const NetworkTaskEvent udp_sent =
      decode_and_check_full(42, etw_fixtures::network_id_42);
  CHECK(udp_sent.opcode == NetworkTaskOpcode::UdpDataSent);
  CHECK(udp_sent.protocol == Protocol::Udp);
  CHECK(udp_sent.pid == 19884);
  check_ipv4(udp_sent.local.address, 192, 168, 50, 4);
  CHECK(udp_sent.local.port == 53675);
  check_ipv4(udp_sent.remote.address, 103, 119, 18, 245);
  CHECK(udp_sent.remote.port == 39743);

  // Id=43: UdpDataReceived, endpoints reversed relative to Id=42.
  const NetworkTaskEvent udp_received =
      decode_and_check_full(43, etw_fixtures::network_id_43);
  CHECK(udp_received.opcode == NetworkTaskOpcode::UdpDataReceived);
  CHECK(udp_received.protocol == Protocol::Udp);
  CHECK(udp_received.pid == 19884);
  check_ipv4(udp_received.local.address, 103, 119, 18, 245);
  CHECK(udp_received.local.port == 39743);
  check_ipv4(udp_received.remote.address, 192, 168, 50, 4);
  CHECK(udp_received.remote.port == 53675);

  // Trailing unconsumed bytes are tolerated (documented): append 3 bytes.
  std::vector<std::uint8_t> extended = etw_fixtures::network_id_11;
  extended.push_back(0xaa);
  extended.push_back(0xbb);
  extended.push_back(0xcc);
  const EventLayoutPlan plan11 = etw_fixtures::network_plan_for(11);
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan11, byte_span(extended));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == 28);
  const std::optional<NetworkTaskEvent> trailing =
      decode_network_event(plan11, byte_span(extended), 11);
  CHECK(trailing.has_value());
  CHECK(trailing->pid == 1040);
  CHECK(trailing->opcode == NetworkTaskOpcode::DataReceived);
}

void test_live_consumed_no_record_events() {
  // Id=16 (manifest opcode 16, "Reconnect attempted") is outside Decision 3's
  // map: the plan executes and extracts the fields, but the decoder yields no
  // record and the classification has no opcode.
  const EventLayoutPlan plan16 = etw_fixtures::network_plan_for(16);
  const std::optional<DecodedPayload> decoded16 =
      execute_event_layout_plan(plan16, byte_span(etw_fixtures::network_id_16));
  CHECK(decoded16.has_value());
  CHECK(decoded16->consumed_bytes == etw_fixtures::network_id_16.size());
  CHECK(decoded16->uint_field("PID") == 22348);
  CHECK(decoded16->uint_field("saddr") == 0x0a090903U);  // 10.9.9.3
  CHECK(decoded16->uint_field("daddr") == 0x5db8d822U);  // 93.184.216.34
  CHECK(decoded16->uint_field("dport") == 443);
  CHECK(decoded16->uint_field("sport") == 13929);
  CHECK(!decode_network_event(plan16, byte_span(etw_fixtures::network_id_16), 16)
             .has_value());
  const std::optional<NetworkEventClassification> classification16 =
      classify_network_event(16);
  CHECK(classification16.has_value());
  CHECK(classification16->family == AddressFamily::Ipv4);
  CHECK(classification16->protocol == Protocol::Tcp);
  CHECK(!classification16->opcode.has_value());

  // Id=18 (Protocol copied data on behalf of user) is likewise consumed.
  const EventLayoutPlan plan18 = etw_fixtures::network_plan_for(18);
  const std::optional<DecodedPayload> decoded18 =
      execute_event_layout_plan(plan18, byte_span(etw_fixtures::network_id_18));
  CHECK(decoded18.has_value());
  CHECK(decoded18->consumed_bytes == etw_fixtures::network_id_18.size());
  CHECK(decoded18->uint_field("PID") == 1040);
  CHECK(decoded18->uint_field("saddr") == 0x0a090903U);
  CHECK(decoded18->uint_field("daddr") == 0x57523c02U);
  CHECK(decoded18->uint_field("dport") == 51413);
  CHECK(decoded18->uint_field("sport") == 12000);
  CHECK(!decode_network_event(plan18, byte_span(etw_fixtures::network_id_18), 18)
             .has_value());
  const std::optional<NetworkEventClassification> classification18 =
      classify_network_event(18);
  CHECK(classification18.has_value());
  CHECK(!classification18->opcode.has_value());
}

void test_classification_map() {
  struct ClassifiedCase {
    std::uint16_t event_id;
    AddressFamily family;
    Protocol protocol;
    NetworkTaskOpcode opcode;
  };
  const ClassifiedCase classified[] = {
      {10, AddressFamily::Ipv4, Protocol::Tcp, NetworkTaskOpcode::DataSent},
      {11, AddressFamily::Ipv4, Protocol::Tcp, NetworkTaskOpcode::DataReceived},
      {12, AddressFamily::Ipv4, Protocol::Tcp,
       NetworkTaskOpcode::ConnectionEstablished},
      {13, AddressFamily::Ipv4, Protocol::Tcp,
       NetworkTaskOpcode::DisconnectIssued},
      {26, AddressFamily::Ipv6, Protocol::Tcp, NetworkTaskOpcode::DataSent},
      {27, AddressFamily::Ipv6, Protocol::Tcp, NetworkTaskOpcode::DataReceived},
      {28, AddressFamily::Ipv6, Protocol::Tcp,
       NetworkTaskOpcode::ConnectionEstablished},
      {29, AddressFamily::Ipv6, Protocol::Tcp,
       NetworkTaskOpcode::DisconnectIssued},
      {42, AddressFamily::Ipv4, Protocol::Udp,
       NetworkTaskOpcode::UdpDataSent},
      {43, AddressFamily::Ipv4, Protocol::Udp,
       NetworkTaskOpcode::UdpDataReceived},
      {58, AddressFamily::Ipv6, Protocol::Udp,
       NetworkTaskOpcode::UdpDataSent},
      {59, AddressFamily::Ipv6, Protocol::Udp,
       NetworkTaskOpcode::UdpDataReceived},
  };
  for (const ClassifiedCase& item : classified) {
    const std::optional<NetworkEventClassification> result =
        classify_network_event(item.event_id);
    CHECK(result.has_value());
    CHECK(result->family == item.family);
    CHECK(result->protocol == item.protocol);
    CHECK(result->opcode.has_value());
    CHECK(*result->opcode == item.opcode);
  }

  struct ConsumedCase {
    std::uint16_t event_id;
    AddressFamily family;
    Protocol protocol;
  };
  const ConsumedCase consumed[] = {
      {14, AddressFamily::Ipv4, Protocol::Tcp},
      {15, AddressFamily::Ipv4, Protocol::Tcp},
      {16, AddressFamily::Ipv4, Protocol::Tcp},
      {17, AddressFamily::Ipv4, Protocol::Tcp},
      {18, AddressFamily::Ipv4, Protocol::Tcp},
      {30, AddressFamily::Ipv6, Protocol::Tcp},
      {31, AddressFamily::Ipv6, Protocol::Tcp},
      {32, AddressFamily::Ipv6, Protocol::Tcp},
      {34, AddressFamily::Ipv6, Protocol::Tcp},
      {49, AddressFamily::Ipv4, Protocol::Udp},
  };
  for (const ConsumedCase& item : consumed) {
    const std::optional<NetworkEventClassification> result =
        classify_network_event(item.event_id);
    CHECK(result.has_value());
    CHECK(result->family == item.family);
    CHECK(result->protocol == item.protocol);
    CHECK(!result->opcode.has_value());
  }

  // Anything outside the manifest's family sets is not classified at all
  // (including 33, which the manifest does not declare, and 50).
  for (const std::uint16_t event_id :
       {0, 1, 9, 19, 25, 33, 35, 41, 44, 50, 57, 60, 255}) {
    CHECK(!classify_network_event(event_id).has_value());
  }

  // decode_network_event rejects unknown EventIds before executing a plan.
  const EventLayoutPlan dummy = etw_fixtures::network_plan_for(27);
  const std::vector<std::uint8_t> payload =
      make_v6_base_payload(1, v6_remote, v6_local, 443, 40000);
  for (const std::uint16_t event_id : {0U, 33U, 50U, 255U}) {
    CHECK(!decode_network_event(dummy, byte_span(payload), event_id).has_value());
  }
}

void test_synthetic_v6_fixtures() {
  // No live v6 capture exists: bytes built from the dump layouts.
  const std::uint16_t dport = 443;
  const std::uint16_t sport = 0x1234;  // 4660, network order 12 34
  const std::uint32_t pid = 4242;

  // Id=26: v6 datasent (60 bytes) -> DataSent.
  const std::vector<std::uint8_t> datasent =
      make_v6_datasent_payload(pid, v6_remote, v6_local, dport, sport);
  CHECK(datasent.size() == 60);
  const NetworkTaskEvent sent =
      decode_and_check_full(26, datasent);
  CHECK(sent.opcode == NetworkTaskOpcode::DataSent);
  CHECK(sent.protocol == Protocol::Tcp);
  CHECK(sent.pid == static_cast<std::int32_t>(pid));
  check_ipv6(sent.local.address, v6_local);
  CHECK(sent.local.port == sport);
  check_ipv6(sent.remote.address, v6_remote);
  CHECK(sent.remote.port == dport);

  // Id=27: v6 base (52 bytes) -> DataReceived.
  const std::vector<std::uint8_t> base =
      make_v6_base_payload(pid, v6_remote, v6_local, dport, sport);
  CHECK(base.size() == 52);
  const NetworkTaskEvent received = decode_and_check_full(27, base);
  CHECK(received.opcode == NetworkTaskOpcode::DataReceived);
  CHECK(received.protocol == Protocol::Tcp);
  CHECK(received.pid == static_cast<std::int32_t>(pid));
  check_ipv6(received.local.address, v6_local);
  CHECK(received.local.port == sport);
  check_ipv6(received.remote.address, v6_remote);
  CHECK(received.remote.port == dport);

  // Id=28: v6 attempt template (68 bytes) -> ConnectionEstablished.
  const std::vector<std::uint8_t> attempt =
      make_v6_attempt_payload(pid, v6_remote, v6_local, dport, sport);
  CHECK(attempt.size() == 68);
  const NetworkTaskEvent established = decode_and_check_full(28, attempt);
  CHECK(established.opcode == NetworkTaskOpcode::ConnectionEstablished);
  CHECK(established.protocol == Protocol::Tcp);
  CHECK(established.pid == static_cast<std::int32_t>(pid));
  check_ipv6(established.local.address, v6_local);
  CHECK(established.local.port == sport);
  check_ipv6(established.remote.address, v6_remote);
  CHECK(established.remote.port == dport);

  // Id=31 (the same attempt template) is accept-side only (Variant A): the
  // plan executes and extracts the fields, but decode yields nullopt and the
  // classification has no opcode.
  const EventLayoutPlan plan31 = etw_fixtures::network_plan_for(31);
  const std::optional<DecodedPayload> decoded31 =
      execute_event_layout_plan(plan31, byte_span(attempt));
  CHECK(decoded31.has_value());
  CHECK(decoded31->consumed_bytes == attempt.size());
  CHECK(decoded31->uint_field("PID") == pid);
  CHECK(decoded31->uint_field("dport") == dport);
  CHECK(decoded31->uint_field("sport") == sport);
  CHECK(!decode_network_event(plan31, byte_span(attempt), 31).has_value());
  const std::optional<NetworkEventClassification> classification31 =
      classify_network_event(31);
  CHECK(classification31.has_value());
  CHECK(classification31->family == AddressFamily::Ipv6);
  CHECK(classification31->protocol == Protocol::Tcp);
  CHECK(!classification31->opcode.has_value());

  // Id=29 (base template) -> DisconnectIssued.
  const NetworkTaskEvent disconnected = decode_and_check_full(29, base);
  CHECK(disconnected.opcode == NetworkTaskOpcode::DisconnectIssued);

  // Ids 30/32/34 (Data retransmitted, Reconnect attempted, Protocol copied
  // data) are consumed with no record.
  for (const std::uint16_t event_id : {30U, 32U, 34U}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    CHECK(!decode_network_event(plan, byte_span(base), event_id).has_value());
  }

  // Id=58/59: v6 UDP -> UdpDataSent / UdpDataReceived.
  const NetworkTaskEvent udp_sent = decode_and_check_full(58, base);
  CHECK(udp_sent.opcode == NetworkTaskOpcode::UdpDataSent);
  CHECK(udp_sent.protocol == Protocol::Udp);
  CHECK(udp_sent.pid == static_cast<std::int32_t>(pid));
  check_ipv6(udp_sent.local.address, v6_local);
  CHECK(udp_sent.local.port == sport);
  check_ipv6(udp_sent.remote.address, v6_remote);
  CHECK(udp_sent.remote.port == dport);

  const NetworkTaskEvent udp_received = decode_and_check_full(59, base);
  CHECK(udp_received.opcode == NetworkTaskOpcode::UdpDataReceived);
  CHECK(udp_received.protocol == Protocol::Udp);
  check_ipv6(udp_received.local.address, v6_local);
  check_ipv6(udp_received.remote.address, v6_remote);

  // v4-mapped-v6 stays canonical: family Ipv6, bytes[10..11] = 0xff, the v4
  // octets in bytes[12..15]; never normalised to an IPv4 address.
  const std::vector<std::uint8_t> mapped =
      make_v6_base_payload(55, mapped_remote, mapped_local, 7000, 61000);
  const NetworkTaskEvent mapped_event = decode_and_check_full(27, mapped);
  CHECK(mapped_event.opcode == NetworkTaskOpcode::DataReceived);
  check_ipv6(mapped_event.local.address, mapped_local);
  check_ipv6(mapped_event.remote.address, mapped_remote);
  CHECK(mapped_event.local.address.bytes[10] == 0xff);
  CHECK(mapped_event.local.address.bytes[11] == 0xff);
  CHECK(mapped_event.local.address.bytes[12] == 127);
  CHECK(mapped_event.local.address.bytes[15] == 1);
  CHECK(mapped_event.remote.address.bytes[12] == 198);
  CHECK(mapped_event.local.port == 61000);
  CHECK(mapped_event.remote.port == 7000);
}

void test_synthetic_failure_fixtures() {
  for (const std::uint16_t event_id : {17U, 49U}) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(event_id);
    const std::vector<std::uint8_t> payload = make_failure_payload(6, 0x1234);
    const std::optional<DecodedPayload> decoded =
        execute_event_layout_plan(plan, byte_span(payload));
    CHECK(decoded.has_value());
    CHECK(decoded->consumed_bytes == 4);
    CHECK(decoded->uint_field("Proto") == 6);
    CHECK(decoded->uint_field("FailureCode") == 0x1234);

    // No PID or address fields in the template -> no NetworkTaskEvent.
    CHECK(!decode_network_event(plan, byte_span(payload), event_id).has_value());
  }
}

void test_plan_missing_required_fields() {
  const std::vector<std::uint8_t> payload = etw_fixtures::network_id_11;
  const auto without = [](const EventLayoutPlan& plan, std::string_view name) {
    EventLayoutPlan result = plan;
    result.fields.erase(
        std::remove_if(result.fields.begin(), result.fields.end(),
                       [&](const auto& field) { return field.name == name; }),
        result.fields.end());
    return result;
  };

  const EventLayoutPlan base = etw_fixtures::network_plan_for(11);
  CHECK(decode_network_event(base, byte_span(payload), 11).has_value());
  for (const std::string_view required : {"PID", "daddr", "saddr", "sport", "dport"}) {
    const EventLayoutPlan broken = without(base, required);
    CHECK(!decode_network_event(broken, byte_span(payload), 11).has_value());
  }

  // A v6 plan projected as v4 (kind mismatch: Bytes where UInt is required)
  // yields no record.
  const EventLayoutPlan v6 = etw_fixtures::network_plan_for(27);
  const std::vector<std::uint8_t> v6_payload =
      make_v6_base_payload(1040, v6_remote, v6_local, 443, 40000);
  CHECK(!decode_network_event(v6, byte_span(v6_payload), 11).has_value());

  // An empty plan executes but projects nothing.
  EventLayoutPlan empty = base;
  empty.fields.clear();
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(empty, byte_span(payload));
  CHECK(decoded.has_value());
  CHECK(decoded->consumed_bytes == 0);
  CHECK(!decode_network_event(empty, byte_span(payload), 11).has_value());
}

void test_truncated_network_payloads() {
  struct Shape {
    std::uint16_t event_id;
    std::vector<std::uint8_t> payload;
  };
  const Shape shapes[] = {
      {10, etw_fixtures::network_id_10},  // v4 datasent, 36 bytes
      {11, etw_fixtures::network_id_11},  // v4 base, 28 bytes
      {12, etw_fixtures::network_id_12},  // v4 established (attempt template), 44 bytes
      {17, make_failure_payload(6, 0x1234)},  // v4 failure, 4 bytes
      {26, make_v6_datasent_payload(1, v6_remote, v6_local, 443, 40000)},  // 60
      {27, make_v6_base_payload(1, v6_remote, v6_local, 443, 40000)},      // 52
      {28, make_v6_attempt_payload(1, v6_remote, v6_local, 443, 40000)},   // 68
  };
  for (const Shape& shape : shapes) {
    const EventLayoutPlan plan = etw_fixtures::network_plan_for(shape.event_id);
    for (const std::size_t cut : {std::size_t{1}, std::size_t{2}}) {
      CHECK(shape.payload.size() > cut);
      std::vector<std::uint8_t> truncated(shape.payload.begin(),
                                          shape.payload.end() -
                                              static_cast<std::ptrdiff_t>(cut));
      CHECK(!execute_event_layout_plan(plan, byte_span(truncated)).has_value());
      CHECK(!decode_network_event(plan, byte_span(truncated), shape.event_id)
                 .has_value());
    }
  }
}

void test_plan_key_equality_and_ordering() {
  const EventLayoutPlan plan11 = etw_fixtures::network_plan_for(11);
  const EventLayoutPlanKey key = layout_plan_key(plan11);
  EventLayoutPlanKey same = key;
  CHECK(key == same);
  CHECK(!(key < same));
  CHECK(!(same < key));

  EventLayoutPlanKey other_64 = key;
  other_64.is_64_bit = false;
  CHECK(!(key == other_64));
  CHECK(other_64 < key);  // false < true on the final key component
  CHECK(!(key < other_64));

  EventLayoutPlanKey other_version = key;
  other_version.version = 1;
  CHECK(!(key == other_version));
  CHECK(key < other_version);
  CHECK(!(other_version < key));

  EventLayoutPlanKey other_event = key;
  other_event.event_id = 12;
  CHECK(!(key == other_event));
  CHECK(key < other_event);

  EventLayoutPlanKey other_provider = key;
  other_provider.provider_guid[15] ^= 0x01;  // 0x88 -> 0x89
  CHECK(!(key == other_provider));
  CHECK(key < other_provider);
  CHECK(!(other_provider < key));

  EventLayoutPlan with_key = plan11;
  with_key.event_id = 12;
  CHECK(!(layout_plan_key(with_key) == key));
  CHECK(key < layout_plan_key(with_key));
}

}  // namespace

int main() {
  test_fixture_plans_match_tdh_dump();
  test_live_v4_network_fixtures();
  test_live_consumed_no_record_events();
  test_classification_map();
  test_synthetic_v6_fixtures();
  test_synthetic_failure_fixtures();
  test_plan_missing_required_fields();
  test_truncated_network_payloads();
  test_plan_key_equality_and_ordering();
  return 0;
}
