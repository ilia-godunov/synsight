// SPDX-License-Identifier: Apache-2.0
#include "etw_payload_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "iphlp_parse.hpp"

namespace synsight::windows10 {

namespace {

constexpr std::size_t sid_header_size = 8;
constexpr std::size_t sid_authority_size = 6;
constexpr std::size_t sid_subauthority_size = 4;

std::uint8_t byte_at(std::span<const std::byte> payload, std::size_t offset) {
  return std::to_integer<std::uint8_t>(payload[offset]);
}

std::uint64_t read_le(std::span<const std::byte> payload, std::size_t offset,
                      std::size_t width) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < width; ++i) {
    value |= static_cast<std::uint64_t>(byte_at(payload, offset + i)) << (8 * i);
  }
  return value;
}

std::uint64_t read_be(std::span<const std::byte> payload, std::size_t offset,
                      std::size_t width) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < width; ++i) {
    value = (value << 8) | static_cast<std::uint64_t>(byte_at(payload, offset + i));
  }
  return value;
}

// NUL-terminated UTF-16LE with no length prefix; returns the cursor past the
// NUL code unit (read at an even offset from the field start).
std::optional<std::size_t> read_unicode_string(
    std::span<const std::byte> payload, std::size_t cursor, std::string& out) {
  std::vector<std::uint16_t> units;
  units.reserve((payload.size() - cursor) / 2);
  std::size_t scan = cursor;
  while (scan + 1 < payload.size()) {
    const std::uint16_t unit = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(byte_at(payload, scan)) |
        static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(byte_at(payload, scan + 1)) << 8));
    scan += 2;
    if (unit == 0) {
      out = utf16le_to_utf8(std::span<const std::uint16_t>(units));
      return scan;
    }
    units.push_back(unit);
  }
  return std::nullopt;
}

// NUL-terminated bytes with no length prefix; returns the cursor past the NUL.
std::optional<std::size_t> read_ansi_string(std::span<const std::byte> payload,
                                            std::size_t cursor, std::string& out) {
  std::size_t scan = cursor;
  while (scan < payload.size()) {
    if (byte_at(payload, scan) == 0) {
      out.assign(reinterpret_cast<const char*>(payload.data() + cursor),
                 scan - cursor);
      return scan + 1;
    }
    ++scan;
  }
  return std::nullopt;
}

// SID binary blob: revision (1) + sub-authority count (1) + authority (6,
// big-endian) + count x 4-byte little-endian sub-authorities.
std::optional<std::size_t> read_sid(std::span<const std::byte> payload,
                                    std::size_t cursor, std::string& out) {
  if (payload.size() - cursor < sid_header_size) {
    return std::nullopt;
  }
  const unsigned revision = byte_at(payload, cursor);
  const std::size_t subauthority_count = byte_at(payload, cursor + 1);
  const std::size_t total_size =
      sid_header_size + sid_subauthority_size * subauthority_count;
  if (payload.size() - cursor < total_size) {
    return std::nullopt;
  }
  std::uint64_t authority = 0;
  for (std::size_t i = 0; i < sid_authority_size; ++i) {
    authority = (authority << 8) | byte_at(payload, cursor + 2 + i);
  }
  std::string text = "S-" + std::to_string(revision) + "-" + std::to_string(authority);
  for (std::size_t i = 0; i < subauthority_count; ++i) {
    const std::size_t offset = cursor + sid_header_size + sid_subauthority_size * i;
    const std::uint64_t subauthority = read_le(payload, offset, sid_subauthority_size);
    text += "-" + std::to_string(subauthority);
  }
  out = std::move(text);
  return cursor + total_size;
}

// Binary: exactly fixed_length bytes when declared, else a u16-LE length
// prefix and that many bytes. Returns the cursor past the field.
std::optional<std::size_t> read_binary(std::span<const std::byte> payload,
                                       std::size_t cursor, std::uint32_t fixed_length,
                                       std::vector<std::uint8_t>& out) {
  std::size_t length = 0;
  std::size_t start = cursor;
  if (fixed_length > 0) {
    length = fixed_length;
    if (payload.size() - cursor < length) {
      return std::nullopt;
    }
  } else {
    if (payload.size() - cursor < 2) {
      return std::nullopt;
    }
    length = static_cast<std::size_t>(read_le(payload, cursor, 2));
    if (payload.size() - cursor - 2 < length) {
      return std::nullopt;
    }
    start = cursor + 2;
  }
  out.resize(length);
  for (std::size_t i = 0; i < length; ++i) {
    out[i] = byte_at(payload, start + i);
  }
  return start + length;
}

IpAddress make_ipv4_address(std::uint64_t value) {
  IpAddress address;
  address.family = AddressFamily::Ipv4;
  address.bytes[0] = static_cast<std::uint8_t>((value >> 24) & 0xff);
  address.bytes[1] = static_cast<std::uint8_t>((value >> 16) & 0xff);
  address.bytes[2] = static_cast<std::uint8_t>((value >> 8) & 0xff);
  address.bytes[3] = static_cast<std::uint8_t>(value & 0xff);
  return address;
}

IpAddress make_ipv6_address(const std::vector<std::uint8_t>& bytes) {
  IpAddress address;
  address.family = AddressFamily::Ipv6;
  for (std::size_t i = 0; i < address.bytes.size(); ++i) {
    address.bytes[i] = bytes[i];
  }
  return address;
}

// The address family comes from the EventId, never from payload length:
// TCPv4 10-18, TCPv6 26-32 and 34 (no 33 exists), UDPv4 42/43/49, UDPv6 58/59.
struct EventFamily {
  AddressFamily family;
  Protocol protocol;
};

std::optional<EventFamily> classify_family(std::uint16_t event_id) {
  if (event_id >= 10 && event_id <= 18) {
    return EventFamily{AddressFamily::Ipv4, Protocol::Tcp};
  }
  if ((event_id >= 26 && event_id <= 32) || event_id == 34) {
    return EventFamily{AddressFamily::Ipv6, Protocol::Tcp};
  }
  if (event_id == 42 || event_id == 43 || event_id == 49) {
    return EventFamily{AddressFamily::Ipv4, Protocol::Udp};
  }
  if (event_id == 58 || event_id == 59) {
    return EventFamily{AddressFamily::Ipv6, Protocol::Udp};
  }
  return std::nullopt;
}

// Decision 3's corrected map (Variant A, Decision 2: 12/28 is the client-side
// established signal, 15/31 accept-side only). 14, 15, 16, 17, 18, 30, 31, 32,
// 34 and 49 are consumed with no record (empty opcode); anything else is
// outside the map.
std::optional<NetworkTaskOpcode> opcode_for_event_id(std::uint16_t event_id) {
  switch (event_id) {
    case 10:
    case 26:
      return NetworkTaskOpcode::DataSent;
    case 11:
    case 27:
      return NetworkTaskOpcode::DataReceived;
    case 12:
    case 28:
      return NetworkTaskOpcode::ConnectionEstablished;
    case 13:
    case 29:
      return NetworkTaskOpcode::DisconnectIssued;
    case 42:
    case 58:
      return NetworkTaskOpcode::UdpDataSent;
    case 43:
    case 59:
      return NetworkTaskOpcode::UdpDataReceived;
    default:
      return std::nullopt;
  }
}

}  // namespace

std::optional<DecodedPayload> execute_event_layout_plan(
    const EventLayoutPlan& plan, std::span<const std::byte> payload) {
  DecodedPayload decoded;
  std::size_t cursor = 0;
  for (const PlanField& field : plan.fields) {
    DecodedValue value;
    switch (field.kind) {
      case WireKind::UInt8: {
        if (payload.size() - cursor < 1) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_le(payload, cursor, 1);
        cursor += 1;
        break;
      }
      case WireKind::UInt16: {
        if (payload.size() - cursor < 2) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_le(payload, cursor, 2);
        cursor += 2;
        break;
      }
      case WireKind::UInt32: {
        if (payload.size() - cursor < 4) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_le(payload, cursor, 4);
        cursor += 4;
        break;
      }
      case WireKind::UInt64: {
        if (payload.size() - cursor < 8) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_le(payload, cursor, 8);
        cursor += 8;
        break;
      }
      case WireKind::NetworkUInt16: {
        if (payload.size() - cursor < 2) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_be(payload, cursor, 2);
        cursor += 2;
        break;
      }
      case WireKind::NetworkUInt32: {
        if (payload.size() - cursor < 4) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_be(payload, cursor, 4);
        cursor += 4;
        break;
      }
      case WireKind::Pointer: {
        const std::size_t width = plan.is_64_bit ? 8 : 4;
        if (payload.size() - cursor < width) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::UInt;
        value.uint_value = read_le(payload, cursor, width);
        cursor += width;
        break;
      }
      case WireKind::UnicodeString: {
        const std::optional<std::size_t> next =
            read_unicode_string(payload, cursor, value.text);
        if (!next) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::Text;
        cursor = *next;
        break;
      }
      case WireKind::AnsiString: {
        const std::optional<std::size_t> next =
            read_ansi_string(payload, cursor, value.text);
        if (!next) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::Text;
        cursor = *next;
        break;
      }
      case WireKind::Sid: {
        const std::optional<std::size_t> next = read_sid(payload, cursor, value.text);
        if (!next) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::Text;
        cursor = *next;
        break;
      }
      case WireKind::Binary: {
        const std::optional<std::size_t> next =
            read_binary(payload, cursor, field.fixed_length, value.bytes);
        if (!next) {
          return std::nullopt;
        }
        value.kind = DecodedValueKind::Bytes;
        cursor = *next;
        break;
      }
      default:
        return std::nullopt;
    }
    decoded.fields[field.name] = std::move(value);
  }
  decoded.consumed_bytes = cursor;
  return decoded;
}

std::optional<NetworkEventClassification> classify_network_event(
    std::uint16_t event_id) {
  const std::optional<EventFamily> family = classify_family(event_id);
  if (!family) {
    return std::nullopt;
  }
  NetworkEventClassification classification{
      family->family, family->protocol, opcode_for_event_id(event_id)};
  return classification;
}

std::optional<NetworkTaskEvent> decode_network_event(
    const EventLayoutPlan& plan, std::span<const std::byte> payload,
    std::uint16_t event_id) {
  const std::optional<NetworkEventClassification> classification =
      classify_network_event(event_id);
  if (!classification || !classification->opcode) {
    return std::nullopt;
  }
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, payload);
  if (!decoded) {
    return std::nullopt;
  }
  const std::optional<std::uint64_t> pid_value = decoded->uint_field("PID");
  const std::optional<std::uint64_t> dport_value = decoded->uint_field("dport");
  const std::optional<std::uint64_t> sport_value = decoded->uint_field("sport");
  if (!pid_value || !dport_value || !sport_value || *dport_value > 0xffff ||
      *sport_value > 0xffff) {
    return std::nullopt;
  }

  NetworkTaskEvent event;
  event.opcode = *classification->opcode;
  event.protocol = classification->protocol;
  event.pid = static_cast<std::int32_t>(*pid_value);
  event.local.port = static_cast<std::uint16_t>(*sport_value);
  event.remote.port = static_cast<std::uint16_t>(*dport_value);

  if (classification->family == AddressFamily::Ipv4) {
    const std::optional<std::uint64_t> daddr_value = decoded->uint_field("daddr");
    const std::optional<std::uint64_t> saddr_value = decoded->uint_field("saddr");
    if (!daddr_value || !saddr_value) {
      return std::nullopt;
    }
    event.remote.address = make_ipv4_address(*daddr_value);
    event.local.address = make_ipv4_address(*saddr_value);
  } else {
    const std::optional<std::vector<std::uint8_t>> daddr_value =
        decoded->bytes_field("daddr");
    const std::optional<std::vector<std::uint8_t>> saddr_value =
        decoded->bytes_field("saddr");
    if (!daddr_value || !saddr_value || daddr_value->size() != 16 ||
        saddr_value->size() != 16) {
      return std::nullopt;
    }
    event.remote.address = make_ipv6_address(*daddr_value);
    event.local.address = make_ipv6_address(*saddr_value);
  }
  return event;
}

std::optional<ProcessEvent> decode_process_event(
    const EventLayoutPlan& plan, std::span<const std::byte> payload,
    std::uint32_t event_id) {
  if (event_id != 1 && event_id != 2) {
    return std::nullopt;
  }
  const std::optional<DecodedPayload> decoded =
      execute_event_layout_plan(plan, payload);
  if (!decoded) {
    return std::nullopt;
  }
  const std::optional<std::uint64_t> pid_value = decoded->uint_field("ProcessID");
  const std::optional<std::uint64_t> create_time_value =
      decoded->uint_field("CreateTime");
  const std::optional<std::string> image_name_value =
      decoded->text_field("ImageName");
  if (!pid_value || !create_time_value || !image_name_value) {
    return std::nullopt;
  }
  const std::optional<std::uint64_t> sequence_value =
      decoded->uint_field("ProcessSequenceNumber");
  // A present but mistyped PSN field is a malformed plan; an absent one is
  // unknown (0) per Decision 4.
  if (decoded->find("ProcessSequenceNumber") != nullptr && !sequence_value) {
    return std::nullopt;
  }

  ProcessEvent event;
  event.event_id = event_id;
  event.pid = static_cast<std::int32_t>(*pid_value);
  event.process_sequence_number = sequence_value.value_or(0);
  event.create_time_100ns = *create_time_value;
  event.image_name = *image_name_value;
  return event;
}

}  // namespace synsight::windows10
