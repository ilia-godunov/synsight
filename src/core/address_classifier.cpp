// SPDX-License-Identifier: Apache-2.0
#include "address_classifier.hpp"

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <utility>

namespace synsight::detail {

namespace {

// ::ffff:a.b.c.d -> the embedded IPv4 address (design.md Decision 9).
std::optional<IpAddress> mapped_ipv4(const IpAddress& address) {
  if (address.family != AddressFamily::Ipv6) {
    return std::nullopt;
  }
  const auto& bytes = address.bytes;
  for (std::size_t i = 0; i < 10; ++i) {
    if (bytes[i] != 0) {
      return std::nullopt;
    }
  }
  if (bytes[10] != 0xff || bytes[11] != 0xff) {
    return std::nullopt;
  }
  IpAddress v4;
  v4.family = AddressFamily::Ipv4;
  v4.bytes[0] = bytes[12];
  v4.bytes[1] = bytes[13];
  v4.bytes[2] = bytes[14];
  v4.bytes[3] = bytes[15];
  return v4;
}

constexpr std::size_t bits_per_byte = 8;

std::size_t max_prefix_len(AddressFamily family) {
  return family == AddressFamily::Ipv4 ? 32 : 128;
}

// Prefix match from the most significant bit; prefix_len 0 matches
// everything. Only the low bytes of Ipv4 addresses are meaningful (the rest
// is zero on both sides by the IpAddress contract).
bool prefix_matches(const IpAddress& address, const IpPrefix& prefix) {
  if (address.family != prefix.address.family) {
    return false;
  }
  const std::size_t len = std::min<std::size_t>(prefix.prefix_len, max_prefix_len(prefix.address.family));
  const std::size_t full_bytes = len / bits_per_byte;
  for (std::size_t i = 0; i < full_bytes; ++i) {
    if (address.bytes[i] != prefix.address.bytes[i]) {
      return false;
    }
  }
  const std::size_t remaining_bits = len % bits_per_byte;
  if (remaining_bits != 0) {
    const auto mask = static_cast<std::uint8_t>(0xffu << (bits_per_byte - remaining_bits));
    if ((address.bytes[full_bytes] & mask) != (prefix.address.bytes[full_bytes] & mask)) {
      return false;
    }
  }
  return true;
}

// The documented default categories (see the header comment): reserved ranges
// that are NOT external unless a caller rule forces them out.
const std::vector<IpPrefix>& default_internal_prefixes() {
  static const std::vector<IpPrefix> prefixes = [] {
    std::vector<IpPrefix> out;
    auto add = [&out](AddressFamily family, std::initializer_list<std::uint8_t> bytes,
                      std::uint8_t prefix_len) {
      IpPrefix prefix;
      prefix.address.family = family;
      std::size_t i = 0;
      for (const std::uint8_t byte : bytes) {
        if (i >= prefix.address.bytes.size()) {
          break;
        }
        prefix.address.bytes[i++] = byte;
      }
      prefix.prefix_len = prefix_len;
      out.push_back(prefix);
    };
    // IPv4.
    add(AddressFamily::Ipv4, {0, 0, 0, 0}, 8);            // unspecified
    add(AddressFamily::Ipv4, {127, 0, 0, 0}, 8);          // loopback
    add(AddressFamily::Ipv4, {169, 254, 0, 0}, 16);       // link-local
    add(AddressFamily::Ipv4, {224, 0, 0, 0}, 4);          // multicast
    add(AddressFamily::Ipv4, {255, 255, 255, 255}, 32);   // limited broadcast
    add(AddressFamily::Ipv4, {10, 0, 0, 0}, 8);           // RFC 1918
    add(AddressFamily::Ipv4, {172, 16, 0, 0}, 12);        // RFC 1918
    add(AddressFamily::Ipv4, {192, 168, 0, 0}, 16);       // RFC 1918
    // IPv6.
    add(AddressFamily::Ipv6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 128);  // unspecified
    add(AddressFamily::Ipv6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 128);  // loopback
    add(AddressFamily::Ipv6, {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 10);  // link-local
    add(AddressFamily::Ipv6, {0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 8);      // multicast
    add(AddressFamily::Ipv6, {0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 7);      // ULA
    return out;
  }();
  return prefixes;
}

}  // namespace

AddressClassifier::AddressClassifier(std::vector<ClassificationRule> rules)
    : rules_(std::move(rules)) {}

bool AddressClassifier::is_external(const IpAddress& address) const {
  // Normalise an IPv4-mapped IPv6 address to its IPv4 equivalent first, so
  // rules and defaults both see the IPv4 form (design.md Decision 9).
  IpAddress normalized = address;
  if (const std::optional<IpAddress> v4 = mapped_ipv4(address)) {
    normalized = *v4;
  }

  // Caller rules, in order; the first matching prefix decides.
  for (const ClassificationRule& rule : rules_) {
    if (prefix_matches(normalized, rule.prefix)) {
      return rule.force == ClassificationForce::ForceExternal;
    }
  }

  // Documented defaults: reserved categories are internal, public unicast is
  // external.
  for (const IpPrefix& prefix : default_internal_prefixes()) {
    if (prefix_matches(normalized, prefix)) {
      return false;
    }
  }
  return true;
}

}  // namespace synsight::detail
