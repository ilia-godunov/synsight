// SPDX-License-Identifier: Apache-2.0
#pragma once

// Platform-independent textual formatter for IpAddress (windows-v1 slice 4,
// design.md Decision 6). A pure header-only function: no OS header, no
// ws2_32/InetNtop, no <arpa/inet.h>. Its IPv6 output matches Linux inet_ntop
// byte-for-byte (RFC 5952 canonical form: lowercase hex, no leading zeros,
// longest run of zero words compressed to "::", leftmost tie-break, and the
// mixed IPv4-mapped / IPv4-compatible forms inet_ntop prints), so the CLI's
// Linux output is unchanged and the same formatter compiles under MSVC.
// Unit-tested on every host by tests/unit/test_cli_format_address.cpp.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "synsight/connection.hpp"

namespace synsight::cli {

namespace detail {

inline void append_hex_word(std::string& out, std::uint16_t value) {
  static constexpr char digits[] = "0123456789abcdef";
  if (value == 0) {
    out.push_back('0');
    return;
  }
  std::array<char, 4> buffer{};
  std::size_t count = 0;
  while (value != 0) {
    buffer[count++] = digits[value & 0x0fu];
    value = static_cast<std::uint16_t>(value >> 4);
  }
  while (count > 0) {
    --count;
    out.push_back(buffer[count]);
  }
}

}  // namespace detail

inline std::string format_address(const IpAddress& address) {
  if (address.family == AddressFamily::Ipv4) {
    std::string out;
    out += std::to_string(address.bytes[0]);
    out.push_back('.');
    out += std::to_string(address.bytes[1]);
    out.push_back('.');
    out += std::to_string(address.bytes[2]);
    out.push_back('.');
    out += std::to_string(address.bytes[3]);
    return out;
  }
  if (address.family != AddressFamily::Ipv6) {
    return "<invalid>";
  }

  std::array<std::uint16_t, 8> words{};
  for (std::size_t index = 0; index < words.size(); ++index) {
    words[index] = static_cast<std::uint16_t>(
        (static_cast<unsigned>(address.bytes[2 * index]) << 8) |
        static_cast<unsigned>(address.bytes[2 * index + 1]));
  }

  // Longest run of zero words; ties go to the leftmost run, and runs shorter
  // than two words are not compressed. The loop mirrors inet_ntop's so the
  // output stays byte-identical on Linux.
  int best_base = -1;
  int best_len = 0;
  int current_base = -1;
  int current_len = 0;
  for (std::size_t index = 0; index < words.size(); ++index) {
    if (words[index] == 0) {
      if (current_base == -1) {
        current_base = static_cast<int>(index);
        current_len = 1;
      } else {
        ++current_len;
      }
    } else if (current_base != -1) {
      if (best_base == -1 || current_len > best_len) {
        best_base = current_base;
        best_len = current_len;
      }
      current_base = -1;
    }
  }
  if (current_base != -1 && (best_base == -1 || current_len > best_len)) {
    best_base = current_base;
    best_len = current_len;
  }
  if (best_len < 2) {
    best_base = -1;
    best_len = 0;
  }

  std::string out;
  for (int index = 0; index < 8; ++index) {
    if (best_base != -1 && index >= best_base &&
        index < best_base + best_len) {
      if (index == best_base) {
        out.push_back(':');
      }
      continue;
    }
    if (index != 0) {
      out.push_back(':');
    }
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) forms:
    // inet_ntop prints the trailing four bytes dotted, and this reproduces
    // its exact trigger conditions.
    if (index == 6 && best_base == 0 &&
        (best_len == 6 || (best_len == 7 && words[7] != 0x0001) ||
         (best_len == 5 && words[5] == 0xffff))) {
      out += std::to_string(address.bytes[12]);
      out.push_back('.');
      out += std::to_string(address.bytes[13]);
      out.push_back('.');
      out += std::to_string(address.bytes[14]);
      out.push_back('.');
      out += std::to_string(address.bytes[15]);
      break;
    }
    detail::append_hex_word(out, words[static_cast<std::size_t>(index)]);
  }
  if (best_base != -1 && best_base + best_len == 8) {
    out.push_back(':');
  }
  return out;
}

}  // namespace synsight::cli
