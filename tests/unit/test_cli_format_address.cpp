// SPDX-License-Identifier: Apache-2.0
// windows-v1 slice 4 (design.md Decision 6): the platform-independent
// format_address formatter used by synsight-cli. Hard-coded expected strings
// (identical to Linux inet_ntop output) cover IPv4, IPv6 full form,
// leading-zero suppression, longest-run compression, all-zeroes, IPv4-mapped
// and byte-level edge cases. No POSIX headers: the test also runs on the
// Windows CI job.
#include <cstdint>

#include "cli/format_address.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::cli::format_address;
using synsight::IpAddress;
using test_util::ipv4;
using test_util::ipv4_mapped;
using test_util::ipv6;

void test_ipv4() {
  CHECK(format_address(ipv4(1, 2, 3, 4)) == "1.2.3.4");
  CHECK(format_address(ipv4(0, 0, 0, 0)) == "0.0.0.0");
  CHECK(format_address(ipv4(255, 255, 255, 255)) == "255.255.255.255");
  CHECK(format_address(ipv4(10, 0, 0, 1)) == "10.0.0.1");
  CHECK(format_address(ipv4(192, 168, 255, 254)) == "192.168.255.254");
}

void test_ipv4_ignores_trailing_bytes() {
  // An Ipv4 IpAddress lives in bytes[0..3]; bytes[4..15] are not part of it.
  IpAddress address = ipv4(127, 0, 0, 1);
  address.bytes[4] = 0xff;
  address.bytes[15] = 0xaa;
  CHECK(format_address(address) == "127.0.0.1");
}

void test_ipv6_full_form_and_leading_zeros() {
  CHECK(format_address(ipv6({0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02,
                             0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06})) ==
        "2001:db8:1:2:3:4:5:6");
  CHECK(format_address(ipv6({0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04,
                             0x00, 0x05, 0x00, 0x06, 0x00, 0x07, 0x00, 0xff})) ==
        "1:2:3:4:5:6:7:ff");
  // Lowercase hex, no leading zeros.
  CHECK(format_address(ipv6({0xab, 0xcd, 0x0e, 0xf0, 0x00, 0x01, 0x00, 0x02,
                             0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06})) ==
        "abcd:ef0:1:2:3:4:5:6");
  CHECK(format_address(ipv6({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})) ==
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
}

void test_ipv6_compression() {
  // All-zeroes.
  CHECK(format_address(ipv6({})) == "::");
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})) ==
        "::");
  // ::1 and 2001:db8::1.
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})) ==
        "::1");
  CHECK(format_address(ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0, 0, 1})) == "2001:db8::1");
  // Trailing run: 2001:db8:1:2:3:4::, 1::, fe80::.
  CHECK(format_address(ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0,
                             0, 0, 0})) == "2001:db8:1:2:3:4::");
  CHECK(format_address(ipv6({0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0})) == "1::");
  CHECK(format_address(ipv6({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                             0})) == "fe80::");
  // A single zero word is not compressed.
  CHECK(format_address(ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 2, 0, 3, 0,
                             4, 0, 5})) == "2001:db8:0:1:2:3:4:5");
  CHECK(format_address(ipv6({0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7})) ==
        "0:1:2:3:4:5:6:7");
  CHECK(format_address(ipv6({0x00, 0x01, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0,
                             0})) == "1:0:2:0:3:0:4:0");
}

void test_ipv6_longest_run_and_tie_break() {
  // The longer run wins: 1:0:0:1:0:0:0:1 -> 1:0:0:1::1.
  CHECK(format_address(ipv6({0x00, 0x01, 0, 0, 0, 0, 0x00, 0x01, 0, 0, 0, 0, 0,
                             0, 0x00, 0x01})) == "1:0:0:1::1");
  // Equal-length runs: the leftmost wins (1:0:0:0:1:0:0:0 -> 1::1:0:0:0).
  CHECK(format_address(ipv6({0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0, 0, 0,
                             0, 0, 0})) == "1::1:0:0:0");
  // Leftmost of two equal-length runs: 2001:db8:0:0:1:0:0:1.
  CHECK(format_address(ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x00, 0x01, 0,
                             0, 0, 0, 0x00, 0x01})) == "2001:db8::1:0:0:1");
}

void test_ipv4_mapped_and_byte_edges() {
  CHECK(format_address(ipv4_mapped(127, 0, 0, 1)) == "::ffff:127.0.0.1");
  CHECK(format_address(ipv4_mapped(0, 0, 0, 0)) == "::ffff:0.0.0.0");
  CHECK(format_address(ipv4_mapped(255, 255, 255, 255)) ==
        "::ffff:255.255.255.255");
  // bytes[10..11] == 0xff but bytes[0..9] not zero: not IPv4-mapped, so the
  // formatter stays in hex (as inet_ntop does).
  CHECK(format_address(ipv6({0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127,
                             0, 0, 1})) == "1::ffff:7f00:1");
  // Only one 0xff byte in bytes[10..11]: not mapped; literal IPv6 formatting.
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xff, 127, 0,
                             0, 1})) == "::ff:7f00:1");
  // inet_ntop's IPv4-compatible mixed form (::a.b.c.d when bytes[12..13] are
  // non-zero); the Linux CLI output stayed byte-identical to inet_ntop.
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4})) ==
        "::1.2.3.4");
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0,
                             1})) == "::127.0.0.1");
  // Trailing 16-bit word only: hex, not dotted.
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                             0x02})) == "::102");
  // Non-zero byte after a leading zero run does not trigger mapped form.
  CHECK(format_address(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0xff, 0xff, 127,
                             0, 0, 1})) == "::12:ffff:7f00:1");
  // Unknown family value is not a valid address.
  IpAddress invalid;
  invalid.family = static_cast<AddressFamily>(7);
  CHECK(format_address(invalid) == "<invalid>");
}

}  // namespace

int main() {
  test_ipv4();
  test_ipv4_ignores_trailing_bytes();
  test_ipv6_full_form_and_leading_zeros();
  test_ipv6_compression();
  test_ipv6_longest_run_and_tie_break();
  test_ipv4_mapped_and_byte_edges();
  return 0;
}
