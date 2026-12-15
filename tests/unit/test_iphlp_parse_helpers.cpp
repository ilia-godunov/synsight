// SPDX-License-Identifier: Apache-2.0
// Task 1.3: the pure path/name and error-mapping helpers, unit-tested on
// Linux — UTF-16LE -> UTF-8 (BMP, surrogate pairs, malformed units -> U+FFFD),
// basename/short-name extraction ('\' primary, '/' tolerated), and the
// winerror.h -> completeness mark mapping (hard-coded constants, no Windows
// headers).
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "iphlp_parse.hpp"
#include "test_util.hpp"

namespace {

using synsight::Completeness;
using synsight::windows10::basename_of;
using synsight::windows10::utf16le_to_utf8;
using synsight::windows10::win32_error_to_completeness;

// --- Assertion helpers ---------------------------------------------------------

std::string bytes_to_string(std::initializer_list<std::uint8_t> bytes) {
  std::string out;
  for (const std::uint8_t byte : bytes) {
    out.push_back(static_cast<char>(byte));
  }
  return out;
}

// --- UTF-16LE -> UTF-8 ---------------------------------------------------------

void test_utf16le_ascii_and_bmp() {
  const std::vector<std::uint16_t> ascii{0x0041};  // "A"
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(ascii)) == "A");

  const std::vector<std::uint16_t> e_acute{0x00e9};  // U+00E9 é -> C3 A9
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(e_acute)) ==
        bytes_to_string({0xc3, 0xa9}));
}

void test_utf16le_astral_pair() {
  // U+1F600 (grinning face): surrogate pair D83D DE00 -> F0 9F 98 80.
  const std::vector<std::uint16_t> units{0xd83d, 0xde00};
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(units)) ==
        bytes_to_string({0xf0, 0x9f, 0x98, 0x80}));
}

void test_utf16le_malformed_units() {
  // A lone high surrogate not followed by a low one: U+FFFD for the high
  // surrogate, then the following unit is processed normally.
  const std::vector<std::uint16_t> high_then_ascii{0xd83d, 0x0041};
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(high_then_ascii)) ==
        bytes_to_string({0xef, 0xbf, 0xbd, 0x41}));

  // A lone low surrogate: U+FFFD.
  const std::vector<std::uint16_t> lone_low{0xde00};
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(lone_low)) ==
        bytes_to_string({0xef, 0xbf, 0xbd}));

  // A high surrogate at the end of the input: U+FFFD, one substitution.
  const std::vector<std::uint16_t> trailing_high{0x0041, 0xd83d};
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(trailing_high)) ==
        bytes_to_string({0x41, 0xef, 0xbf, 0xbd}));
}

void test_utf16le_empty() {
  const std::vector<std::uint16_t> empty;
  CHECK(utf16le_to_utf8(std::span<const std::uint16_t>(empty)).empty());
}

// --- basename ------------------------------------------------------------------

void test_basename_of() {
  CHECK(basename_of("C:\\Windows\\System32\\svchost.exe") == "svchost.exe");
  CHECK(basename_of("C:/Windows/System32/svchost.exe") == "svchost.exe");
  // The LAST occurrence of either separator wins.
  CHECK(basename_of("C:\\Windows\\System32/one\\two.exe") == "two.exe");
  CHECK(basename_of("svchost.exe") == "svchost.exe");
  CHECK(basename_of("C:\\Windows\\").empty());  // trailing separator
  CHECK(basename_of("").empty());
}

// --- Win32 error -> completeness -----------------------------------------------

void test_win32_error_to_completeness() {
  CHECK(win32_error_to_completeness(0) == Completeness::Complete);        // ERROR_SUCCESS
  CHECK(win32_error_to_completeness(5) == Completeness::AccessDenied);    // ERROR_ACCESS_DENIED
  // ERROR_INVALID_PARAMETER: the PID no longer exists (design.md Decision 2).
  CHECK(win32_error_to_completeness(87) == Completeness::ProcessExited);
  // Any other non-zero value: PartialMetadata (never a drop, SS-2).
  CHECK(win32_error_to_completeness(2) == Completeness::PartialMetadata);   // ERROR_FILE_NOT_FOUND
  CHECK(win32_error_to_completeness(0xffffffff) == Completeness::PartialMetadata);
}

}  // namespace

int main() {
  test_utf16le_ascii_and_bmp();
  test_utf16le_astral_pair();
  test_utf16le_malformed_units();
  test_utf16le_empty();
  test_basename_of();
  test_win32_error_to_completeness();
  return 0;
}
