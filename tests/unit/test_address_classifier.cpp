// SPDX-License-Identifier: Apache-2.0
// Task 2.4: ordered (prefix, force_in | force_out) classification over the
// documented default categories; IPv4-mapped IPv6 classified as IPv4
// (SS-7, design.md Decision 9).
#include <vector>

#include "address_classifier.hpp"
#include "test_util.hpp"

namespace {

using synsight::ClassificationForce;
using synsight::ClassificationRule;
using synsight::IpAddress;
using synsight::IpPrefix;
using synsight::detail::AddressClassifier;
using test_util::ipv4;
using test_util::ipv4_mapped;
using test_util::ipv6;

ClassificationRule rule(const IpAddress& address, std::uint8_t prefix_len,
                        ClassificationForce force) {
  ClassificationRule result;
  result.prefix.address = address;
  result.prefix.prefix_len = prefix_len;
  result.force = force;
  return result;
}

void test_default_categories() {
  const AddressClassifier classifier({});

  // IPv4 reserved categories are NOT external by default (SS-7).
  CHECK(!classifier.is_external(ipv4(0, 0, 0, 0)));           // unspecified
  CHECK(!classifier.is_external(ipv4(0, 255, 255, 255)));     // 0.0.0.0/8
  CHECK(!classifier.is_external(ipv4(127, 0, 0, 1)));         // loopback
  CHECK(!classifier.is_external(ipv4(127, 255, 255, 254)));   // loopback /8
  CHECK(!classifier.is_external(ipv4(169, 254, 10, 10)));     // link-local
  CHECK(!classifier.is_external(ipv4(255, 255, 255, 255)));   // limited broadcast
  CHECK(!classifier.is_external(ipv4(224, 0, 0, 251)));       // multicast (mDNS)
  CHECK(!classifier.is_external(ipv4(239, 255, 255, 255)));   // multicast /4 top
  CHECK(!classifier.is_external(ipv4(10, 1, 2, 3)));          // RFC 1918
  CHECK(!classifier.is_external(ipv4(172, 16, 0, 1)));        // RFC 1918
  CHECK(!classifier.is_external(ipv4(172, 31, 255, 255)));    // RFC 1918 /12 top
  CHECK(!classifier.is_external(ipv4(192, 168, 0, 1)));       // RFC 1918

  // Public unicast IS external by default, including just outside the
  // reserved ranges.
  CHECK(classifier.is_external(ipv4(8, 8, 8, 8)));
  CHECK(classifier.is_external(ipv4(1, 1, 1, 1)));
  CHECK(classifier.is_external(ipv4(172, 32, 0, 1)));   // outside 172.16/12
  CHECK(classifier.is_external(ipv4(11, 0, 0, 1)));     // outside 10/8
  CHECK(classifier.is_external(ipv4(192, 169, 0, 1)));  // outside 192.168/16

  // IPv6 reserved categories are NOT external by default (SS-7).
  CHECK(!classifier.is_external(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})));       // unspecified
  CHECK(!classifier.is_external(ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));       // loopback
  CHECK(!classifier.is_external(ipv6({0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // link-local
  CHECK(!classifier.is_external(ipv6({0xfe, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));     // fe80::/10 top
  CHECK(!classifier.is_external(ipv6({0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // multicast
  CHECK(!classifier.is_external(ipv6({0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));     // ULA
  CHECK(!classifier.is_external(ipv6({0xfd, 0x12, 0x34, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // ULA

  // IPv6 public unicast IS external, including just outside the reserved
  // ranges.
  CHECK(classifier.is_external(ipv6({0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88})));
  CHECK(classifier.is_external(ipv6({0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // outside ULA fc00::/7
}

void test_ipv4_mapped_classified_as_ipv4() {
  const AddressClassifier classifier({});

  // ::ffff:a.b.c.d is classified as its IPv4 equivalent (Decision 9).
  CHECK(!classifier.is_external(ipv4_mapped(127, 0, 0, 1)));        // loopback
  CHECK(!classifier.is_external(ipv4_mapped(10, 0, 0, 1)));         // RFC 1918
  CHECK(!classifier.is_external(ipv4_mapped(169, 254, 1, 1)));      // link-local
  CHECK(!classifier.is_external(ipv4_mapped(224, 0, 0, 1)));        // multicast
  CHECK(classifier.is_external(ipv4_mapped(8, 8, 8, 8)));           // public
  CHECK(classifier.is_external(ipv4_mapped(172, 32, 0, 1)));        // outside RFC 1918

  // A forced rule written against the IPv4 form applies to the mapped form.
  std::vector<ClassificationRule> rules;
  rules.push_back(rule(ipv4(8, 8, 8, 8), 32, ClassificationForce::ForceInternal));
  const AddressClassifier forced(std::move(rules));
  CHECK(!forced.is_external(ipv4_mapped(8, 8, 8, 8)));
  CHECK(forced.is_external(ipv4_mapped(8, 8, 4, 4)));
}

void test_force_in_and_force_out() {
  std::vector<ClassificationRule> rules;
  // force_out: a reserved range becomes external regardless of the default.
  rules.push_back(rule(ipv4(10, 0, 0, 0), 8, ClassificationForce::ForceExternal));
  // force_in: a public destination becomes internal regardless of the default.
  rules.push_back(rule(ipv4(1, 1, 1, 1), 32, ClassificationForce::ForceInternal));
  // IPv6 force_out over the ULA default.
  rules.push_back(rule(ipv6({0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}), 7,
                       ClassificationForce::ForceExternal));
  const AddressClassifier classifier(std::move(rules));

  CHECK(classifier.is_external(ipv4(10, 9, 9, 9)));          // forced out
  CHECK(classifier.is_external(ipv4(10, 255, 255, 255)));    // forced out, /8 top
  CHECK(classifier.is_external(ipv4(11, 0, 0, 1)));          // untouched: public → external
  CHECK(!classifier.is_external(ipv4(1, 1, 1, 1)));          // forced in
  CHECK(classifier.is_external(ipv4(1, 1, 1, 2)));           // outside the forced /32
  CHECK(classifier.is_external(ipv6({0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // forced out
  CHECK(classifier.is_external(ipv6({0xfd, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})));  // forced out, /7 top
}

void test_first_matching_rule_wins() {
  // Overlapping rules: the first match decides (design.md Decision 9).
  std::vector<ClassificationRule> rules;
  rules.push_back(rule(ipv4(10, 0, 0, 0), 8, ClassificationForce::ForceExternal));
  rules.push_back(rule(ipv4(10, 0, 0, 0), 8, ClassificationForce::ForceInternal));
  const AddressClassifier classifier(std::move(rules));
  CHECK(classifier.is_external(ipv4(10, 0, 0, 1)));  // first rule wins

  // A match-all rule first forces everything internal, including public.
  std::vector<ClassificationRule> all_internal;
  all_internal.push_back(rule(ipv4(0, 0, 0, 0), 0, ClassificationForce::ForceInternal));
  const AddressClassifier everything_internal(std::move(all_internal));
  CHECK(!everything_internal.is_external(ipv4(8, 8, 8, 8)));
  CHECK(!everything_internal.is_external(ipv4(203, 0, 113, 7)));
}

}  // namespace

int main() {
  test_default_categories();
  test_ipv4_mapped_classified_as_ipv4();
  test_force_in_and_force_out();
  test_first_matching_rule_wins();
  return 0;
}
