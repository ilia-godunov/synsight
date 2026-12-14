// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <vector>

#include "synsight/connection.hpp"

namespace synsight::detail {

// External-destination classification (SS-7, design.md Decision 9): an
// ordered rule list of (prefix, force_in | force_out) over the documented
// default categories. The first matching caller rule decides; when no rule
// matches, the defaults apply.
//
// Default categories (internal by default; everything else — public unicast —
// is external):
//
//   IPv4: unspecified 0.0.0.0/8, loopback 127.0.0.0/8, link-local
//         169.254.0.0/16, limited broadcast 255.255.255.255/32, multicast
//         224.0.0.0/4, RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16).
//   IPv6: unspecified ::/128, loopback ::1/128, link-local fe80::/10,
//         multicast ff00::/8, ULA fc00::/7. IPv6 has no broadcast.
//
// An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is classified as its IPv4
// equivalent, including rule matching — rules must be written against the
// IPv4 form (design.md Decision 9).
class AddressClassifier {
 public:
  explicit AddressClassifier(std::vector<ClassificationRule> rules);

  // True when the address is in the external set.
  [[nodiscard]] bool is_external(const IpAddress& address) const;

 private:
  std::vector<ClassificationRule> rules_;
};

}  // namespace synsight::detail
