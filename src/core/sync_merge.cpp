// SPDX-License-Identifier: Apache-2.0
#include "sync_merge.hpp"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "hash.hpp"

namespace synsight::detail {

namespace {

// get_if never throws, so the noexcept contract of event_timestamp holds by
// construction.
std::uint64_t event_timestamp_impl(const NetworkEvent& event) noexcept {
  if (const auto* attempt = std::get_if<TcpConnectAttempt>(&event)) {
    return attempt->ts_ns;
  }
  if (const auto* established = std::get_if<TcpEstablished>(&event)) {
    return established->ts_ns;
  }
  if (const auto* close = std::get_if<TcpClose>(&event)) {
    return close->ts_ns;
  }
  if (const auto* announced = std::get_if<UdpFlowAnnounced>(&event)) {
    return announced->ts_ns;
  }
  if (const auto* expired = std::get_if<UdpFlowExpired>(&event)) {
    return expired->ts_ns;
  }
  return 0;
}

// The merge key: instance identity (design.md Decision 5). Netns equivalence
// is not part of the hash/equality — it is non-transitive (ADR-0009's "match
// on the value that exists" rule), so it is applied as a fallback scan
// instead; in the PoC both fields are zero and the exact lookup always hits.
struct SyncKey {
  ProcessInstanceId instance;
  AddressFamily family{AddressFamily::Ipv4};
  Endpoint local;
  Endpoint remote;
  Protocol protocol{Protocol::Tcp};
  std::uint64_t netns_inode{0};
  std::uint64_t netns_cookie{0};

  bool operator==(const SyncKey& other) const {
    return instance == other.instance && family == other.family &&
           protocol == other.protocol && netns_inode == other.netns_inode &&
           netns_cookie == other.netns_cookie && local.port == other.local.port &&
           local.address.family == other.local.address.family &&
           local.address.bytes == other.local.address.bytes &&
           remote.port == other.remote.port &&
           remote.address.family == other.remote.address.family &&
           remote.address.bytes == other.remote.address.bytes;
  }
};

struct SyncKeyHash {
  std::size_t operator()(const SyncKey& key) const noexcept;
};

SyncKey key_of(const ConnectionInfo& connection) {
  SyncKey key;
  key.instance = connection.process.instance;
  key.family = connection.local.address.family;
  key.local = connection.local;
  key.remote = connection.remote;
  key.protocol = connection.protocol;
  key.netns_inode = connection.netns_inode;
  key.netns_cookie = connection.netns_cookie;
  return key;
}

bool endpoints_equal(const Endpoint& lhs, const Endpoint& rhs) {
  return lhs.port == rhs.port && lhs.address.family == rhs.address.family &&
         lhs.address.bytes == rhs.address.bytes;
}

// Identity equality without the netns fields.
bool identity_equal_except_netns(const SyncKey& lhs, const SyncKey& rhs) {
  return lhs.instance == rhs.instance && lhs.family == rhs.family &&
         lhs.protocol == rhs.protocol && endpoints_equal(lhs.local, rhs.local) &&
         endpoints_equal(lhs.remote, rhs.remote);
}

// ADR-0009 equivalence rule: match on the pair; where only one side has a
// value, match on the value that exists — a zero field never causes a
// mismatch.
bool netns_equivalent(const SyncKey& lhs, const SyncKey& rhs) {
  const bool inode_agrees =
      lhs.netns_inode == 0 || rhs.netns_inode == 0 || lhs.netns_inode == rhs.netns_inode;
  const bool cookie_agrees =
      lhs.netns_cookie == 0 || rhs.netns_cookie == 0 || lhs.netns_cookie == rhs.netns_cookie;
  return inode_agrees && cookie_agrees;
}

using TcpIndex = std::unordered_map<SyncKey, TcpState, SyncKeyHash>;
using UdpIndex = std::unordered_set<SyncKey, SyncKeyHash>;

const TcpState* find_tcp_state(const TcpIndex& index, const ConnectionInfo& connection) {
  const SyncKey key = key_of(connection);
  auto it = index.find(key);
  if (it != index.end()) {
    return &it->second;
  }
  // ADR-0009 equivalence fallback (unreachable in the PoC, where both netns
  // fields are zero).
  for (const auto& [candidate, state] : index) {
    if (netns_equivalent(key, candidate) && identity_equal_except_netns(key, candidate)) {
      return &state;
    }
  }
  return nullptr;
}

bool find_udp_flow(const UdpIndex& index, const ConnectionInfo& connection) {
  const SyncKey key = key_of(connection);
  if (index.contains(key)) {
    return true;
  }
  for (const SyncKey& candidate : index) {
    if (netns_equivalent(key, candidate) && identity_equal_except_netns(key, candidate)) {
      return true;
    }
  }
  return false;
}

bool suppressed_by_snapshot(const TcpConnectAttempt& item, const TcpIndex& tcp_index,
                            const UdpIndex&) {
  // Suppressed when the tuple is in the snapshot in any state (Decision 5).
  return find_tcp_state(tcp_index, item.connection) != nullptr;
}

bool suppressed_by_snapshot(const TcpEstablished& item, const TcpIndex& tcp_index,
                            const UdpIndex&) {
  // Suppressed only when the snapshot shows it established (Decision 5).
  const TcpState* state = find_tcp_state(tcp_index, item.connection);
  return state != nullptr && *state == TcpState::Established;
}

bool suppressed_by_snapshot(const TcpClose&, const TcpIndex&, const UdpIndex&) {
  return false;  // always delivered (the snapshot cannot show closed)
}

bool suppressed_by_snapshot(const UdpFlowAnnounced& item, const TcpIndex&,
                            const UdpIndex& udp_index) {
  return find_udp_flow(udp_index, item.connection);
}

bool suppressed_by_snapshot(const UdpFlowExpired&, const TcpIndex&, const UdpIndex&) {
  return false;  // always delivered
}

}  // namespace

class SyncIndex::Impl {
 public:
  explicit Impl(const Snapshot& snapshot) {
    for (const ConnectionInfo& record : snapshot) {
      if (record.protocol == Protocol::Tcp) {
        tcp_index_[key_of(record)] = record.tcp_state;
      } else {
        udp_index_.insert(key_of(record));
      }
    }
  }

  bool is_suppressed(const NetworkEvent& event) const {
    return std::visit(
        [&](const auto& item) { return suppressed_by_snapshot(item, tcp_index_, udp_index_); },
        event);
  }

 private:
  TcpIndex tcp_index_;
  UdpIndex udp_index_;
};

SyncIndex::SyncIndex(const Snapshot& snapshot) : impl_(std::make_unique<Impl>(snapshot)) {}

SyncIndex::~SyncIndex() = default;

bool SyncIndex::is_suppressed(const NetworkEvent& event) const {
  return impl_->is_suppressed(event);
}

std::size_t SyncKeyHash::operator()(const SyncKey& key) const noexcept {
  std::size_t seed = 1469598103934665603ull;
  seed = fnv1a_bytes(seed, &key.instance.pid, sizeof(key.instance.pid));
  seed = fnv1a_bytes(seed, &key.instance.start_time_ns, sizeof(key.instance.start_time_ns));
  seed = fnv1a_bytes(seed, &key.family, sizeof(key.family));
  seed = fnv1a_bytes(seed, key.local.address.bytes.data(), key.local.address.bytes.size());
  seed = fnv1a_bytes(seed, &key.local.port, sizeof(key.local.port));
  seed = fnv1a_bytes(seed, key.remote.address.bytes.data(), key.remote.address.bytes.size());
  seed = fnv1a_bytes(seed, &key.remote.port, sizeof(key.remote.port));
  seed = fnv1a_bytes(seed, &key.protocol, sizeof(key.protocol));
  seed = fnv1a_bytes(seed, &key.netns_inode, sizeof(key.netns_inode));
  seed = fnv1a_bytes(seed, &key.netns_cookie, sizeof(key.netns_cookie));
  return seed;
}

std::uint64_t event_timestamp(const NetworkEvent& event) noexcept {
  return event_timestamp_impl(event);
}

std::vector<NetworkEvent> merge_staged(std::vector<NetworkEvent> staged, const SyncIndex& index) {
  std::vector<NetworkEvent> survivors;
  survivors.reserve(staged.size());
  for (NetworkEvent& event : staged) {
    if (!index.is_suppressed(event)) {
      survivors.push_back(std::move(event));
    }
  }
  std::stable_sort(survivors.begin(), survivors.end(),
                   [](const NetworkEvent& lhs, const NetworkEvent& rhs) {
                     return event_timestamp(lhs) < event_timestamp(rhs);
                   });
  return survivors;
}

}  // namespace synsight::detail
