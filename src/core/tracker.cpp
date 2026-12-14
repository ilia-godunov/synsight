// SPDX-License-Identifier: Apache-2.0
#include "tracker.hpp"

#include <algorithm>
#include <utility>

#include "hash.hpp"

namespace synsight::detail {

namespace {

constexpr std::uint64_t nanos_per_milli = 1'000'000u;

}  // namespace

std::size_t FlowKeyHash::operator()(const FlowKey& key) const noexcept {
  std::size_t seed = 1469598103934665603ull;
  seed = fnv1a_bytes(seed, &key.instance.pid, sizeof(key.instance.pid));
  seed = fnv1a_bytes(seed, &key.instance.start_time_ns, sizeof(key.instance.start_time_ns));
  seed = fnv1a_bytes(seed, &key.family, sizeof(key.family));
  seed = fnv1a_bytes(seed, key.local.address.bytes.data(), key.local.address.bytes.size());
  seed = fnv1a_bytes(seed, &key.local.port, sizeof(key.local.port));
  seed = fnv1a_bytes(seed, key.remote.address.bytes.data(), key.remote.address.bytes.size());
  seed = fnv1a_bytes(seed, &key.remote.port, sizeof(key.remote.port));
  return seed;
}

Tracker::Tracker(std::chrono::milliseconds udp_idle_timeout)
    : udp_idle_timeout_(udp_idle_timeout) {}

FlowKey Tracker::key_of(const ConnectionInfo& connection) {
  FlowKey key;
  key.instance = connection.process.instance;
  key.family = connection.local.address.family;
  key.local = connection.local;
  key.remote = connection.remote;
  return key;
}

std::optional<NetworkEvent> Tracker::on_record(const BackendRecord& record) {
  std::lock_guard<std::mutex> lock(mutex_);
  // The per-kind handlers run under the lock; they must not be called from
  // anywhere else.
  if (const auto* transition = std::get_if<TcpTransition>(&record)) {
    return on_tcp_transition(*transition);
  }
  return on_udp_datagram(std::get<UdpDatagram>(record));
}

std::optional<NetworkEvent> Tracker::on_tcp_transition(const TcpTransition& transition) {
  const FlowKey key = key_of(transition.connection);
  switch (transition.kind) {
    case TcpTransitionKind::Attempt: {
      auto [it, inserted] = tcp_connections_.try_emplace(key, TcpLifecycle::AttemptSent);
      if (!inserted) {
        return std::nullopt;  // already tracked — not a new lifecycle
      }
      TcpConnectAttempt event;
      event.ts_ns = transition.ts_ns;
      event.connection = transition.connection;
      return event;
    }
    case TcpTransitionKind::Established: {
      auto it = tcp_connections_.find(key);
      if (it != tcp_connections_.end() && it->second == TcpLifecycle::Established) {
        return std::nullopt;  // repeated established transition
      }
      if (it == tcp_connections_.end()) {
        tcp_connections_.emplace(key, TcpLifecycle::Established);
      } else {
        it->second = TcpLifecycle::Established;
      }
      TcpEstablished event;
      event.ts_ns = transition.ts_ns;
      event.connection = transition.connection;
      return event;
    }
    case TcpTransitionKind::Close: {
      // A close is always an event; the snapshot can never show one
      // (design.md Decision 5), and the tracked lifecycle ends here.
      tcp_connections_.erase(key);
      TcpClose event;
      event.ts_ns = transition.ts_ns;
      event.connection = transition.connection;
      return event;
    }
  }
  return std::nullopt;
}

std::optional<NetworkEvent> Tracker::on_udp_datagram(const UdpDatagram& datagram) {
  const FlowKey key = key_of(datagram.connection);
  const std::uint64_t deadline =
      datagram.ts_ns + static_cast<std::uint64_t>(udp_idle_timeout_.count()) * nanos_per_milli;

  auto it = udp_flows_.find(key);
  if (it != udp_flows_.end()) {
    // Silent refresh (SS-4): no event, the deadline moves.
    it->second.last_seen_ns = datagram.ts_ns;
    it->second.deadline_ns = deadline;
    heap_.push_back(HeapEntry{deadline, datagram.ts_ns, key});
    std::push_heap(heap_.begin(), heap_.end(), HeapEntryGreater{});
    return std::nullopt;
  }

  FlowEntry entry;
  entry.connection = datagram.connection;
  entry.last_seen_ns = datagram.ts_ns;
  entry.deadline_ns = deadline;
  udp_flows_.emplace(key, std::move(entry));
  heap_.push_back(HeapEntry{deadline, datagram.ts_ns, key});
  std::push_heap(heap_.begin(), heap_.end(), HeapEntryGreater{});

  UdpFlowAnnounced event;
  event.ts_ns = datagram.ts_ns;
  event.connection = datagram.connection;
  return event;
}

void Tracker::clean_stale_heap_entries() {
  for (;;) {
    if (heap_.empty()) {
      return;
    }
    const HeapEntry& top = heap_.front();
    auto it = udp_flows_.find(top.key);
    if (it != udp_flows_.end() && it->second.last_seen_ns == top.last_seen_ns) {
      return;  // the top entry is current
    }
    std::pop_heap(heap_.begin(), heap_.end(), HeapEntryGreater{});
    heap_.pop_back();
  }
}

std::vector<ExpiredFlow> Tracker::pop_expired(std::uint64_t now_ns) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<ExpiredFlow> expired;
  clean_stale_heap_entries();
  while (!heap_.empty() && heap_.front().deadline_ns <= now_ns) {
    const HeapEntry top = heap_.front();
    std::pop_heap(heap_.begin(), heap_.end(), HeapEntryGreater{});
    heap_.pop_back();
    auto it = udp_flows_.find(top.key);
    if (it == udp_flows_.end() || it->second.last_seen_ns != top.last_seen_ns) {
      continue;  // stale refresh entry; the current one stays on the heap
    }
    ExpiredFlow flow;
    flow.key = top.key;
    flow.deadline_ns = it->second.deadline_ns;
    flow.connection = std::move(it->second.connection);
    udp_flows_.erase(it);
    expired.push_back(std::move(flow));
  }
  return expired;
}

std::uint64_t Tracker::min_deadline_ns() {
  std::lock_guard<std::mutex> lock(mutex_);
  clean_stale_heap_entries();
  if (heap_.empty()) {
    return no_deadline;
  }
  return heap_.front().deadline_ns;
}

std::size_t Tracker::udp_flow_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return udp_flows_.size();
}

std::size_t Tracker::tcp_connection_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return tcp_connections_.size();
}

}  // namespace synsight::detail
