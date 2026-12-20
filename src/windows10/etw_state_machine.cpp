// SPDX-License-Identifier: Apache-2.0
#include "etw_state_machine.hpp"

#include <utility>

namespace synsight::windows10 {

namespace {

bool same_address(const IpAddress& lhs, const IpAddress& rhs) {
  return lhs.family == rhs.family && lhs.bytes == rhs.bytes;
}

bool same_endpoint(const Endpoint& lhs, const Endpoint& rhs) {
  return lhs.port == rhs.port && same_address(lhs.address, rhs.address);
}

ConnectionKey make_key(const NetworkTaskEvent& event) {
  return ConnectionKey{event.local, event.remote, event.pid};
}

ConnectionInfo make_connection(const NetworkTaskEvent& event, Protocol protocol,
                               TcpState tcp_state,
                               const ProcessAttribution& attribution) {
  ConnectionInfo info;
  info.local = event.local;
  info.remote = event.remote;
  info.protocol = protocol;
  info.tcp_state = tcp_state;
  info.process = attribution.process;
  info.completeness = attribution.completeness;
  return info;
}

// Eviction priority: lower number is evicted first (Decision 3). Two tiers
// only: closed entries first, then active entries (a failed connect emits no
// opcode 12, so it never creates an entry).
int eviction_priority(bool closed) {
  return closed ? 0 : 1;
}

}  // namespace

ProcessAttribution unattributed_attribution() {
  ProcessAttribution result;
  result.process.instance.pid = 0;
  result.process.instance.start_time_ns = 0;
  result.process.exe_path.clear();
  result.process.short_name.clear();
  result.completeness = Completeness::ProcessExited;
  result.resolved = false;
  return result;
}

bool ConnectionKeyLess::operator()(const ConnectionKey& lhs,
                                   const ConnectionKey& rhs) const {
  if (lhs.pid != rhs.pid) {
    return lhs.pid < rhs.pid;
  }
  if (lhs.local.address.family != rhs.local.address.family) {
    return lhs.local.address.family < rhs.local.address.family;
  }
  if (lhs.local.address.bytes != rhs.local.address.bytes) {
    return lhs.local.address.bytes < rhs.local.address.bytes;
  }
  if (lhs.local.port != rhs.local.port) {
    return lhs.local.port < rhs.local.port;
  }
  if (lhs.remote.address.family != rhs.remote.address.family) {
    return lhs.remote.address.family < rhs.remote.address.family;
  }
  if (lhs.remote.address.bytes != rhs.remote.address.bytes) {
    return lhs.remote.address.bytes < rhs.remote.address.bytes;
  }
  return lhs.remote.port < rhs.remote.port;
}

void ConnectionStateMachine::handle(
    const NetworkTaskEvent& event, std::uint64_t qpc, std::uint64_t ts_ns,
    const ProcessAttribution& attribution,
    std::vector<synsight::detail::BackendRecord>& out) {
  switch (event.opcode) {
    case NetworkTaskOpcode::ConnectionEstablished: {
      // Manifest opcode 12 "Connection attempted" is the client-side
      // established signal under Variant A (design.md Decision 2): it fires
      // after the 3-way handshake completes and opens the lifecycle.
      const ConnectionKey key = make_key(event);
      auto found = entries_.find(key);
      if (found == entries_.end()) {
        evict_one_for_capacity();
        Entry entry;
        entry.established_reported = true;
        entry.closed = false;
        entry.established_qpc = qpc;
        entry.ordering_qpc = qpc;
        entry.attribution = attribution;
        entries_.emplace(key, std::move(entry));
      } else {
        Entry& entry = found->second;
        if (entry.established_reported) {
          return;  // repeated establishment in the same lifecycle: swallowed
        }
        // Close reset established_reported: a fresh connection after the old
        // one closed re-reports Established and refreshes the entry.
        entry.established_reported = true;
        entry.closed = false;
        entry.established_qpc = qpc;
        entry.ordering_qpc = qpc;
        entry.attribution = attribution;
      }

      detail::TcpTransition transition;
      transition.kind = detail::TcpTransitionKind::Established;
      transition.ts_ns = ts_ns;
      transition.connection =
          make_connection(event, Protocol::Tcp, TcpState::Established, attribution);
      out.push_back(detail::BackendRecord{std::move(transition)});
      break;
    }
    case NetworkTaskOpcode::DisconnectIssued: {
      // Close is always reported, even after a prior close (no dedup flag).
      // The entry is marked closed (resetting established_reported so a later
      // 12 on the tuple re-reports Established) but retained, so duplicate
      // closes still find it; an untracked tuple is still emitted (Decision
      // 4's never-drop fallback supplies its attribution).
      auto found = entries_.find(make_key(event));
      if (found != entries_.end()) {
        found->second.closed = true;
        found->second.established_reported = false;
        found->second.ordering_qpc = qpc;
      }

      detail::TcpTransition transition;
      transition.kind = detail::TcpTransitionKind::Close;
      transition.ts_ns = ts_ns;
      transition.connection =
          make_connection(event, Protocol::Tcp, TcpState::Closed, attribution);
      out.push_back(detail::BackendRecord{std::move(transition)});
      break;
    }
    case NetworkTaskOpcode::UdpDataSent: {
      // One record per datagram; the core aggregates flows (udp-flows).
      detail::UdpDatagram datagram;
      datagram.ts_ns = ts_ns;
      datagram.connection =
          make_connection(event, Protocol::Udp, TcpState::Unknown, attribution);
      out.push_back(detail::BackendRecord{std::move(datagram)});
      break;
    }
    case NetworkTaskOpcode::DataSent:
    case NetworkTaskOpcode::DataReceived:
    case NetworkTaskOpcode::UdpDataReceived:
    case NetworkTaskOpcode::Unknown:
      // Consumed: no lifecycle transition and no record.
      break;
  }
}

std::optional<ProcessAttribution> ConnectionStateMachine::established_attribution_for(
    const Endpoint& local, const Endpoint& remote) const {
  const Entry* best = nullptr;
  for (const auto& [key, entry] : entries_) {
    if (!same_endpoint(key.local, local) || !same_endpoint(key.remote, remote)) {
      continue;
    }
    if (best == nullptr || entry.established_qpc >= best->established_qpc) {
      best = &entry;
    }
  }
  if (best == nullptr) {
    return std::nullopt;
  }
  return best->attribution;
}

void ConnectionStateMachine::flush() {
  entries_.clear();
}

void ConnectionStateMachine::evict_one_for_capacity() {
  if (entries_.size() < capacity) {
    return;
  }

  Table::iterator victim = entries_.end();
  int victim_priority = 0;
  std::uint64_t victim_ordering = 0;
  for (Table::iterator it = entries_.begin(); it != entries_.end(); ++it) {
    const Entry& entry = it->second;
    const int priority = eviction_priority(entry.closed);
    if (victim == entries_.end() || priority < victim_priority ||
        (priority == victim_priority && entry.ordering_qpc < victim_ordering)) {
      victim = it;
      victim_priority = priority;
      victim_ordering = entry.ordering_qpc;
    }
  }
  if (victim == entries_.end()) {
    return;
  }

  if (victim_priority == 0) {
    ++counters_.evicted_closed;
  } else {
    ++counters_.evicted_active;
  }
  entries_.erase(victim);
}

}  // namespace synsight::windows10
