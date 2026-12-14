// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include "platform_backend.hpp"
#include "synsight/connection.hpp"
#include "synsight/network_event.hpp"

namespace synsight::detail {

// Flow identity: process instance plus the four-tuple (design.md Decision 8,
// ADR-0008). The ProcessInstanceId is what makes PID reuse harmless — a
// reused PID with a different start time is a different key and therefore a
// new flow (SS-5).
struct FlowKey {
  ProcessInstanceId instance;
  AddressFamily family{AddressFamily::Ipv4};
  Endpoint local;
  Endpoint remote;

  bool operator==(const FlowKey& other) const {
    return instance == other.instance && family == other.family &&
           local.port == other.local.port &&
           local.address.family == other.local.address.family &&
           local.address.bytes == other.local.address.bytes &&
           remote.port == other.remote.port &&
           remote.address.family == other.remote.address.family &&
           remote.address.bytes == other.remote.address.bytes;
  }
};

struct FlowKeyHash {
  std::size_t operator()(const FlowKey& key) const noexcept;
};

// A flow the timer thread may now expire: the deadline (last activity plus
// the idle timeout, BOOTTIME) and the connection announced for it.
struct ExpiredFlow {
  FlowKey key;
  std::uint64_t deadline_ns{0};
  ConnectionInfo connection;
};

// The core tracker (design.md Decision 8): the TCP lifecycle table and the
// UDP flow table. It consumes backend records and projects them onto the
// public NetworkEvent family:
//
// - TCP: attempt / established / close, in the order the state machine
//   allows; a repeated established transition is silently dropped.
// - UDP: a flow is announced on first activity and refreshed silently while
//   active; expiry is scheduled on a min-heap of BOOTTIME deadlines that the
//   UDP expiry timer thread drains (ADR-0008).
//
// Thread-safety: the collector and the timer thread touch the tracker
// concurrently; every public method takes the internal mutex. The tracker
// never calls user code.
class Tracker {
 public:
  explicit Tracker(std::chrono::milliseconds udp_idle_timeout);

  // Consumes one backend record. Returns the event to deliver, if any; the
  // caller decides where it is routed (sync staging or the bounded queue).
  std::optional<NetworkEvent> on_record(const BackendRecord& record);

  // Timer support: removes every flow whose deadline is not after now_ns.
  // The returned entries carry the deadline, so the expiry event is
  // timestamped at the deadline, not at the observation (ADR-0008).
  std::vector<ExpiredFlow> pop_expired(std::uint64_t now_ns);

  // The earliest BOOTTIME deadline, or no_deadline when no flow is pending.
  // The timer thread sleeps until this instant (or a wake-up).
  std::uint64_t min_deadline_ns();

  // Table sizes (tests).
  [[nodiscard]] std::size_t udp_flow_count() const;
  [[nodiscard]] std::size_t tcp_connection_count() const;

  static constexpr std::uint64_t no_deadline = ~std::uint64_t{0};

 private:
  enum class TcpLifecycle : std::uint8_t {
    AttemptSent,
    Established,
  };

  struct FlowEntry {
    ConnectionInfo connection;
    std::uint64_t last_seen_ns{0};
    std::uint64_t deadline_ns{0};
  };

  // Min-heap entry; last_seen_ns is the generation guard: a heap entry is
  // stale when the table no longer holds that exact last_seen (the flow was
  // refreshed since the entry was pushed).
  struct HeapEntry {
    std::uint64_t deadline_ns{0};
    std::uint64_t last_seen_ns{0};
    FlowKey key;
  };

  struct HeapEntryGreater {
    bool operator()(const HeapEntry& lhs, const HeapEntry& rhs) const noexcept {
      return lhs.deadline_ns > rhs.deadline_ns;
    }
  };

  static FlowKey key_of(const ConnectionInfo& connection);

  std::optional<NetworkEvent> on_tcp_transition(const TcpTransition& transition);
  std::optional<NetworkEvent> on_udp_datagram(const UdpDatagram& datagram);

  void clean_stale_heap_entries();

  std::chrono::milliseconds udp_idle_timeout_;
  mutable std::mutex mutex_;
  std::unordered_map<FlowKey, FlowEntry, FlowKeyHash> udp_flows_;
  std::unordered_map<FlowKey, TcpLifecycle, FlowKeyHash> tcp_connections_;
  std::vector<HeapEntry> heap_;  // min-heap, std::push_heap / std::pop_heap
};

}  // namespace synsight::detail
