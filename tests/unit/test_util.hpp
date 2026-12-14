// SPDX-License-Identifier: Apache-2.0
#pragma once

// Minimal hermetic test helpers: no framework, no privileges, no sleeping to
// wait for a condition (AGENTS.md) — tests wait on observables (the sink's
// condition variable, the queue's pop).

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "synsight/connection.hpp"
#include "synsight/network_event.hpp"

namespace test_util {

inline void check(bool condition, const char* expression, const char* file, int line) {
  if (!condition) {
    std::fprintf(stderr, "CHECK failed: %s (%s:%d)\n", expression, file, line);
    std::exit(1);
  }
}

// --- Address / connection builders -------------------------------------------

inline synsight::IpAddress ipv4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
  synsight::IpAddress address;
  address.family = synsight::AddressFamily::Ipv4;
  address.bytes[0] = a;
  address.bytes[1] = b;
  address.bytes[2] = c;
  address.bytes[3] = d;
  return address;
}

// ::ffff:a.b.c.d
inline synsight::IpAddress ipv4_mapped(std::uint8_t a, std::uint8_t b, std::uint8_t c,
                                       std::uint8_t d) {
  synsight::IpAddress address;
  address.family = synsight::AddressFamily::Ipv6;
  address.bytes[10] = 0xff;
  address.bytes[11] = 0xff;
  address.bytes[12] = a;
  address.bytes[13] = b;
  address.bytes[14] = c;
  address.bytes[15] = d;
  return address;
}

inline synsight::IpAddress ipv6(std::initializer_list<std::uint8_t> bytes) {
  synsight::IpAddress address;
  address.family = synsight::AddressFamily::Ipv6;
  std::size_t i = 0;
  for (const std::uint8_t byte : bytes) {
    if (i >= address.bytes.size()) {
      break;
    }
    address.bytes[i++] = byte;
  }
  return address;
}

inline synsight::ConnectionInfo make_connection(std::int32_t pid, std::uint64_t start_time_ns,
                                                synsight::Protocol protocol,
                                                const synsight::IpAddress& local,
                                                std::uint16_t local_port,
                                                const synsight::IpAddress& remote,
                                                std::uint16_t remote_port) {
  synsight::ConnectionInfo connection;
  connection.protocol = protocol;
  connection.local.address = local;
  connection.local.port = local_port;
  connection.remote.address = remote;
  connection.remote.port = remote_port;
  connection.process.instance.pid = pid;
  connection.process.instance.start_time_ns = start_time_ns;
  connection.tcp_state = synsight::TcpState::Unknown;
  return connection;
}

// --- Event builders and accessors ---------------------------------------------

inline synsight::NetworkEvent tcp_attempt(std::uint64_t ts_ns, synsight::ConnectionInfo connection) {
  synsight::TcpConnectAttempt event;
  event.ts_ns = ts_ns;
  event.connection = std::move(connection);
  return event;
}

inline synsight::NetworkEvent tcp_established(std::uint64_t ts_ns,
                                              synsight::ConnectionInfo connection) {
  synsight::TcpEstablished event;
  event.ts_ns = ts_ns;
  event.connection = std::move(connection);
  return event;
}

inline synsight::NetworkEvent tcp_close(std::uint64_t ts_ns, synsight::ConnectionInfo connection) {
  synsight::TcpClose event;
  event.ts_ns = ts_ns;
  event.connection = std::move(connection);
  return event;
}

inline synsight::NetworkEvent udp_announced(std::uint64_t ts_ns,
                                            synsight::ConnectionInfo connection) {
  synsight::UdpFlowAnnounced event;
  event.ts_ns = ts_ns;
  event.connection = std::move(connection);
  return event;
}

inline synsight::NetworkEvent udp_expired(std::uint64_t ts_ns, synsight::ConnectionInfo connection) {
  synsight::UdpFlowExpired event;
  event.ts_ns = ts_ns;
  event.connection = std::move(connection);
  return event;
}

inline std::size_t event_kind(const synsight::NetworkEvent& event) {
  return event.index();
}

inline std::uint64_t event_ts(const synsight::NetworkEvent& event) {
  return std::visit([](const auto& item) { return item.ts_ns; }, event);
}

inline const synsight::ConnectionInfo& event_connection(const synsight::NetworkEvent& event) {
  return std::visit(
      [](const auto& item) -> const synsight::ConnectionInfo& { return item.connection; }, event);
}

inline bool same_address(const synsight::IpAddress& lhs, const synsight::IpAddress& rhs) {
  return lhs.family == rhs.family && lhs.bytes == rhs.bytes;
}

inline bool same_endpoint(const synsight::Endpoint& lhs, const synsight::Endpoint& rhs) {
  return lhs.port == rhs.port && same_address(lhs.address, rhs.address);
}

// Identity equality: instance + four-tuple + protocol (the sync merge key
// minus netns; attribution strings are deliberately excluded).
inline bool same_identity(const synsight::ConnectionInfo& lhs,
                          const synsight::ConnectionInfo& rhs) {
  return lhs.process.instance == rhs.process.instance && same_endpoint(lhs.local, rhs.local) &&
         same_endpoint(lhs.remote, rhs.remote) && lhs.protocol == rhs.protocol;
}

// --- Delivery sink -------------------------------------------------------------

// A callback recorder: collects every delivered event and the thread it was
// delivered on, and lets tests wait on the observable (the condition
// variable) instead of sleeping.
class EventSink {
 public:
  void on_event(const synsight::NetworkEvent& event) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      events_.push_back(event);
      thread_ids_.push_back(std::this_thread::get_id());
    }
    cv_.notify_all();
  }

  bool wait_for(std::size_t count, std::chrono::milliseconds timeout) const {
    std::unique_lock<std::mutex> lock(mutex_);
    return cv_.wait_for(lock, timeout, [&] { return events_.size() >= count; });
  }

  std::vector<synsight::NetworkEvent> events() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
  }

  std::vector<std::thread::id> thread_ids() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return thread_ids_;
  }

 private:
  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  std::vector<synsight::NetworkEvent> events_;
  std::vector<std::thread::id> thread_ids_;
};

}  // namespace test_util

#define CHECK(expr) ::test_util::check((expr), #expr, __FILE__, __LINE__)
