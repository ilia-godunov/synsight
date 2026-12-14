// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <variant>

#include "synsight/connection.hpp"

namespace synsight {

// The stream event family (SS-3, SS-4, design.md Decision 2). Every event
// carries the shared ConnectionInfo shape plus a monotonic timestamp.
//
// ts_ns is BOOTTIME nanoseconds — the single clock domain of the stream
// (ADR-0003). CLOCK_REALTIME never reaches NetworkEvent; a wall clock step
// cannot reorder the stream.
//
// Events are delivered through the Monitor callback, invoked only on the
// dispatcher thread (SS-11, design.md Decision 2).

// Outbound connection attempt observed (TCP SYN_SENT transition, SS-3).
struct TcpConnectAttempt {
  std::uint64_t ts_ns{0};
  ConnectionInfo connection;
};

// The attempt succeeded (TCP ESTABLISHED transition, SS-3).
struct TcpEstablished {
  std::uint64_t ts_ns{0};
  ConnectionInfo connection;
};

// The connection closed (TCP CLOSE transition, SS-3).
struct TcpClose {
  std::uint64_t ts_ns{0};
  ConnectionInfo connection;
};

// First activity observed on an outbound UDP flow (SS-4, ADR-0008).
struct UdpFlowAnnounced {
  std::uint64_t ts_ns{0};
  ConnectionInfo connection;
};

// The flow went idle for the configured timeout. ts_ns is the deadline
// (last activity plus the timeout), not the moment of observation, so a late
// wake does not distort the timeline (ADR-0008).
struct UdpFlowExpired {
  std::uint64_t ts_ns{0};
  ConnectionInfo connection;
};

// One callback receives every event kind (design.md Decision 2).
using NetworkEvent = std::variant<TcpConnectAttempt,
                                  TcpEstablished,
                                  TcpClose,
                                  UdpFlowAnnounced,
                                  UdpFlowExpired>;

}  // namespace synsight
