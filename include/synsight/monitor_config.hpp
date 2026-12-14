// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <vector>

#include "synsight/connection.hpp"
#include "synsight/network_event.hpp"

namespace synsight {

// The delivery callback: invoked once per event, only on the dispatcher
// thread (SS-11, design.md Decision 2). Exceptions thrown by the callback are
// contained, counted and reported; the session continues (SS-8).
using EventCallback = std::function<void(const NetworkEvent&)>;

// Default bounded-queue capacity. Any capacity satisfies the invariants — loss
// is counted per cause, never silent (SS-9) — so this constant is provisional
// until the first bench round (design.md Open Questions).
constexpr std::size_t default_queue_capacity = 4096;

// Caller-controlled session parameters (design.md Decision 2).
struct MonitorConfig {
  // A callback is required for a streaming session; MonitorConfig therefore
  // has no default constructor.
  explicit MonitorConfig(EventCallback event_callback);

  EventCallback event_callback;

  // UDP flow idle timeout, default 60 s per ADR-0008. Governs when an idle
  // flow is reported expired (SS-4).
  std::chrono::milliseconds udp_idle_timeout{std::chrono::minutes{1}};

  // Bounded-queue capacity; the provisional default constant is best settled
  // after the first bench round (design.md Open Questions).
  std::size_t queue_capacity{default_queue_capacity};

  // Ordered classifier rules; the first matching prefix decides. An empty
  // list applies the documented default categories only (SS-7,
  // design.md Decision 9).
  std::vector<ClassificationRule> classification_rules;
};

}  // namespace synsight
