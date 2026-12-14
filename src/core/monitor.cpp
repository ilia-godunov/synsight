// SPDX-License-Identifier: Apache-2.0
#include "synsight/monitor.hpp"

#include <memory>
#include <mutex>
#include <unordered_map>
#include <utility>

#include "clock.hpp"
#include "monitor_impl.hpp"
#include "platform_backend.hpp"

namespace synsight {

namespace {

using ImplPtr = std::shared_ptr<detail::MonitorImpl>;

std::mutex& registry_mutex() {
  static std::mutex mutex;
  return mutex;
}

std::unordered_map<const Monitor*, ImplPtr>& registry() {
  static std::unordered_map<const Monitor*, ImplPtr> instances;
  return instances;
}

// Returns the impl for a live Monitor, or null when the monitor is gone
// (destroyed while a call was in flight — the caller's copy of the shared
// pointer keeps the impl alive until the call returns).
ImplPtr lookup(const Monitor* monitor) {
  std::lock_guard<std::mutex> lock(registry_mutex());
  auto it = registry().find(monitor);
  return it == registry().end() ? ImplPtr{} : it->second;
}

}  // namespace

Monitor::Monitor(MonitorConfig config) {
  // The frozen slice-1 header declares no private state, so per-instance
  // state lives beside the instance in a registry; the impl is shared-owned
  // so in-flight calls outlive the public destructor. Monitor is
  // non-copyable and non-movable, so `this` is a stable key.
  auto impl = std::make_shared<detail::MonitorImpl>(std::move(config), detail::make_backend());
  std::lock_guard<std::mutex> lock(registry_mutex());
  registry().emplace(this, std::move(impl));
}

Monitor::~Monitor() {
  ImplPtr impl;
  {
    std::lock_guard<std::mutex> lock(registry_mutex());
    auto it = registry().find(this);
    if (it != registry().end()) {
      impl = std::move(it->second);
      registry().erase(it);
    }
  }
  // When impl is the last reference, MonitorImpl's destructor requests stop
  // and joins the session threads (ADR-0004). Otherwise an in-flight call
  // still holds one, and the same destructor runs when it returns.
}

ErrorCode Monitor::start() {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return ErrorCode::Ok;
  }
  return impl->start();
}

ErrorCode Monitor::start_sync(Snapshot& snapshot) {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return ErrorCode::Ok;
  }
  return impl->start_sync(snapshot);
}

ErrorCode Monitor::take_snapshot(Snapshot& snapshot) const {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return ErrorCode::Ok;
  }
  return impl->take_snapshot(snapshot);
}

void Monitor::request_stop() noexcept {
  ImplPtr impl = lookup(this);
  if (impl) {
    impl->request_stop();
  }
}

bool Monitor::is_running() const noexcept {
  ImplPtr impl = lookup(this);
  return impl ? impl->is_running() : false;
}

ErrorCode Monitor::stop(std::chrono::milliseconds timeout) {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return ErrorCode::Ok;
  }
  return impl->stop(timeout);
}

ErrorCode Monitor::stop() {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return ErrorCode::Ok;
  }
  return impl->stop();
}

ClockAnchor Monitor::clock_anchor() const noexcept {
  ClockAnchor anchor;
  anchor.mono_ns = detail::boottime_now_ns();
  anchor.wall_ns = detail::realtime_now_ns();
  return anchor;
}

Stats Monitor::stats() const noexcept {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return Stats{};
  }
  return impl->stats();
}

std::vector<DiagnosticsRecord> Monitor::diagnostics() const {
  ImplPtr impl = lookup(this);
  if (!impl) {
    return {};
  }
  return impl->diagnostics();
}

}  // namespace synsight
