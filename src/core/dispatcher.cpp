// SPDX-License-Identifier: Apache-2.0
#include "dispatcher.hpp"

#include <utility>

namespace synsight::detail {

Dispatcher::Dispatcher(BoundedEventQueue& queue, EventCallback callback,
                       std::function<void()> on_exit)
    : queue_(queue), callback_(std::move(callback)), on_exit_(std::move(on_exit)) {}

void Dispatcher::start() {
  thread_ = std::thread([this] { run(); });
}

void Dispatcher::run() {
  NetworkEvent event;
  while (queue_.pop(event)) {
    const std::size_t kind = event.index();
    if (kind < delivered_.size()) {
      delivered_[kind].fetch_add(1, std::memory_order_relaxed);
    }
    try {
      callback_(event);
    } catch (...) {
      // Contained and counted; the session continues (SS-8).
      callback_exceptions_.fetch_add(1, std::memory_order_relaxed);
    }
  }
  if (on_exit_) {
    on_exit_();
  }
}

void Dispatcher::join() {
  if (thread_.joinable()) {
    thread_.join();
  }
}

bool Dispatcher::joinable() const noexcept {
  return thread_.joinable();
}

std::thread::id Dispatcher::thread_id() const noexcept {
  return thread_.get_id();
}

std::uint64_t Dispatcher::callback_exceptions() const noexcept {
  return callback_exceptions_.load(std::memory_order_relaxed);
}

std::uint64_t Dispatcher::delivered(std::size_t kind) const noexcept {
  if (kind >= delivered_.size()) {
    return 0;
  }
  return delivered_[kind].load(std::memory_order_relaxed);
}

}  // namespace synsight::detail
