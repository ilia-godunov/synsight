// SPDX-License-Identifier: Apache-2.0
// Task 2.5: Dispatcher — a single callback thread, callback exceptions
// caught and counted, the session continues (SS-8, design.md Decision 3).
#include <atomic>
#include <chrono>
#include <cstdint>
#include <stdexcept>

#include "bounded_event_queue.hpp"
#include "dispatcher.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::EventCallback;
using synsight::NetworkEvent;
using synsight::detail::BoundedEventQueue;
using synsight::detail::Dispatcher;
using test_util::EventSink;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;
using test_util::tcp_attempt;

NetworkEvent make_event(std::uint64_t ts_ns) {
  return tcp_attempt(ts_ns,
                     make_connection(1, 1000, synsight::Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                     ipv4(8, 8, 8, 8), 443));
}

void test_throwing_callback_counted_and_delivery_continues() {
  BoundedEventQueue queue(16);
  EventSink sink;
  std::atomic<int> invocations{0};

  EventCallback callback = [&](const NetworkEvent& event) {
    const int n = invocations.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n == 2) {
      throw std::runtime_error("boom");  // contained, not fatal (SS-8)
    }
    sink.on_event(event);
  };

  Dispatcher dispatcher(queue, std::move(callback));
  dispatcher.start();
  const std::thread::id dispatcher_thread = dispatcher.thread_id();
  CHECK(dispatcher_thread != std::thread::id{});

  for (std::uint64_t i = 0; i < 4; ++i) {
    CHECK(queue.try_push(make_event(i)));
  }

  // The three non-throwing deliveries arrive (ts 0, 2, 3 — the event that
  // threw, ts 1, is the one that is absent); the session continues after the
  // exception (SS-8).
  CHECK(sink.wait_for(3, 5s));
  CHECK(sink.events().size() == 3);
  CHECK(event_ts(sink.events()[0]) == 0);
  CHECK(event_ts(sink.events()[1]) == 2);
  CHECK(event_ts(sink.events()[2]) == 3);

  // Every invocation ran on the single callback thread.
  for (const std::thread::id id : sink.thread_ids()) {
    CHECK(id == dispatcher_thread);
  }

  // The exception is counted; all four events reached the callback.
  CHECK(dispatcher.callback_exceptions() == 1);
  CHECK(dispatcher.delivered(0) == 4);

  queue.close();
  dispatcher.join();
  CHECK(dispatcher.callback_exceptions() == 1);
  CHECK(dispatcher.delivered(0) == 4);
}

void test_callback_thread_is_single() {
  BoundedEventQueue queue(32);
  EventSink sink;
  EventCallback callback = [&](const NetworkEvent& event) { sink.on_event(event); };

  Dispatcher dispatcher(queue, std::move(callback));
  dispatcher.start();
  const std::thread::id dispatcher_thread = dispatcher.thread_id();

  for (std::uint64_t i = 0; i < 8; ++i) {
    CHECK(queue.try_push(make_event(i)));
  }
  CHECK(sink.wait_for(8, 5s));
  CHECK(sink.thread_ids().size() == 8);
  for (const std::thread::id id : sink.thread_ids()) {
    CHECK(id == dispatcher_thread);  // one thread delivered everything (SS-11)
  }
  CHECK(dispatcher.callback_exceptions() == 0);

  queue.close();
  dispatcher.join();
}

}  // namespace

int main() {
  test_throwing_callback_counted_and_delivery_continues();
  test_callback_thread_is_single();
  return 0;
}
