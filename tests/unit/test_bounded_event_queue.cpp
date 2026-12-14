// SPDX-License-Identifier: Apache-2.0
// Task 2.2: BoundedEventQueue — a full queue drops-and-counts each overflow
// exactly once (SS-9, design.md Decision 3).
#include <cstdint>
#include <thread>
#include <vector>

#include "bounded_event_queue.hpp"
#include "test_util.hpp"

namespace {

using synsight::NetworkEvent;
using synsight::detail::BoundedEventQueue;
using test_util::event_ts;
using test_util::tcp_attempt;
using test_util::make_connection;
using test_util::ipv4;

NetworkEvent make_event(std::uint64_t ts_ns) {
  return tcp_attempt(ts_ns,
                     make_connection(1, 1000, synsight::Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                     ipv4(8, 8, 8, 8), 443));
}

void test_overflow_counted_exactly_once() {
  BoundedEventQueue queue(3);
  CHECK(queue.capacity() == 3);
  CHECK(queue.dropped() == 0);
  CHECK(!queue.is_closed());

  // Fill the queue (capacity 3) with 7 pushes: 4 overflows.
  for (std::uint64_t i = 0; i < 7; ++i) {
    queue.try_push(make_event(i));
  }
  CHECK(queue.dropped() == 4);  // each overflow counted exactly once
  CHECK(queue.size() == 3);

  // The survivors are the first three events, in order.
  for (std::uint64_t i = 0; i < 3; ++i) {
    NetworkEvent event;
    CHECK(queue.pop(event));
    CHECK(event_ts(event) == i);
  }
  CHECK(queue.size() == 0);
  CHECK(queue.dropped() == 4);  // the counter never double-counts

  // Counting continues across later fills.
  for (std::uint64_t i = 100; i < 104; ++i) {
    queue.try_push(make_event(i));  // 3 fit, 1 overflows
  }
  CHECK(queue.dropped() == 5);
  CHECK(queue.size() == 3);

  // close(): the consumer drains, then pop reports the end.
  queue.close();
  CHECK(queue.is_closed());
  std::size_t drained = 0;
  NetworkEvent event;
  while (queue.pop(event)) {
    ++drained;
  }
  CHECK(drained == 3);

  // After close(), every push is dropped and counted.
  queue.try_push(make_event(200));
  CHECK(queue.dropped() == 6);
}

void test_concurrent_accounting() {
  constexpr std::size_t producer_count = 4;
  constexpr std::size_t events_per_producer = 500;
  constexpr std::size_t capacity = 64;

  BoundedEventQueue queue(capacity);
  std::vector<std::thread> producers;
  producers.reserve(producer_count);
  for (std::size_t producer = 0; producer < producer_count; ++producer) {
    producers.emplace_back([&queue, producer] {
      for (std::size_t i = 0; i < events_per_producer; ++i) {
        queue.try_push(make_event(producer * events_per_producer + i));
      }
    });
  }
  for (std::thread& thread : producers) {
    thread.join();
  }

  queue.close();
  std::size_t delivered = 0;
  NetworkEvent event;
  while (queue.pop(event)) {
    ++delivered;
  }

  // Exactly-once accounting: every pushed event is either delivered or
  // counted as dropped, and nothing else (ADR-0006).
  const std::size_t total = producer_count * events_per_producer;
  CHECK(queue.dropped() == total - delivered);
  CHECK(delivered + queue.dropped() == total);
}

}  // namespace

int main() {
  test_overflow_counted_exactly_once();
  test_concurrent_accounting();
  return 0;
}
