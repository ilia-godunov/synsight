// SPDX-License-Identifier: Apache-2.0
// Task 2.7: Lifecycle — request_stop() idempotent and async, stop(timeout)
// completes or reports Timeout, InvalidContext only from the dispatcher
// thread, the destructor requests stop and joins (SS-11, ADR-0004).
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>

#include "clock.hpp"
#include "fake_backend.hpp"
#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::Snapshot;
using synsight::TcpState;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::boottime_now_ns;
using test_util::EventSink;
using test_util::ipv4;
using test_util::make_connection;

struct Fixture {
  std::shared_ptr<test_util::FakeChannel> channel = std::make_shared<test_util::FakeChannel>();
  std::shared_ptr<test_util::FakeBackendState> state =
      std::make_shared<test_util::FakeBackendState>();
  EventSink sink;

  Fixture() {
    synsight::detail::set_backend_factory(
        [channel = channel, state = state] {
          return std::make_unique<test_util::FakeBackend>(channel, state);
        });
  }

  ~Fixture() { synsight::detail::set_backend_factory({}); }

  MonitorConfig make_config() {
    return MonitorConfig([sink = &sink](const NetworkEvent& event) { sink->on_event(event); });
  }

  ConnectionInfo connection(std::int32_t pid) {
    ConnectionInfo info = make_connection(pid, 1000, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                          ipv4(8, 8, 8, 8), 443);
    info.tcp_state = TcpState::SynSent;
    return info;
  }

  void emit_attempt(std::uint64_t ts_ns, std::int32_t pid = 1) {
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, ts_ns, connection(pid)});
  }
};

void test_start_stop_and_snapshot_anytime() {
  Fixture fixture;
  fixture.state->snapshot = {fixture.connection(1)};

  Monitor monitor(fixture.make_config());
  CHECK(!monitor.is_running());

  // take_snapshot() is valid before a session (ADR-0010).
  Snapshot before;
  CHECK(monitor.take_snapshot(before) == ErrorCode::Ok);
  CHECK(before.size() == 1);

  CHECK(monitor.start() == ErrorCode::Ok);
  CHECK(monitor.is_running());

  // request_stop() is async and idempotent.
  monitor.request_stop();
  monitor.request_stop();

  // stop(timeout) completes, then is_running() is false.
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());

  // take_snapshot() is still valid after the session (ADR-0010) and returns
  // the same records — it consults only the backend.
  Snapshot after;
  CHECK(monitor.take_snapshot(after) == ErrorCode::Ok);
  CHECK(after.size() == 1);
  CHECK(after[0].process.instance == before[0].process.instance);

  // Stopping an idle monitor succeeds.
  CHECK(monitor.stop() == ErrorCode::Ok);
  CHECK(monitor.stop(1s) == ErrorCode::Ok);
}

void test_stop_timeout_then_completion() {
  Fixture fixture;
  fixture.channel->ignore_close = true;  // the collector lingers after close()

  Monitor monitor(fixture.make_config());
  CHECK(monitor.start() == ErrorCode::Ok);
  monitor.request_stop();

  // The collector is still blocked: stop(timeout) reports Timeout and does
  // not claim completion (ADR-0004).
  CHECK(monitor.stop(50ms) == ErrorCode::Timeout);
  CHECK(monitor.is_running());  // stays in the "stopping" state

  // Release the collector; the next stop completes.
  fixture.channel->release_close();
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());
}

void test_invalid_context_from_dispatcher_thread() {
  Fixture fixture;
  std::atomic<bool> callback_ran{false};
  std::mutex ran_mutex;
  std::condition_variable ran_cv;

  Monitor monitor(MonitorConfig([&](const NetworkEvent&) {
    // From inside the callback (the dispatcher thread): the synchronous
    // helpers must refuse immediately instead of deadlocking (ADR-0004).
    CHECK(monitor.stop(10ms) == ErrorCode::InvalidContext);
    CHECK(monitor.stop() == ErrorCode::InvalidContext);
    monitor.request_stop();  // the documented pattern from a callback
    callback_ran.store(true, std::memory_order_relaxed);
    ran_cv.notify_all();
  }));

  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());

  // Wait on the observable: the callback ran.
  {
    std::unique_lock<std::mutex> lock(ran_mutex);
    CHECK(ran_cv.wait_for(lock, 5s, [&] { return callback_ran.load(std::memory_order_relaxed); }));
  }

  // The session completes after the callback's request_stop().
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());

  // The callback threw nothing; its event was delivered.
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.callback_exceptions == 0);
  CHECK(stats.tcp_connect_attempt_delivered == 1);
}

void test_destructor_requests_stop_and_joins() {
  Fixture fixture;
  {
    Monitor monitor(fixture.make_config());
    CHECK(monitor.start() == ErrorCode::Ok);
    fixture.emit_attempt(boottime_now_ns());
    CHECK(fixture.sink.wait_for(1, 5s));
    // No stop() call: the destructor must request stop and join. A failure
    // here hangs or terminates the test process.
  }
  CHECK(fixture.channel->is_closed());  // stop_stream was invoked
  CHECK(fixture.sink.events().size() == 1);
}

void test_session_restart_and_monotonic_stats() {
  Fixture fixture;

  Monitor monitor(fixture.make_config());
  for (int session = 0; session < 2; ++session) {
    CHECK(!monitor.is_running());
    fixture.channel->reopen();  // a new session gets a fresh stream
    CHECK(monitor.start() == ErrorCode::Ok);
    fixture.emit_attempt(boottime_now_ns());
    CHECK(fixture.sink.wait_for(static_cast<std::size_t>(session + 1), 5s));
    CHECK(monitor.stop(2s) == ErrorCode::Ok);
    CHECK(!monitor.is_running());
  }

  // Delivered counters are monotonic across sessions (ADR-0006).
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.tcp_connect_attempt_delivered == 2);
  CHECK(stats.dropped_internal_queue == 0);
}

void test_dropped_os_buffer_reported() {
  Fixture fixture;
  fixture.state->os_dropped = 3;

  Monitor monitor(fixture.make_config());
  CHECK(monitor.stats().dropped_os_buffer == 3);
}

}  // namespace

int main() {
  test_start_stop_and_snapshot_anytime();
  test_stop_timeout_then_completion();
  test_invalid_context_from_dispatcher_thread();
  test_destructor_requests_stop_and_joins();
  test_session_restart_and_monotonic_stats();
  test_dropped_os_buffer_reported();
  return 0;
}
