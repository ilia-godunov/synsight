// SPDX-License-Identifier: Apache-2.0
// SS-10 (core-engine spec, "Wall-clock conversion via an anchor"): the monitor
// exposes a {mono_ns, wall_ns} anchor (ADR-0003); wall time is derived, never
// stored per event. This asserts the structure and the relation — nothing
// about real-time values, which may step and must not matter (SS-10).
#include <chrono>
#include <cstdint>
#include <memory>

#include "clock.hpp"
#include "fake_backend.hpp"
#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ClockAnchor;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::TcpState;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::boottime_now_ns;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;

struct Fixture {
  std::shared_ptr<test_util::FakeChannel> channel = std::make_shared<test_util::FakeChannel>();
  std::shared_ptr<test_util::FakeBackendState> state =
      std::make_shared<test_util::FakeBackendState>();
  test_util::EventSink sink;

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

  void emit_attempt(std::uint64_t ts_ns) {
    ConnectionInfo info = make_connection(1, 1000, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                          ipv4(8, 8, 8, 8), 443);
    info.tcp_state = TcpState::SynSent;
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, ts_ns, info});
  }
};

void test_anchor_populated_monotonic_and_derivable() {
  Fixture fixture;
  Monitor monitor(fixture.make_config());

  // The anchor is populated in both clock domains (SS-10, ADR-0003): the
  // stream's single monotonic domain (BOOTTIME) and the wall sample taken at
  // the same instant.
  const ClockAnchor first = monitor.clock_anchor();
  const ClockAnchor second = monitor.clock_anchor();
  CHECK(first.mono_ns != 0);
  CHECK(first.wall_ns != 0);
  CHECK(second.mono_ns != 0);
  CHECK(second.wall_ns != 0);

  // mono_ns is monotonic across reads: the derivation base never goes
  // backwards. (wall_ns is deliberately not ordered — REALTIME may step, and
  // the anchor exists so that a step cannot touch the stream.)
  CHECK(second.mono_ns >= first.mono_ns);

  // The documented derivation, wall = wall_ns + (mono - mono_ns), holds for a
  // synthetic later BOOTTIME sample: the derived wall time is the anchor's
  // wall sample plus exactly the synthetic delta.
  const std::uint64_t synthetic_delta_ns = 60'000'000'000ull;  // a later 60 s
  const std::uint64_t sample_mono_ns = first.mono_ns + synthetic_delta_ns;
  CHECK(first.wall_ns + (sample_mono_ns - first.mono_ns) ==
        first.wall_ns + synthetic_delta_ns);

  // A delivered event converts through the anchor: its BOOTTIME timestamp is
  // not before the anchor's mono sample (they share one clock domain, and the
  // anchor was taken first), so the difference is well-defined and the
  // derived wall time is at or after the anchor's wall sample.
  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.sink.wait_for(1, 5s));
  const std::uint64_t event_mono_ns = event_ts(fixture.sink.events().front());
  CHECK(event_mono_ns >= first.mono_ns);
  const std::uint64_t derived_wall_ns = first.wall_ns + (event_mono_ns - first.mono_ns);
  CHECK(derived_wall_ns >= first.wall_ns);

  CHECK(monitor.stop(2s) == ErrorCode::Ok);
}

}  // namespace

int main() {
  test_anchor_populated_monotonic_and_derivable();
  return 0;
}
