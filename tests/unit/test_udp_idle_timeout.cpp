// SPDX-License-Identifier: Apache-2.0
// udp-flows spec, "Configurable idle timeout": the public path
// MonitorConfig.udp_idle_timeout -> Tracker governs when an idle flow is
// reported expired (SS-4). The tracker and the timer were only tested
// directly; this drives the flow through Monitor with the fake backend. The
// deadline (last activity + configured timeout) travels in the event's ts_ns
// (ADR-0008), so the assertion is exact and needs no real sleeps.
#include <chrono>
#include <cstdint>
#include <memory>
#include <vector>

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
using synsight::detail::UdpDatagram;
using synsight::detail::boottime_now_ns;
using test_util::event_kind;
using test_util::event_ts;
using test_util::ipv4;
using test_util::make_connection;

constexpr std::size_t announced_kind = 3;  // UdpFlowAnnounced
constexpr std::size_t expired_kind = 4;    // UdpFlowExpired

constexpr std::chrono::milliseconds configured_timeout{250};
constexpr std::uint64_t configured_timeout_ns = 250'000'000ull;

// A BOOTTIME ts comfortably in the past: the flow announces now and its
// deadline (ts + timeout) is already behind the real clock, so the expiry
// fires on the timer's next wake without the test sleeping on real time.
constexpr std::uint64_t past_offset_ns = 5'000'000'000ull;

ConnectionInfo udp_connection(std::int32_t pid, std::uint64_t start_ns,
                              const std::uint16_t remote_port) {
  return make_connection(pid, start_ns, Protocol::Udp, ipv4(10, 0, 0, 1), 40001,
                         ipv4(8, 8, 8, 8), remote_port);
}

const NetworkEvent* find_event(const std::vector<NetworkEvent>& events, std::size_t kind) {
  for (const NetworkEvent& event : events) {
    if (event_kind(event) == kind) {
      return &event;
    }
  }
  return nullptr;
}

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
};

void test_configured_timeout_governs_expiry() {
  Fixture fixture;
  MonitorConfig config = fixture.make_config();
  config.udp_idle_timeout = configured_timeout;
  Monitor monitor(std::move(config));
  CHECK(monitor.start() == ErrorCode::Ok);

  const std::uint64_t t0 = boottime_now_ns() - past_offset_ns;
  fixture.channel->emit(UdpDatagram{t0, udp_connection(9, 2000, 53)});

  // Announce + expiry, both delivered. (Their relative order is not asserted:
  // the collector notifies the timer before routing the announce event, so
  // the expiry can beat the announce into the queue by a hair.)
  CHECK(fixture.sink.wait_for(2, 5s));
  const std::vector<NetworkEvent> events = fixture.sink.events();
  const NetworkEvent* announced = find_event(events, announced_kind);
  const NetworkEvent* expired = find_event(events, expired_kind);
  CHECK(announced != nullptr);
  CHECK(expired != nullptr);
  CHECK(event_ts(*announced) == t0);

  // The money assertion: the expiry is timestamped at last activity plus the
  // CONFIGURED timeout (ADR-0008), exactly — not the 60 s default, so the
  // caller's value demonstrably reached the tracker and governs expiry.
  CHECK(event_ts(*expired) == t0 + configured_timeout_ns);

  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.udp_flow_announced_delivered == 1);
  CHECK(stats.udp_flow_expired_delivered == 1);
}

void test_default_timeout_is_not_short() {
  Fixture fixture;
  // udp_idle_timeout left at the 60 s default (ADR-0008): the deadline is
  // ~55 s in the future, so no expiry may be reported while the flow idles.
  Monitor monitor(fixture.make_config());
  CHECK(monitor.start() == ErrorCode::Ok);

  const std::uint64_t t0 = boottime_now_ns() - past_offset_ns;
  fixture.channel->emit(UdpDatagram{t0, udp_connection(9, 2000, 53)});
  CHECK(fixture.sink.wait_for(1, 5s));  // the announce

  // Bounded poll of the sink: the timer cannot expire a flow before its
  // deadline, so no expiry arrives within the poll window.
  CHECK(!fixture.sink.wait_for(2, 500ms));
  CHECK(fixture.sink.events().size() == 1);

  // No flush on stop (ADR-0008): the still-active flow is dropped silently.
  CHECK(monitor.stop(2s) == ErrorCode::Ok);
  CHECK(fixture.sink.events().size() == 1);
}

}  // namespace

int main() {
  test_configured_timeout_governs_expiry();
  test_default_timeout_is_not_short();
  return 0;
}
