// SPDX-License-Identifier: Apache-2.0
// SS-19 (core-engine spec, "Diagnostics trace") + ADR-0015, design.md
// Decision 12: opt-in structured diagnostics through an injected sink and a
// bounded ring tail. Covers the trace contract scenarios:
//   (a) no trace by default — a configured but disabled sink is never called;
//   (b) records carry pid/tid/ts_ns/module_id/function_id/severity/message;
//   (c) min_level drops records below the threshold at the trace point;
//   (d) the ring overwrites the oldest record at capacity and diagnostics()
//       returns the chronological tail;
//   (e) a throwing sink is contained and the record is still in the ring;
//   (f) ts_ns is BOOTTIME and wall time is derived via clock_anchor().
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <vector>

#include <unistd.h>

#include "clock.hpp"
#include "diagnostics_ring.hpp"
#include "diagnostics_trace.hpp"
#include "fake_backend.hpp"
#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ClockAnchor;
using synsight::ConnectionInfo;
using synsight::DiagnosticsRecord;
using synsight::DiagnosticsSeverity;
using synsight::DiagnosticsSink;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::TcpState;
using synsight::default_diagnostics_ring_capacity;
using synsight::detail::DiagnosticsContext;
using synsight::detail::DiagnosticsRing;
using synsight::detail::TcpTransition;
using synsight::detail::TcpTransitionKind;
using synsight::detail::boottime_now_ns;
using test_util::ipv4;
using test_util::make_connection;

// A diagnostics sink a test can observe and arm to throw.
class RecordingSink final : public DiagnosticsSink {
 public:
  void receive(const DiagnosticsRecord& record) override {
    if (throw_requests_.load(std::memory_order_relaxed)) {
      throw std::runtime_error("sink failure");
    }
    {
      std::lock_guard<std::mutex> lock(mutex_);
      records_.push_back(record);
    }
    cv_.notify_all();
  }

  void set_throw(bool value) { throw_requests_.store(value, std::memory_order_relaxed); }

  bool wait_for(std::size_t count, std::chrono::milliseconds timeout) const {
    std::unique_lock<std::mutex> lock(mutex_);
    return cv_.wait_for(lock, timeout, [&] { return records_.size() >= count; });
  }

  std::vector<DiagnosticsRecord> records() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return records_;
  }

 private:
  std::atomic<bool> throw_requests_{false};
  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  std::vector<DiagnosticsRecord> records_;
};

struct Fixture {
  std::shared_ptr<test_util::FakeChannel> channel = std::make_shared<test_util::FakeChannel>();
  std::shared_ptr<test_util::FakeBackendState> state =
      std::make_shared<test_util::FakeBackendState>();
  test_util::EventSink event_sink;

  Fixture() {
    synsight::detail::set_backend_factory(
        [channel = channel, state = state] {
          return std::make_unique<test_util::FakeBackend>(channel, state);
        });
  }

  ~Fixture() { synsight::detail::set_backend_factory({}); }

  MonitorConfig make_config(DiagnosticsSink* sink, bool diagnostics_enabled) {
    MonitorConfig config([events = &event_sink](const NetworkEvent& event) {
      events->on_event(event);
    });
    config.diagnostics_enabled = diagnostics_enabled;
    config.diagnostics_sink = sink;
    return config;
  }

  void emit_attempt(std::uint64_t ts_ns) {
    ConnectionInfo info = make_connection(1, 1000, Protocol::Tcp, ipv4(10, 0, 0, 1), 40000,
                                          ipv4(8, 8, 8, 8), 443);
    info.tcp_state = TcpState::SynSent;
    channel->emit(TcpTransition{TcpTransitionKind::Attempt, ts_ns, info});
  }
};

// (a) No trace by default: diagnostics() is empty and a configured but
// disabled sink is never called (SS-19, design.md Decision 12).
void test_no_trace_by_default() {
  Fixture fixture;
  RecordingSink sink;

  Monitor monitor(fixture.make_config(&sink, /*diagnostics_enabled=*/false));
  CHECK(monitor.diagnostics().empty());  // before any session: empty tail

  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.event_sink.wait_for(1, 5s));
  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  // Lifecycle, thread and loss records would all have been delivered inline
  // by now: a configured but disabled sink is never called.
  CHECK(sink.records().empty());
  CHECK(monitor.diagnostics().empty());
}

// (b) Enabled + sink: records carry every required field, and the ring holds
// the same records (SS-19's field list).
void test_records_carry_required_fields() {
  Fixture fixture;
  RecordingSink sink;

  Monitor monitor(fixture.make_config(&sink, /*diagnostics_enabled=*/true));
  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.event_sink.wait_for(1, 5s));
  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  const std::vector<DiagnosticsRecord> records = sink.records();
  CHECK(!records.empty());
  for (const DiagnosticsRecord& record : records) {
    CHECK(record.pid == static_cast<std::int32_t>(::getpid()));
    CHECK(record.tid != 0);
    CHECK(record.ts_ns != 0);
    CHECK(!record.module_id.empty());
    CHECK(!record.function_id.empty());
    CHECK(!record.message.empty());
    CHECK(static_cast<std::uint8_t>(record.severity) <=
          static_cast<std::uint8_t>(DiagnosticsSeverity::Trace));
  }
  // The lifecycle records are module "core".
  bool saw_core = false;
  for (const DiagnosticsRecord& record : records) {
    saw_core = saw_core || record.module_id == "core";
  }
  CHECK(saw_core);

  // The ring holds the same tail: every sink record is in the snapshot, and
  // the snapshot is bounded by the fixed capacity.
  const std::vector<DiagnosticsRecord> tail = monitor.diagnostics();
  CHECK(!tail.empty());
  CHECK(tail.size() <= default_diagnostics_ring_capacity);
  CHECK(tail.size() == records.size());
  for (std::size_t i = 0; i < tail.size() && i < records.size(); ++i) {
    CHECK(tail[i].ts_ns == records[i].ts_ns);
    CHECK(tail[i].message == records[i].message);
  }
}

// (c) The min_level threshold drops records below it at the trace point, and
// the runtime gate costs nothing when disabled (design.md Decision 12).
void test_min_level_drops_below_threshold() {
  DiagnosticsRing ring(8);
  DiagnosticsContext context;
  context.enabled = true;
  context.min_level = DiagnosticsSeverity::Info;  // the default
  context.ring = &ring;
  RecordingSink sink;
  context.sink = &sink;

  // Debug is less severe than the Info threshold: dropped at the trace point.
  SYNSIGHT_TRACE_DEBUG(&context, "core", "test_min_level_drops_below_threshold",
                       "debug detail");
  CHECK(ring.snapshot().empty());
  CHECK(sink.records().empty());

  // Info passes.
  SYNSIGHT_TRACE(&context, DiagnosticsSeverity::Info, "core",
                 "test_min_level_drops_below_threshold", "info record");
  CHECK(ring.snapshot().size() == 1);
  CHECK(ring.snapshot().front().message == "info record");
  CHECK(sink.records().size() == 1);

  // The tightest threshold admits only errors.
  context.min_level = DiagnosticsSeverity::Error;
  SYNSIGHT_TRACE(&context, DiagnosticsSeverity::Error, "core",
                 "test_min_level_drops_below_threshold", "error record");
  SYNSIGHT_TRACE(&context, DiagnosticsSeverity::Warn, "core",
                 "test_min_level_drops_below_threshold", "warn record");
  const std::vector<DiagnosticsRecord> tail = ring.snapshot();
  CHECK(tail.size() == 2);
  CHECK(tail.back().message == "error record");

  // The runtime gate: disabled means no clock read, no append, no sink call.
  context.enabled = false;
  SYNSIGHT_TRACE(&context, DiagnosticsSeverity::Error, "core",
                 "test_min_level_drops_below_threshold", "gated out");
  CHECK(ring.snapshot().size() == 2);
  CHECK(sink.records().size() == 2);  // info + error; warn dropped, gated out
}

// (d) The ring overwrites the oldest record at capacity, and snapshot()
// returns the chronological tail (ADR-0015's bounded tail).
void test_ring_overwrites_oldest_and_snapshot_chronological() {
  DiagnosticsRing ring(default_diagnostics_ring_capacity);
  const std::uint64_t total = default_diagnostics_ring_capacity + 88;
  for (std::uint64_t i = 1; i <= total; ++i) {
    DiagnosticsRecord record;
    record.ts_ns = i;
    record.message = std::to_string(i);
    ring.append(record);
  }
  const std::vector<DiagnosticsRecord> tail = ring.snapshot();
  CHECK(tail.size() == default_diagnostics_ring_capacity);
  // The first 88 records were overwritten; the tail is 89..total.
  CHECK(tail.front().message == "89");
  CHECK(tail.back().message == std::to_string(total));
  for (std::size_t i = 1; i < tail.size(); ++i) {
    CHECK(tail[i - 1].ts_ns < tail[i].ts_ns);  // chronological
  }
}

// (e) A throwing sink is contained (SS-8's caller-isolation applied to the
// sink): the session completes and the record is still in the ring.
void test_throwing_sink_is_contained() {
  // Direct: the trace path swallows the sink's exception and the record
  // survives in the ring.
  {
    DiagnosticsRing ring(8);
    DiagnosticsContext context;
    context.enabled = true;
    context.ring = &ring;
    RecordingSink sink;
    sink.set_throw(true);
    context.sink = &sink;

    SYNSIGHT_TRACE(&context, DiagnosticsSeverity::Error, "core",
                   "test_throwing_sink_is_contained", "survives the throwing sink");
    CHECK(ring.snapshot().size() == 1);
    CHECK(ring.snapshot().front().message == "survives the throwing sink");
    CHECK(sink.records().empty());  // the sink threw on every delivery
  }

  // Through the monitor: lifecycle records hit a throwing sink throughout a
  // session; the session completes normally and the ring kept the tail.
  Fixture fixture;
  RecordingSink sink;
  sink.set_throw(true);

  Monitor monitor(fixture.make_config(&sink, /*diagnostics_enabled=*/true));
  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.event_sink.wait_for(1, 5s));
  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  CHECK(!monitor.diagnostics().empty());
  CHECK(sink.records().empty());
}

// (f) ts_ns is in the BOOTTIME domain, and wall time is derived through the
// clock anchor — never stored in the record (SS-19, ADR-0003).
void test_ts_ns_boottime_and_wall_derived_via_anchor() {
  Fixture fixture;
  RecordingSink sink;

  Monitor monitor(fixture.make_config(&sink, /*diagnostics_enabled=*/true));
  const std::uint64_t boot_before = boottime_now_ns();
  const ClockAnchor anchor_before = monitor.clock_anchor();

  CHECK(monitor.start() == ErrorCode::Ok);
  fixture.emit_attempt(boottime_now_ns());
  CHECK(fixture.event_sink.wait_for(1, 5s));
  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  // Samples taken after every record was traced.
  const std::uint64_t boot_after = boottime_now_ns();
  const ClockAnchor anchor_after = monitor.clock_anchor();

  const std::vector<DiagnosticsRecord> records = sink.records();
  CHECK(!records.empty());
  for (const DiagnosticsRecord& record : records) {
    // BOOTTIME: bracketed by boottime samples taken around the whole session.
    CHECK(record.ts_ns >= boot_before);
    CHECK(record.ts_ns <= boot_after);

    // The documented derivation, wall = wall_ns + (ts_ns - mono_ns), holds in
    // both directions: from an anchor taken before the record the derived
    // wall is at or after the anchor's wall sample, and from an anchor taken
    // after the record it is at or before it. A wall-clock step can never
    // touch the record (ADR-0003).
    const std::uint64_t derived_from_before =
        anchor_before.wall_ns + (record.ts_ns - anchor_before.mono_ns);
    CHECK(derived_from_before >= anchor_before.wall_ns);
    const std::uint64_t derived_from_after =
        anchor_after.wall_ns + (record.ts_ns - anchor_after.mono_ns);
    CHECK(derived_from_after <= anchor_after.wall_ns);
  }
}

}  // namespace

int main() {
  test_no_trace_by_default();
  test_records_carry_required_fields();
  test_min_level_drops_below_threshold();
  test_ring_overwrites_oldest_and_snapshot_chronological();
  test_throwing_sink_is_contained();
  test_ts_ns_boottime_and_wall_derived_via_anchor();
  return 0;
}
