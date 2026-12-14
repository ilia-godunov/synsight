// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace synsight {

// --- Diagnostics (ADR-0015, SS-19, design.md Decision 12) --------------------

// Severity levels, ordered Error < Warn < Info < Debug < Trace. The ordering
// IS the threshold semantics for min_level: a record less severe than the
// threshold is dropped at the trace point (e.g. the default min_level = Info
// keeps error/warn/info and drops debug/trace).
enum class DiagnosticsSeverity : std::uint8_t {
  Error,
  Warn,
  Info,
  Debug,
  Trace,
};

// One structured diagnostics record, in the field order SS-19 names. Every
// field is machine-readable; the readable message is carried alongside the
// structured fields, never instead of them (ADR-0015). The strings are owned
// copies — a record in the ring never references the call site's storage.
struct DiagnosticsRecord {
  std::int32_t pid{0};  // the process id (ProcessInstanceId::pid width)
  std::uint64_t tid{0};  // the OS thread id
  std::uint64_t ts_ns{0};  // CLOCK_BOOTTIME (ADR-0003); wall time is derived
  std::string module_id;
  std::string function_id;
  DiagnosticsSeverity severity{DiagnosticsSeverity::Info};
  std::string message;
};

// The injected diagnostics sink (ADR-0015): the integrator implements it, the
// monitor never owns it and never decides where the records go. receive() may
// be invoked from any of the three session threads and from the caller's
// thread — the thread id is a record field — so the sink must be thread-safe.
// It is invoked inline at the trace point and must not block; exceptions are
// contained and swallowed by the library (SS-8's caller-code isolation).
class DiagnosticsSink {
 public:
  virtual ~DiagnosticsSink() = default;
  virtual void receive(const DiagnosticsRecord& record) = 0;
};

// The bounded tail's fixed capacity (ADR-0015's 256–1024 band; ADR-0006: no
// unbounded RSS growth). A fixed constant, not a config field — the payment
// model is the three levers, not a sizing knob (design.md Decision 12).
constexpr std::size_t default_diagnostics_ring_capacity = 512;

}  // namespace synsight
