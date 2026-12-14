// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cassert>
#include <string>
#include <utility>

#include <unistd.h>

#include "clock.hpp"
#include "diagnostics_ring.hpp"
#include "synsight/diagnostics.hpp"

namespace synsight::detail {

// The per-monitor diagnostics wiring (design.md Decision 12). MonitorImpl
// owns the context and the ring; the backend receives a pointer to the
// context through the platform seam, so the "linux" module trace points reach
// the same ring and sink. The config fields are captured by value at
// construction, so the runtime gate is one branch on the cached bool.
struct DiagnosticsContext {
  bool enabled{false};  // the runtime gate (cached bool)
  DiagnosticsSeverity min_level{DiagnosticsSeverity::Info};
  DiagnosticsRing* ring{nullptr};  // owned by MonitorImpl, outlives the context
  DiagnosticsSink* sink{nullptr};  // non-owning (MonitorConfig)
};

// The single trace path. The gates evaluate in the design's order —
// compiled-in (the macro arm) → enabled → level passes — and only then the
// clock is read and the record built; the message callable runs last, so a
// gated-out record costs nothing at all, not even a string.
//
// The record is appended to the ring first and the sink is invoked after the
// ring lock is released: the record is in the ring before the sink sees it,
// so a hanging or throwing sink cannot cost the post-mortem artifact
// (design.md Decision 12). Sink exceptions are contained and swallowed —
// SS-8's caller-code isolation applied to the sink — never propagated into a
// library thread.
template <typename MessageFn>
void trace_diagnostics(const DiagnosticsContext* context, DiagnosticsSeverity severity,
                       const char* module_id, const char* function_id,
                       MessageFn&& message) {
  if (context == nullptr || !context->enabled) {
    return;  // disabled: no clock read, no ring append, no sink call
  }
  // The threshold semantics of min_level: a record LESS severe than the
  // threshold is dropped at the trace point. With the enum ordered
  // Error < Warn < Info < Debug < Trace, "less severe" is numerically
  // greater, so the default min_level = Info keeps error/warn/info and
  // drops debug/trace (design.md Decision 12: the default keeps the tail
  // useful instead of rotating incident records out).
  if (severity > context->min_level) {
    return;
  }
  DiagnosticsRecord record;
  record.pid = static_cast<std::int32_t>(::getpid());
  record.tid = static_cast<std::uint64_t>(static_cast<std::int64_t>(::gettid()));
  record.ts_ns = boottime_now_ns();
  record.module_id = module_id;
  record.function_id = function_id;
  record.severity = severity;
  record.message = std::forward<MessageFn>(message)();
  if (context->ring != nullptr) {
    context->ring->append(record);
  }
  if (context->sink != nullptr) {
    try {
      context->sink->receive(record);
    } catch (...) {
      // Contained and swallowed; the record is already in the ring.
    }
  }
}

}  // namespace synsight::detail

// The internal trace macro (design.md Decision 12). The message expression is
// wrapped in a callable and evaluated only after every gate has passed, so a
// gated-out record costs nothing at all. error/warn/info call sites use this
// form and are always compiled in.
#define SYNSIGHT_TRACE(context, severity, module, function, message)           \
  ::synsight::detail::trace_diagnostics(                                       \
      (context), (severity), (module), (function),                             \
      [&]() -> std::string { return (message); })

#ifdef NDEBUG
// The debug/trace arms compile out in release (design.md Decision 12): those
// call sites cost nothing, not even a branch. A min_level below a
// compiled-out level is then a no-op — the runtime threshold never re-pays
// for what the compile step removed.
#define SYNSIGHT_TRACE_DEBUG(context, module, function, message) ((void)0)
#define SYNSIGHT_TRACE_TRACE(context, module, function, message) ((void)0)
#else
#define SYNSIGHT_TRACE_DEBUG(context, module, function, message)                  \
  SYNSIGHT_TRACE(context, ::synsight::DiagnosticsSeverity::Debug, module, function, message)
#define SYNSIGHT_TRACE_TRACE(context, module, function, message)                  \
  SYNSIGHT_TRACE(context, ::synsight::DiagnosticsSeverity::Trace, module, function, message)
#endif

// Debug-assert failures are traced (error) before the assert aborts, and
// compile out in release together with the asserts (design.md Decision 12).
#ifdef NDEBUG
#define SYNSIGHT_DEBUG_ASSERT(context, condition, message) ((void)0)
#else
#define SYNSIGHT_DEBUG_ASSERT(context, condition, message)                       \
  do {                                                                           \
    if (!(condition)) {                                                          \
      ::synsight::detail::trace_diagnostics(                                     \
          (context), ::synsight::DiagnosticsSeverity::Error, "core", __func__,   \
          [&]() -> std::string { return std::string("debug-assert failure: ") + (message); }); \
    }                                                                            \
    assert((condition));                                                         \
  } while (false)
#endif
