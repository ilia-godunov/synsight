// SPDX-License-Identifier: Apache-2.0
#pragma once

// The thin Windows-only ETW transport layer (design.md Decisions 1/4/5,
// tasks.md 3.1-3.3): the private real-time session lifecycle (StartTrace /
// EnableTraceEx2 / OpenTrace / ProcessTrace / ControlTrace), the clock reads
// (QueryPerformanceCounter / QueryInterruptTime), the SystemProcessInformation
// seed, the power-setting resume notification, and the EventRecordCallback
// that decodes each record with the slice-1 pure decoders and forwards it to
// an EtwRecordSink.
//
// Platform-free declarations on purpose (the iphlp_transport.hpp pattern):
// no Windows header, no Windows type; HANDLE / TRACEHANDLE values cross as
// void* (the support target is x64, where the 64-bit slot holds both). The
// definitions live in etw_transport.cpp, compiled only under the CMake WIN32
// variable and wrapped in _WIN32 so the TU is empty on Linux (clock_win32.cpp
// precedent). The transport never parses payloads: the decoders are pure, and
// the transport neither owns the pipeline nor the pending deque.

#include <cstddef>
#include <cstdint>
#include <optional>

#include "etw_event_types.hpp"
#include "etw_layout_plan.hpp"

namespace synsight::windows10 {

class EtwPipeline;

// One (QPC, QueryInterruptTime) clock read (design.md Decision 1).
struct ClockSample {
  std::uint64_t qpc{0};
  std::uint64_t interrupt_time_ns{0};
};

// QueryPerformanceFrequency: QPC counts per second (the session's PerfFreq).
// Returns 0 when the call fails (no usable clock).
std::uint64_t query_performance_frequency() noexcept;

// Reads one (QPC, QueryInterruptTime) pair: QueryPerformanceCounter first,
// then QueryInterruptTime (100 ns ticks -> ns), matching the anchor map
// interrupt_ns(t) = IT0 + (t - QPC0) * 1e9 / qpf (design.md Decision 1).
ClockSample read_clock_sample() noexcept;

// Receives the decoded records from the transport's EventRecordCallback on
// the collector thread (the thread blocked in ProcessTrace). Platform-free so
// the stream source can implement it without seeing Windows types.
class EtwRecordSink {
 public:
  virtual ~EtwRecordSink() = default;

  // One Kernel-Process event (EventID 1 = ProcessStart, 2 = ProcessStop),
  // stamped at QPC `qpc` (EVENT_HEADER.TimeStamp in the QPC session clock).
  virtual void on_process_event(const ProcessEvent& event, std::uint64_t qpc) = 0;

  // One Kernel-Network event (TCPIP / UDPIP decoded), stamped at QPC `qpc`.
  virtual void on_network_event(const NetworkTaskEvent& event, std::uint64_t qpc) = 0;

  // The EventsLost delta observed since the previous non-zero delta
  // (design.md Decision 3): the consumer accumulates it into
  // dropped_os_buffer() and flushes the state machine's connection table.
  virtual void on_events_lost(std::uint64_t delta) = 0;

  // One TDH plan-compilation failure for `key` (manifest not loaded, buffer
  // sizing, or a plan the compiler cannot build), invoked once per failing
  // event. The consumer accumulates it into the backend's
  // dropped_os_buffer() counter (SS-9) and traces the first failure per key.
  // Distinct from on_events_lost: it must NOT flush the state machine's
  // connection table.
  virtual void on_decode_failure(const EventLayoutPlanKey& key) = 0;
};

// The ETW session and real-time consumer. Handles are opaque void* slots
// (HANDLE / TRACEHANDLE). One owner: the stream source drives the lifecycle
// (start_session -> enable_providers -> open_trace -> process_trace on the
// collector thread; stop_session from any thread unblocks process_trace).
class EtwTransport {
 public:
  EtwTransport() = default;
  ~EtwTransport();

  EtwTransport(const EtwTransport&) = delete;
  EtwTransport& operator=(const EtwTransport&) = delete;

  // StartTrace: the private real-time session "SynSightEtwSession" with the
  // QPC session clock (Wnode.ClientContext = 1). Returns the Win32 error code
  // (0 = success). A stale session of the same name (a crashed previous owner)
  // is stopped first and the start retried once.
  std::uint32_t start_session();

  // EnableTraceEx2(EVENT_CONTROL_CODE_ENABLE_PROVIDER) for
  // Microsoft-Windows-Kernel-Network and Microsoft-Windows-Kernel-Process.
  // The hollow-session guard (design.md Decision 5): on any failure the
  // session is stopped (ControlTrace(TRACE_CONTROL_STOP)) so no session that
  // reports running with no providers is left behind; the failing Win32
  // error is returned (ERROR_ACCESS_DENIED is the unelevated case).
  std::uint32_t enable_providers();

  // ControlTrace(TRACE_CONTROL_STOP), ending the session and unblocking
  // process_trace(). Idempotent; safe to call from any thread.
  void stop_session();

  // OpenTraceW around the session, with `sink` receiving the decoded records.
  // Must follow start_session(); returns the Win32 error (0 = success). The
  // consumer logfile is owned by the transport (it stays alive until
  // process_trace() returns so the callback can read EventsLost from it).
  std::uint32_t open_trace(EtwRecordSink* sink);

  // Blocks in ProcessTrace until the session stops (stop_session() is the
  // designed unblock), then closes the consumer handle. Returns the
  // ProcessTrace status (0 = success).
  std::uint32_t process_trace();

  // Registers for the suspend/resume power-setting notification
  // (PowerSettingRegisterNotification, DEVICE_NOTIFY_CALLBACK): the
  // notification callback signals `event_handle` (a Win32 auto-reset event)
  // so the housekeeping thread re-anchors promptly after resume
  // (design.md Decision 1 refinement 2 (i)). Best-effort: returns the Win32
  // error (0 = success); the 1 s housekeeping cadence is the backstop.
  std::uint32_t register_resume_notification(void* event_handle);
  void unregister_resume_notification();

  // The EventRecordCallback entry point (internal): decodes one EVENT_RECORD
  // through the pure decoders and dispatches to the sink; reads EventsLost
  // from the consumer logfile first so the connection table is flushed before
  // the record is ingested. Public only because the file-local Win32 callback
  // thunk (which receives no user parameter) must reach it.
  void handle_event_record(const void* event_record);

 private:
  void close_consumer();

  void* session_handle_{nullptr};       // TRACEHANDLE slot of the session
  void* trace_handle_{nullptr};         // TRACEHANDLE slot of OpenTrace
  void* logfile_{nullptr};              // EVENT_TRACE_LOGFILEW*
  void* resume_registration_{nullptr};  // HPOWERNOTIFY
  void* resume_subscription_{nullptr};  // ResumeSubscription* (transport-internal)
  EtwRecordSink* sink_{nullptr};
  std::uint32_t last_events_lost_{0};
  bool session_active_{false};
};

// Seeds the pipeline's process cache from
// NtQuerySystemInformation(SystemProcessInformation): (PID, CreateTime,
// ImageName) for every live process at session start (design.md Decision 4).
// The query symbol is resolved from ntdll at run time (no ntdll link).
// Returns the number of processes seeded, or nullopt when the query failed
// (best-effort: ProcessStart events still populate the cache).
std::optional<std::size_t> seed_system_processes(EtwPipeline& pipeline);

}  // namespace synsight::windows10
