// SPDX-License-Identifier: Apache-2.0

// The entire file body — including the #includes — is wrapped in _WIN32 so
// the translation unit is empty on Linux: verify.sh runs clang-tidy over
// every src/*.cpp and the Windows SDK headers do not exist on this host. An
// empty TU passes the naming gate; the definitions below compile only under
// MSVC on the Windows CI job, where CMake selects this file under WIN32.
#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "etw_stream_source.hpp"

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "diagnostics_trace.hpp"
#include "etw_housekeeping.hpp"
#include "etw_layout_plan.hpp"

namespace synsight::windows10 {

namespace {

// The 1 s housekeeping cadence as a Win32 wait timeout (the Linux consumer's
// reap_interval_ms precedent; design.md "The pipeline").
constexpr DWORD housekeeping_wait_ms =
    static_cast<DWORD>(housekeeping_interval_ns / 1'000'000ULL);
static_assert(housekeeping_interval_ns % 1'000'000ULL == 0,
              "the housekeeping cadence must be a whole number of ms");

// The 16 ProviderGuid bytes of a plan key in lowercase hex. The transport
// stores the GUID in canonical GUID byte order (Data1/Data2/Data3 big-endian,
// Data4 verbatim), so the 32 digits match the manifest's GUID text.
std::string format_guid_bytes(const std::array<std::uint8_t, 16>& bytes) {
  constexpr char hex_digits[] = "0123456789abcdef";
  std::string text;
  text.reserve(bytes.size() * 2);
  for (const std::uint8_t byte : bytes) {
    text.push_back(hex_digits[(byte >> 4) & 0x0f]);
    text.push_back(hex_digits[byte & 0x0f]);
  }
  return text;
}

}  // namespace

EtwStreamSource::EtwStreamSource(
    std::unique_ptr<EtwTransport> transport,
    std::atomic<std::uint64_t>* dropped_total,
    const synsight::detail::DiagnosticsContext* diagnostics, std::uint64_t qpf)
    : transport_(std::move(transport)),
      dropped_total_(dropped_total),
      diagnostics_(diagnostics),
      qpf_(qpf) {}

EtwStreamSource::~EtwStreamSource() {
  close();
}

void EtwStreamSource::set_anchor(std::uint64_t qpc0,
                                 std::uint64_t interrupt_time0_ns) {
  pipeline_.set_anchor(qpc0, interrupt_time0_ns, qpf_);
  anchor_qpc_ = qpc0;
  anchor_interrupt_time_ns_ = interrupt_time0_ns;
  anchor_valid_ = true;
}

std::uint32_t EtwStreamSource::enable_providers() {
  if (transport_ == nullptr) {
    return static_cast<std::uint32_t>(ERROR_INVALID_HANDLE);
  }
  return transport_->enable_providers();
}

bool EtwStreamSource::start() {
  if (transport_ == nullptr) {
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Error, "windows10",
                   "EtwStreamSource::start", "no ETW transport to start");
    return false;
  }
  stop_event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  resume_event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  if (stop_event_ == nullptr || resume_event_ == nullptr) {
    const DWORD error = GetLastError();
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Error, "windows10",
                   "EtwStreamSource::start",
                   "CreateEventW failed: win32=" + std::to_string(error));
    close();  // stops the session (hollow-session guard), frees handles
    return false;
  }
  const std::uint32_t open_error = transport_->open_trace(this);
  if (open_error != 0) {
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Error, "windows10",
                   "EtwStreamSource::start",
                   "OpenTrace failed: win32=" + std::to_string(open_error));
    close();
    return false;
  }
  // The resume prompt (design.md Decision 1 refinement 2 (i)) is best-effort:
  // a registration failure costs latency, not correctness — the 1 s cadence
  // and the suspend predicate still re-anchor.
  const std::uint32_t resume_error =
      transport_->register_resume_notification(resume_event_);
  if (resume_error != 0) {
    SYNSIGHT_TRACE(
        diagnostics_, DiagnosticsSeverity::Warn, "windows10",
        "EtwStreamSource::start",
        "PowerSettingRegisterNotification failed: win32=" +
            std::to_string(resume_error) +
            "; resume re-anchor falls back to the 1 s cadence");
  }
  try {
    collector_thread_ = std::thread([this] { collector_loop(); });
    housekeeping_thread_ = std::thread([this] { housekeeping_loop(); });
  } catch (const std::system_error& error) {
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Error, "windows10",
                   "EtwStreamSource::start",
                   std::string("thread spawn failed: ") + error.what());
    close();
    return false;
  }
  return true;
}

bool EtwStreamSource::next(synsight::detail::BackendRecord& record) {
  std::unique_lock<std::mutex> lock(pending_mutex_);
  pending_cv_.wait(lock, [this] { return !pending_.empty() || closed_; });
  if (!pending_.empty()) {
    record = std::move(pending_.front());
    pending_.pop_front();
    return true;
  }
  return false;  // closed and drained
}

void EtwStreamSource::push_records(
    std::vector<synsight::detail::BackendRecord>& records) {
  if (records.empty()) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    for (synsight::detail::BackendRecord& record : records) {
      pending_.push_back(std::move(record));
    }
  }
  pending_cv_.notify_all();
}

void EtwStreamSource::on_process_event(const ProcessEvent& event,
                                       std::uint64_t qpc) {
  std::lock_guard<std::mutex> lock(pipeline_mutex_);
  pipeline_.ingest_process_event(event, qpc);
}

void EtwStreamSource::on_network_event(const NetworkTaskEvent& event,
                                       std::uint64_t qpc) {
  std::vector<synsight::detail::BackendRecord> records;
  {
    std::lock_guard<std::mutex> lock(pipeline_mutex_);
    pipeline_.ingest_network_event(event, qpc, records);
  }
  push_records(records);  // outside the pipeline lock
}

void EtwStreamSource::on_events_lost(std::uint64_t delta) {
  if (delta == 0) {
    return;
  }
  if (dropped_total_ != nullptr) {
    dropped_total_->fetch_add(delta, std::memory_order_relaxed);
  }
  {
    std::lock_guard<std::mutex> lock(pipeline_mutex_);
    pipeline_.on_events_lost();  // flush the connection table (Decision 3)
  }
  // One record per non-zero delta, outside the lock (design.md Decision 12:
  // the sink is never invoked under a library lock).
  SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "windows10",
                 "EtwStreamSource::on_events_lost",
                 "dropped_os_buffer: ETW reported " + std::to_string(delta) +
                     " lost events; connection table flushed");
}

void EtwStreamSource::on_decode_failure(const EventLayoutPlanKey& key) {
  // One count per failing event: a persistent TDH failure ramps the backend's
  // dropped_os_buffer() counter (SS-9). No pipeline access: unlike
  // on_events_lost this path never flushes the connection table.
  if (dropped_total_ != nullptr) {
    dropped_total_->fetch_add(1, std::memory_order_relaxed);
  }
  if (!seen_decode_failures_.insert(key).second) {
    return;  // one Warn trace per key, not one per event
  }
  SYNSIGHT_TRACE(
      diagnostics_, DiagnosticsSeverity::Warn, "windows10",
      "EtwStreamSource::on_decode_failure",
      "dropped_os_buffer: TDH plan compilation failed for (ProviderGuid=" +
          format_guid_bytes(key.provider_guid) +
          ", EventId=" + std::to_string(key.event_id) +
          ", Version=" + std::to_string(key.version) + ", Is64Bit=" +
          (key.is_64_bit ? "true" : "false") +
          "); event dropped with no record");
}

void EtwStreamSource::collector_loop() {
  const std::uint32_t status = transport_->process_trace();
  if (session_closing_.load(std::memory_order_acquire)) {
    return;  // normal close(): close() marks the source closed after joining
  }
  if (status != 0) {
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "windows10",
                   "EtwStreamSource::collector_loop",
                   "ProcessTrace ended with status=" + std::to_string(status));
  }
  // The consumer ended without a close request (e.g. the session stopped
  // externally): let next() drain and return false rather than block forever.
  {
    std::lock_guard<std::mutex> lock(pending_mutex_);
    closed_ = true;
  }
  pending_cv_.notify_all();
}

void EtwStreamSource::housekeeping_loop() {
  HANDLE waits[2] = {static_cast<HANDLE>(stop_event_),
                     static_cast<HANDLE>(resume_event_)};
  for (;;) {
    const DWORD wait =
        WaitForMultipleObjects(2, waits, FALSE, housekeeping_wait_ms);
    if (wait == WAIT_OBJECT_0) {
      return;  // stop requested
    }
    if (wait == WAIT_FAILED) {
      SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "windows10",
                     "EtwStreamSource::housekeeping_loop",
                     "WaitForMultipleObjects failed: win32=" +
                         std::to_string(GetLastError()));
      return;
    }
    const bool resume_notified = (wait == WAIT_OBJECT_0 + 1);
    const ClockSample sample = read_clock_sample();

    bool reanchored = false;
    const char* reanchor_cause = nullptr;
    std::size_t reaped = 0;
    {
      std::lock_guard<std::mutex> lock(pipeline_mutex_);
      if (resume_notified) {
        // The resume prompt (Decision 1 refinement 2 (i)): re-anchor
        // unconditionally with the fresh pair; spurious display-state
        // notifications only refresh a linear map, never reset the clamp.
        pipeline_.set_anchor(sample.qpc, sample.interrupt_time_ns, qpf_);
        anchor_qpc_ = sample.qpc;
        anchor_interrupt_time_ns_ = sample.interrupt_time_ns;
        anchor_valid_ = true;
        reanchored = true;
        reanchor_cause = "resume notification";
      } else if (anchor_valid_) {
        const ReanchorReason reason = reanchor_reason(
            anchor_qpc_, anchor_interrupt_time_ns_, sample.qpc,
            sample.interrupt_time_ns, qpf_);
        if (reason != ReanchorReason::None) {
          pipeline_.set_anchor(sample.qpc, sample.interrupt_time_ns, qpf_);
          anchor_qpc_ = sample.qpc;
          anchor_interrupt_time_ns_ = sample.interrupt_time_ns;
          reanchored = true;
          reanchor_cause = reason == ReanchorReason::Suspend
                               ? "suspend episode detected"
                               : "1 s cadence";
        }
      }
      reaped = pipeline_.housekeeping(sample.qpc);
    }

    if (reanchored) {
      SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Info, "windows10",
                     "EtwStreamSource::housekeeping_loop",
                     std::string("clock re-anchored (") + reanchor_cause +
                         "): qpc=" + std::to_string(sample.qpc) +
                         " it_ns=" +
                         std::to_string(sample.interrupt_time_ns));
    }
    if (reaped > 0) {
      SYNSIGHT_TRACE_DEBUG(diagnostics_, "windows10",
                           "EtwStreamSource::housekeeping_loop",
                           "reaped " + std::to_string(reaped) +
                               " tombstone entries");
    }
  }
}

void EtwStreamSource::close() {
  {
    std::lock_guard<std::mutex> close_lock(close_mutex_);
    if (close_done_) {
      return;
    }
    session_closing_.store(true, std::memory_order_release);
    if (transport_ != nullptr) {
      transport_->stop_session();  // ControlTrace STOP unblocks ProcessTrace
      transport_->unregister_resume_notification();
    }
    if (stop_event_ != nullptr) {
      SetEvent(static_cast<HANDLE>(stop_event_));  // wake housekeeping
    }
    // Join the owned threads before marking the source closed: the collector
    // callback may still push records as ProcessTrace winds down, and next()
    // must drain them before returning false (the BpfStreamSource contract).
    if (collector_thread_.joinable() &&
        collector_thread_.get_id() != std::this_thread::get_id()) {
      collector_thread_.join();
    }
    if (housekeeping_thread_.joinable() &&
        housekeeping_thread_.get_id() != std::this_thread::get_id()) {
      housekeeping_thread_.join();
    }
    if (stop_event_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(stop_event_));
      stop_event_ = nullptr;
    }
    if (resume_event_ != nullptr) {
      CloseHandle(static_cast<HANDLE>(resume_event_));
      resume_event_ = nullptr;
    }
    {
      std::lock_guard<std::mutex> lock(pending_mutex_);
      closed_ = true;
    }
    close_done_ = true;
  }
  pending_cv_.notify_all();
  // Outside close_mutex_: the teardown trace must not invoke the sink under a
  // library lock (design.md Decision 12).
  SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Info, "windows10",
                 "EtwStreamSource::close",
                 "session torn down: ETW session stopped, threads joined");
}

}  // namespace synsight::windows10

#endif  // _WIN32
