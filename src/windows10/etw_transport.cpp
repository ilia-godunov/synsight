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

#include "etw_transport.hpp"

#include <windows.h>
#include <evntcons.h>
#include <evntrace.h>
#include <powrprof.h>
#include <winternl.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <limits>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "etw_layout_plan.hpp"
#include "etw_payload_parser.hpp"
#include "etw_pipeline.hpp"
#include "iphlp_parse.hpp"
#include "tdh_schema_compiler.hpp"

namespace synsight::windows10 {

namespace {

// The private real-time session name: never the shared NT Kernel Logger
// (design.md "The pipeline"; the spike captured through its own logger).
wchar_t session_name[] = L"SynSightEtwSession";

// The session's own GUID. The logger name identifies the session; a stable
// private GUID accompanies WNODE_FLAG_TRACED_GUID as StartTrace examples set.
const GUID session_guid = {0x5d3f2e1c,
                           0x8a4b,
                           0x4c6d,
                           {0x9e, 0x7f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66}};

// The two manifest providers (spike findings; tasks.md 3.1).
//   Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
//   Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const GUID kernel_network_provider_guid = {
    0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
const GUID kernel_process_provider_guid = {
    0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};

// The keyword mask the spike's `logman -p <provider>` enable used: all bits
// set, so every event the manifest tags with a keyword matches (events with
// keyword 0 pass regardless).
constexpr ULONGLONG match_any_keyword_all = 0xFFFFFFFFFFFFFFFFULL;

// GUID_CONSOLE_DISPLAY_STATE {6FE69556-704A-47A0-8F24-C28D936FDA47}: the
// documented power-setting GUID that changes across the suspend/resume
// transition (the display turns off at suspend and back on at resume), so
// PowerSettingRegisterNotification delivers the no-window resume prompt the
// design names (Decision 1 refinement 2 (i)). An ordinary display power
// transition also fires it; a spurious re-anchor is harmless (the map is
// linear and EtwPipeline::set_anchor never resets last_emitted_ns).
const GUID resume_power_setting_guid = {
    0x6fe69556, 0x704a, 0x47a0, {0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47}};

// DEVICE_NOTIFY_CALLBACK (powrprof.h): RecipientHandle is a pointer to a
// DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS. Defined explicitly so the constant is
// not a header-version dependency.
constexpr DWORD device_notify_callback_flag = 2;

constexpr TRACEHANDLE invalid_trace_handle =
    static_cast<TRACEHANDLE>(static_cast<std::uintptr_t>(-1));

// The session property buffer with the trailing logger name (ETW expects the
// name at LoggerNameOffset inside the same allocation as the properties).
// Struct layout keeps the buffer correctly aligned and exactly sized.
struct SessionStorage {
  EVENT_TRACE_PROPERTIES properties;
  wchar_t name[std::size(session_name)];
};
static_assert(offsetof(SessionStorage, name) == sizeof(EVENT_TRACE_PROPERTIES),
              "the logger name must directly follow the properties");

SessionStorage make_session_storage() {
  SessionStorage storage{};
  storage.properties.Wnode.BufferSize =
      static_cast<ULONG>(sizeof(SessionStorage));
  storage.properties.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  storage.properties.Wnode.Guid = session_guid;
  storage.properties.Wnode.ClientContext = 1;  // QPC session clock
  storage.properties.BufferSize = 64;          // KB per session buffer
  storage.properties.FlushTimer = 1;           // seconds: bounds delivery latency
  storage.properties.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
  storage.properties.LoggerNameOffset =
      static_cast<ULONG>(offsetof(SessionStorage, name));
  std::memcpy(storage.name, session_name, sizeof(session_name));
  return storage;
}

// void* is the platform-free opaque slot for both HANDLE and TRACEHANDLE.
void* trace_handle_to_slot(TRACEHANDLE handle) noexcept {
  return reinterpret_cast<void*>(static_cast<std::uintptr_t>(handle));
}

TRACEHANDLE slot_to_trace_handle(void* slot) noexcept {
  return static_cast<TRACEHANDLE>(reinterpret_cast<std::uintptr_t>(slot));
}

bool same_guid(const GUID& lhs, const GUID& rhs) noexcept {
  return std::memcmp(&lhs, &rhs, sizeof(GUID)) == 0;
}

// Canonical 16-byte form of a provider GUID for EventLayoutPlanKey: Data1/
// Data2/Data3 big-endian (network order), Data4 verbatim. The schema compiler
// reverses this mapping when calling TDH (tdh_schema_compiler.cpp).
std::array<std::uint8_t, 16> guid_to_layout_bytes(const GUID& guid) {
  return {
      static_cast<std::uint8_t>((guid.Data1 >> 24) & 0xff),
      static_cast<std::uint8_t>((guid.Data1 >> 16) & 0xff),
      static_cast<std::uint8_t>((guid.Data1 >> 8) & 0xff),
      static_cast<std::uint8_t>(guid.Data1 & 0xff),
      static_cast<std::uint8_t>((guid.Data2 >> 8) & 0xff),
      static_cast<std::uint8_t>(guid.Data2 & 0xff),
      static_cast<std::uint8_t>((guid.Data3 >> 8) & 0xff),
      static_cast<std::uint8_t>(guid.Data3 & 0xff),
      guid.Data4[0],
      guid.Data4[1],
      guid.Data4[2],
      guid.Data4[3],
      guid.Data4[4],
      guid.Data4[5],
      guid.Data4[6],
      guid.Data4[7],
  };
}

std::uint32_t enable_one_provider(TRACEHANDLE session_handle,
                                  const GUID& provider_guid) {
  const ULONG status = EnableTraceEx2(
      session_handle, &provider_guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
      TRACE_LEVEL_VERBOSE, match_any_keyword_all, 0, 0, nullptr);
  return static_cast<std::uint32_t>(status);
}

// The EventRecordCallback thunk: the Win32 callback takes no user parameter,
// so the transport pointer travels in EVENT_RECORD.UserContext (seeded from
// EVENT_TRACE_LOGFILE.Context at open_trace).
VOID WINAPI event_record_thunk(PEVENT_RECORD record) {
  if (record == nullptr) {
    return;
  }
  auto* transport = static_cast<EtwTransport*>(record->UserContext);
  if (transport != nullptr) {
    transport->handle_event_record(record);
  }
}

// The power-setting subscription: DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS must
// stay at a stable address for the whole registration, and the callback
// context points at the enclosing struct so it can reach the event handle.
struct ResumeSubscription {
  DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS parameters{};
  HANDLE event{nullptr};
};

ULONG CALLBACK resume_power_callback(PVOID context, ULONG /*type*/,
                                     PVOID /*setting*/) {
  auto* subscription = static_cast<ResumeSubscription*>(context);
  if (subscription != nullptr && subscription->event != nullptr) {
    // The callback runs on a system thread: it only signals the housekeeping
    // thread (never touches the pipeline), so it returns promptly.
    SetEvent(subscription->event);
  }
  return ERROR_SUCCESS;
}

// The public winternl.h SYSTEM_PROCESS_INFORMATION is a reserved-bytes stub
// (BYTE Reserved1[48] where the real struct keeps WorkingSetPrivateSize
// through KernelTime), so it has no CreateTime member. The real layout — the
// one NtQuerySystemInformation(SystemProcessInformation) writes, stable since
// XP — declares the fields below; the seed needs only the head through
// UniqueProcessId (CreateTime is design.md Decision 4's EPROCESS.CreateTime
// source). The static_asserts pin the x64 offsets so a layout surprise fails
// the build instead of reading the wrong bytes.
struct SystemProcessInfoHead {
  ULONG next_entry_offset;
  ULONG number_of_threads;
  ULONGLONG working_set_private_size;
  ULONG hard_fault_count;
  ULONG number_of_threads_high_watermark;
  ULONGLONG cycle_time;
  LARGE_INTEGER create_time;
  LARGE_INTEGER user_time;
  LARGE_INTEGER kernel_time;
  UNICODE_STRING image_name;
  KPRIORITY base_priority;
  HANDLE unique_process_id;
};
static_assert(offsetof(SystemProcessInfoHead, create_time) == 32,
              "CreateTime must sit at byte 32 (x64 SystemProcessInformation)");
static_assert(offsetof(SystemProcessInfoHead, image_name) == 56,
              "ImageName must sit at byte 56 (x64 SystemProcessInformation)");
static_assert(offsetof(SystemProcessInfoHead, unique_process_id) == 80,
              "UniqueProcessId must sit at byte 80 (x64 SystemProcessInformation)");

}  // namespace

// --- Free functions ----------------------------------------------------------

std::uint64_t query_performance_frequency() noexcept {
  LARGE_INTEGER frequency{};
  if (QueryPerformanceFrequency(&frequency) == 0) {
    return 0;
  }
  return static_cast<std::uint64_t>(frequency.QuadPart);
}

ClockSample read_clock_sample() noexcept {
  LARGE_INTEGER counter{};
  QueryPerformanceCounter(&counter);
  ULONGLONG interrupt_ticks = 0;
  QueryInterruptTime(&interrupt_ticks);
  ClockSample sample;
  sample.qpc = static_cast<std::uint64_t>(counter.QuadPart);
  sample.interrupt_time_ns =
      static_cast<std::uint64_t>(interrupt_ticks) * 100ULL;
  return sample;
}

std::optional<std::size_t> seed_system_processes(EtwPipeline& pipeline) {
  using NtQuerySystemInformationFn =
      NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

  // Resolve the query from ntdll at run time: no ntdll.lib link dependency
  // for one documented call (winternl.h declares the prototype, the link is
  // avoided deliberately).
  const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll == nullptr) {
    return std::nullopt;
  }
  const auto query = reinterpret_cast<NtQuerySystemInformationFn>(
      GetProcAddress(ntdll, "NtQuerySystemInformation"));
  if (query == nullptr) {
    return std::nullopt;
  }

  constexpr NTSTATUS status_success = static_cast<NTSTATUS>(0);
  constexpr NTSTATUS status_info_length_mismatch =
      static_cast<NTSTATUS>(0xC0000004UL);

  ULONG buffer_size = 1U << 20;  // 1 MiB initial; grown on size mismatch
  std::vector<std::uint8_t> buffer;
  bool queried = false;
  for (int attempt = 0; attempt < 8; ++attempt) {
    buffer.resize(buffer_size);
    ULONG returned = 0;
    const NTSTATUS status = query(SystemProcessInformation, buffer.data(),
                                  buffer_size, &returned);
    if (status == status_success) {
      queried = true;
      break;
    }
    if (status != status_info_length_mismatch) {
      return std::nullopt;
    }
    const ULONG grown =
        buffer_size <= std::numeric_limits<ULONG>::max() / 2 ? buffer_size * 2
                                                             : 0;
    const ULONG next = returned > buffer_size ? returned : grown;
    if (next <= buffer_size) {
      return std::nullopt;  // no usable retry size
    }
    buffer_size = next;
  }
  if (!queried) {
    return std::nullopt;
  }

  const auto* base = buffer.data();
  const auto* end = base + buffer.size();
  std::size_t seeded = 0;
  std::size_t offset = 0;
  for (;;) {
    if (offset + sizeof(SystemProcessInfoHead) > buffer.size()) {
      break;
    }
    const auto* info =
        reinterpret_cast<const SystemProcessInfoHead*>(base + offset);
    std::string image_name;
    if (info->image_name.Buffer != nullptr && info->image_name.Length > 0) {
      const auto* text_begin =
          reinterpret_cast<const std::uint8_t*>(info->image_name.Buffer);
      const std::size_t text_bytes = info->image_name.Length;
      if (text_begin >= base && text_begin <= end &&
          text_bytes <= static_cast<std::size_t>(end - text_begin)) {
        const auto* units =
            reinterpret_cast<const std::uint16_t*>(info->image_name.Buffer);
        image_name = utf16le_to_utf8(
            std::span<const std::uint16_t>(units, text_bytes / 2));
      }
    }
    const auto pid = static_cast<std::int32_t>(
        reinterpret_cast<std::uintptr_t>(info->unique_process_id));
    const std::uint64_t create_time =
        static_cast<std::uint64_t>(info->create_time.QuadPart);
    if (create_time != 0) {
      pipeline.seed_process(pid, create_time, std::move(image_name));
      ++seeded;
    }
    if (info->next_entry_offset == 0) {
      break;
    }
    const std::size_t next_offset = offset + info->next_entry_offset;
    if (next_offset <= offset || next_offset >= buffer.size()) {
      break;
    }
    offset = next_offset;
  }
  return seeded;
}

// --- EtwTransport ------------------------------------------------------------

EtwTransport::~EtwTransport() {
  stop_session();
  unregister_resume_notification();
  close_consumer();
}

std::uint32_t EtwTransport::start_session() {
  if (session_active_) {
    return static_cast<std::uint32_t>(ERROR_ALREADY_EXISTS);
  }
  SessionStorage storage = make_session_storage();
  TRACEHANDLE handle = 0;
  ULONG status = StartTraceW(&handle, session_name, &storage.properties);
  if (status == ERROR_ALREADY_EXISTS) {
    // Session hygiene: ETW sessions survive a crashed owner, so a stopped
    // session of this name may linger. Stop it and retry once.
    SessionStorage stale = make_session_storage();
    ControlTraceW(0, session_name, &stale.properties, EVENT_TRACE_CONTROL_STOP);
    handle = 0;
    status = StartTraceW(&handle, session_name, &storage.properties);
  }
  if (status != ERROR_SUCCESS) {
    return static_cast<std::uint32_t>(status);
  }
  session_handle_ = trace_handle_to_slot(handle);
  session_active_ = true;
  return 0;
}

std::uint32_t EtwTransport::enable_providers() {
  if (!session_active_) {
    return static_cast<std::uint32_t>(ERROR_INVALID_HANDLE);
  }
  const TRACEHANDLE handle = slot_to_trace_handle(session_handle_);
  const std::uint32_t network_status =
      enable_one_provider(handle, kernel_network_provider_guid);
  if (network_status != 0) {
    // The hollow-session guard (design.md Decision 5): never leave a session
    // running with providers missing.
    stop_session();
    return network_status;
  }
  const std::uint32_t process_status =
      enable_one_provider(handle, kernel_process_provider_guid);
  if (process_status != 0) {
    stop_session();
    return process_status;
  }
  return 0;
}

void EtwTransport::stop_session() {
  if (!session_active_) {
    return;
  }
  SessionStorage storage = make_session_storage();
  ControlTraceW(slot_to_trace_handle(session_handle_), nullptr,
                &storage.properties, EVENT_TRACE_CONTROL_STOP);
  session_active_ = false;
  session_handle_ = nullptr;
}

std::uint32_t EtwTransport::open_trace(EtwRecordSink* sink) {
  if (sink == nullptr) {
    return static_cast<std::uint32_t>(ERROR_INVALID_PARAMETER);
  }
  if (logfile_ != nullptr || trace_handle_ != nullptr) {
    close_consumer();
  }
  auto* logfile = new (std::nothrow) EVENT_TRACE_LOGFILEW{};
  if (logfile == nullptr) {
    return static_cast<std::uint32_t>(ERROR_NOT_ENOUGH_MEMORY);
  }
  logfile->LoggerName = session_name;
  logfile->ProcessTraceMode =
      PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
  logfile->EventRecordCallback = &event_record_thunk;
  logfile->Context = this;
  logfile_ = logfile;
  sink_ = sink;
  last_events_lost_ = 0;

  const TRACEHANDLE trace = OpenTraceW(logfile);
  if (trace == invalid_trace_handle || trace == 0) {
    const DWORD error = GetLastError();
    sink_ = nullptr;
    delete logfile;
    logfile_ = nullptr;
    return error != ERROR_SUCCESS ? static_cast<std::uint32_t>(error)
                                  : static_cast<std::uint32_t>(ERROR_GEN_FAILURE);
  }
  trace_handle_ = trace_handle_to_slot(trace);
  return 0;
}

std::uint32_t EtwTransport::process_trace() {
  if (trace_handle_ == nullptr) {
    return static_cast<std::uint32_t>(ERROR_INVALID_HANDLE);
  }
  TRACEHANDLE handle = slot_to_trace_handle(trace_handle_);
  const ULONG status = ProcessTrace(&handle, 1, nullptr, nullptr);
  close_consumer();
  return static_cast<std::uint32_t>(status);
}

void EtwTransport::close_consumer() {
  if (trace_handle_ != nullptr) {
    CloseTrace(slot_to_trace_handle(trace_handle_));
    trace_handle_ = nullptr;
  }
  if (logfile_ != nullptr) {
    delete static_cast<EVENT_TRACE_LOGFILEW*>(logfile_);
    logfile_ = nullptr;
  }
  sink_ = nullptr;
}

std::uint32_t EtwTransport::register_resume_notification(void* event_handle) {
  if (event_handle == nullptr) {
    return static_cast<std::uint32_t>(ERROR_INVALID_PARAMETER);
  }
  unregister_resume_notification();
  auto* subscription = new (std::nothrow) ResumeSubscription{};
  if (subscription == nullptr) {
    return static_cast<std::uint32_t>(ERROR_NOT_ENOUGH_MEMORY);
  }
  subscription->event = static_cast<HANDLE>(event_handle);
  subscription->parameters.Callback = &resume_power_callback;
  subscription->parameters.Context = subscription;
  HPOWERNOTIFY registration = nullptr;
  const DWORD status = PowerSettingRegisterNotification(
      &resume_power_setting_guid, device_notify_callback_flag,
      &subscription->parameters, &registration);
  if (status != ERROR_SUCCESS) {
    delete subscription;
    return static_cast<std::uint32_t>(status);
  }
  resume_subscription_ = subscription;
  resume_registration_ = registration;
  return 0;
}

void EtwTransport::unregister_resume_notification() {
  if (resume_registration_ != nullptr) {
    PowerSettingUnregisterNotification(
        static_cast<HPOWERNOTIFY>(resume_registration_));
    resume_registration_ = nullptr;
  }
  if (resume_subscription_ != nullptr) {
    delete static_cast<ResumeSubscription*>(resume_subscription_);
    resume_subscription_ = nullptr;
  }
}

void EtwTransport::handle_event_record(const void* event_record) {
  const auto* record = static_cast<const EVENT_RECORD*>(event_record);
  if (record == nullptr) {
    return;
  }

  // EventsLost (design.md Decision 3): the consumer's logfile carries the
  // session's cumulative lost count. Report the delta BEFORE ingesting this
  // record: a post-loss lifecycle signal (12/13) in hand must survive the
  // flush and rebuild its entry after the loss.
  auto* logfile = static_cast<EVENT_TRACE_LOGFILEW*>(logfile_);
  if (logfile != nullptr) {
    const ULONG lost = logfile->EventsLost;
    if (lost > last_events_lost_) {
      const std::uint64_t delta =
          static_cast<std::uint64_t>(lost - last_events_lost_);
      last_events_lost_ = lost;
      if (sink_ != nullptr) {
        sink_->on_events_lost(delta);
      }
    } else if (lost < last_events_lost_) {
      last_events_lost_ = lost;  // counter reset: never report a wrapped delta
    }
  }
  if (sink_ == nullptr) {
    return;
  }

  const EVENT_HEADER& header = record->EventHeader;
  const auto* raw_payload = static_cast<const std::uint8_t*>(record->UserData);
  const std::span<const std::uint8_t> raw_bytes =
      (raw_payload != nullptr && record->UserDataLength > 0)
          ? std::span<const std::uint8_t>(raw_payload, record->UserDataLength)
          : std::span<const std::uint8_t>();
  const std::span<const std::byte> payload = std::as_bytes(raw_bytes);
  // EVENT_HEADER.TimeStamp is the session clock: QPC in this session mode
  // (Wnode.ClientContext = 1), the domain both providers share (Decision 1).
  const std::uint64_t qpc =
      static_cast<std::uint64_t>(header.TimeStamp.QuadPart);
  const bool is_64_bit = (header.Flags & EVENT_HEADER_FLAG_64_BIT_HEADER) != 0;
  const std::uint8_t version = header.EventDescriptor.Version;

  if (same_guid(header.ProviderId, kernel_process_provider_guid)) {
    // Kernel-Process: EventID 1 = ProcessStart, 2 = ProcessStop (Decision 4),
    // decoded by executing the TDH-compiled plan for this record's key.
    const std::uint16_t event_id = header.EventDescriptor.Id;
    if (event_id != 1 && event_id != 2) {
      return;
    }
    EventLayoutPlanKey key;
    key.provider_guid = guid_to_layout_bytes(kernel_process_provider_guid);
    key.event_id = event_id;
    key.version = version;
    key.is_64_bit = is_64_bit;
    const std::optional<EventLayoutPlan> plan = compile_event_layout_plan(key);
    if (!plan) {
      sink_->on_decode_failure(key);
      return;
    }
    if (const std::optional<ProcessEvent> event =
            decode_process_event(*plan, payload, event_id)) {
      sink_->on_process_event(*event, qpc);
    }
    return;
  }
  if (same_guid(header.ProviderId, kernel_network_provider_guid)) {
    // Kernel-Network: the EventId selects the family and opcode (Decision 3's
    // map); an EventId classified with no opcode (including 15/31 accept-side
    // and 16/32 reconnect, as well as 14/17/18/30/34/49) is consumed with no
    // plan compile and no record.
    const std::uint16_t event_id = header.EventDescriptor.Id;
    const std::optional<NetworkEventClassification> classification =
        classify_network_event(event_id);
    if (!classification || !classification->opcode) {
      return;
    }
    EventLayoutPlanKey key;
    key.provider_guid = guid_to_layout_bytes(kernel_network_provider_guid);
    key.event_id = event_id;
    key.version = version;
    key.is_64_bit = is_64_bit;
    const std::optional<EventLayoutPlan> plan = compile_event_layout_plan(key);
    if (!plan) {
      sink_->on_decode_failure(key);
      return;
    }
    if (const std::optional<NetworkTaskEvent> event =
            decode_network_event(*plan, payload, event_id)) {
      sink_->on_network_event(*event, qpc);
    }
  }
}

}  // namespace synsight::windows10

#endif  // _WIN32
