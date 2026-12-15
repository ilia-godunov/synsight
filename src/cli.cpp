// SPDX-License-Identifier: Apache-2.0
// synsight-cli — the diagnostic front end (SS-12, SS-13, design.md
// Decision 10; ADR-0003, ADR-0004, ADR-0005, ADR-0009, ADR-0013).
//
// Four commands, each a thin adapter over the public API:
//   check    read-only probes (BTF, capabilities, sysctls, tracepoints);
//            starts no session
//   snapshot take_snapshot() on stdout, human or JSONL
//   monitor  stream events until SIGINT or --duration; SIGINT follows the
//            ADR-0004 stop contract (request_stop, then stop)
//   sync     start_sync() plus an agreement report: every delivered event is
//            checked against the snapshot under the Decision 5 suppression
//            rule, and identity agreement per record (ADR-0009)
//
// Output contract: machine data on stdout, diagnostics on stderr. JSONL
// mirrors the record structs field-for-field and carries ts_ns, the derived
// wall_ts_ns and the clock anchor (ADR-0003). Exit codes: 0 success (on
// Linux including a degraded PartialCapability start, reported on stderr),
// 1 operational failure (including a stream start failure), 2 usage error,
// 3 unsupported host or privileges (on Linux InsufficientPrivileges or
// BtfNotAvailable; on Windows monitor/sync refused before a session because
// the event stream is windows-v2).

#include "synsight/synsight.hpp"

#include "cli/format_address.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>

#include "windows10_probe.hpp"
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <csignal>
#endif

#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <variant>
#include <vector>

namespace synsight::cli {

constexpr int exit_success = 0;
constexpr int exit_operational_failure = 1;
constexpr int exit_usage_error = 2;
constexpr int exit_unsupported = 3;

constexpr std::chrono::milliseconds stop_timeout{5000};
constexpr std::chrono::milliseconds poll_interval{100};
constexpr std::chrono::seconds default_sync_window{5};
constexpr int max_duration_seconds = 86400;

constexpr std::uint64_t ns_per_second = 1'000'000'000ull;
constexpr std::uint64_t ns_per_millisecond = 1'000'000ull;

#ifndef _WIN32
// Capability bit numbers (capabilities(7)): CAP_BPF=39, CAP_PERFMON=38,
// CAP_NET_ADMIN=12, CAP_DAC_READ_SEARCH=2, CAP_SYS_PTRACE=19.
constexpr std::uint64_t bit_cap_bpf = 1ull << 39;
constexpr std::uint64_t bit_cap_perfmon = 1ull << 38;
constexpr std::uint64_t bit_cap_net_admin = 1ull << 12;
constexpr std::uint64_t bit_cap_dac_read_search = 1ull << 2;
constexpr std::uint64_t bit_cap_sys_ptrace = 1ull << 19;

// SIGINT handling: the handler only sets a flag; the observation loop polls
// it and then walks the ADR-0004 stop contract (request_stop + stop) on the
// main thread.
volatile std::sig_atomic_t sigint_received = 0;
extern "C" void handle_sigint(int /*signal*/) { sigint_received = 1; }
#endif  // _WIN32

enum class OutputFormat { Human, Jsonl };

struct Options {
  OutputFormat format{OutputFormat::Human};
  bool no_trace{false};
  bool help{false};
  bool version{false};
  std::optional<std::string> trace_file;
  std::optional<std::chrono::seconds> duration;
  std::optional<std::chrono::seconds> window;
};

// --- output plumbing ---------------------------------------------------------

// Stdout is written from the main thread and the dispatcher thread (the event
// callback); one line at a time under a mutex, so JSONL lines never
// interleave.
class OutputSink {
 public:
  explicit OutputSink(std::ostream& out) : out_(out) {}

  void write_line(const std::string& line) {
    const std::lock_guard<std::mutex> lock(mutex_);
    out_ << line << '\n';
  }

 private:
  std::mutex mutex_;
  std::ostream& out_;
};

// Minimal JSON object writer: builds one JSON value into a string. The
// library has no JSON dependency (SS-16); the CLI needs only the shapes its
// own records define.
class JsonWriter {
 public:
  void start_object() {
    value_start();
    out_ += '{';
    first_.push_back(true);
    array_.push_back(false);
  }

  void end_object() {
    out_ += '}';
    first_.pop_back();
    array_.pop_back();
  }

  void start_array() {
    value_start();
    out_ += '[';
    first_.push_back(true);
    array_.push_back(true);
  }

  void end_array() {
    out_ += ']';
    first_.pop_back();
    array_.pop_back();
  }

  void key(std::string_view name) {
    if (!first_.back()) {
      out_ += ',';
    }
    first_.back() = false;
    out_ += '"';
    out_ += name;
    out_ += "\":";
  }

  void value_string(std::string_view value) {
    value_start();
    out_ += '"';
    for (const char c : value) {
      switch (c) {
        case '"':
          out_ += "\\\"";
          break;
        case '\\':
          out_ += "\\\\";
          break;
        case '\n':
          out_ += "\\n";
          break;
        case '\r':
          out_ += "\\r";
          break;
        case '\t':
          out_ += "\\t";
          break;
        default:
          if (static_cast<unsigned char>(c) < 0x20u) {
            char escaped[7];
            std::snprintf(escaped, sizeof escaped, "\\u%04x",
                          static_cast<unsigned>(static_cast<unsigned char>(c)));
            out_ += escaped;
          } else {
            out_ += c;
          }
      }
    }
    out_ += '"';
  }

  void value_number(std::uint64_t value) {
    value_start();
    out_ += std::to_string(value);
  }

  void value_signed(std::int64_t value) {
    value_start();
    out_ += std::to_string(value);
  }

  void value_bool(bool value) {
    value_start();
    out_ += value ? "true" : "false";
  }

  void value_null() {
    value_start();
    out_ += "null";
  }

  const std::string& str() const { return out_; }

 private:
  // One separator per member/element. key() emits the comma for object
  // members; value_start() emits it for array elements — a value never
  // follows a value in an object, so the two paths cannot double-separate.
  // It also marks the enclosing level's first slot consumed, so a nested
  // object/array written as a value counts as one.
  void value_start() {
    if (first_.empty()) {
      return;
    }
    if (array_.back() && !first_.back()) {
      out_ += ',';
    }
    first_.back() = false;
  }

  std::string out_;
  std::vector<bool> first_;
  // Whether the current nesting level is an array (values) or an object
  // (key/value pairs); drives where value_start() emits the separator.
  std::vector<bool> array_;
};

// --- names -------------------------------------------------------------------

const char* protocol_name(Protocol protocol) {
  return protocol == Protocol::Tcp ? "Tcp" : "Udp";
}

const char* tcp_state_name(TcpState state) {
  switch (state) {
    case TcpState::Unknown:
      return "Unknown";
    case TcpState::Listen:
      return "Listen";
    case TcpState::SynSent:
      return "SynSent";
    case TcpState::SynReceived:
      return "SynReceived";
    case TcpState::Established:
      return "Established";
    case TcpState::FinWait1:
      return "FinWait1";
    case TcpState::FinWait2:
      return "FinWait2";
    case TcpState::CloseWait:
      return "CloseWait";
    case TcpState::Closing:
      return "Closing";
    case TcpState::LastAck:
      return "LastAck";
    case TcpState::TimeWait:
      return "TimeWait";
    case TcpState::Closed:
      return "Closed";
  }
  return "Unknown";
}

const char* severity_name(DiagnosticsSeverity severity) {
  switch (severity) {
    case DiagnosticsSeverity::Error:
      return "Error";
    case DiagnosticsSeverity::Warn:
      return "Warn";
    case DiagnosticsSeverity::Info:
      return "Info";
    case DiagnosticsSeverity::Debug:
      return "Debug";
    case DiagnosticsSeverity::Trace:
      return "Trace";
  }
  return "Info";
}

const char* error_code_name(ErrorCode code) {
  switch (code) {
    case ErrorCode::Ok:
      return "Ok";
    case ErrorCode::InvalidContext:
      return "InvalidContext";
    case ErrorCode::Timeout:
      return "Timeout";
    case ErrorCode::BtfNotAvailable:
      return "BtfNotAvailable";
    case ErrorCode::InsufficientPrivileges:
      return "InsufficientPrivileges";
    case ErrorCode::PartialCapability:
      return "PartialCapability";
  }
  return "Unknown";
}

std::string completeness_human(Completeness completeness) {
  const auto value = static_cast<unsigned>(completeness);
  if (value == 0) {
    return "complete";
  }
  std::string out;
  const auto add = [&out](const char* name) {
    if (!out.empty()) {
      out += ',';
    }
    out += name;
  };
  if ((value & static_cast<unsigned>(Completeness::AccessDenied)) != 0u) {
    add("access_denied");
  }
  if ((value & static_cast<unsigned>(Completeness::ProcessExited)) != 0u) {
    add("process_exited");
  }
  if ((value & static_cast<unsigned>(Completeness::PartialMetadata)) != 0u) {
    add("partial_metadata");
  }
  if ((value & static_cast<unsigned>(Completeness::NetnsUnavailable)) != 0u) {
    add("netns_unavailable");
  }
  if (out.empty()) {
    out = "unknown(" + std::to_string(value) + ")";
  }
  return out;
}

const char* event_kind_name(const NetworkEvent& event) {
  return std::visit(
      [](const auto& value) {
        using kind = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<kind, TcpConnectAttempt>) {
          return "TcpConnectAttempt";
        } else if constexpr (std::is_same_v<kind, TcpEstablished>) {
          return "TcpEstablished";
        } else if constexpr (std::is_same_v<kind, TcpClose>) {
          return "TcpClose";
        } else if constexpr (std::is_same_v<kind, UdpFlowAnnounced>) {
          return "UdpFlowAnnounced";
        } else {
          return "UdpFlowExpired";
        }
      },
      event);
}

const char* event_kind_human(const NetworkEvent& event) {
  return std::visit(
      [](const auto& value) {
        using kind = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<kind, TcpConnectAttempt>) {
          return "tcp attempt";
        } else if constexpr (std::is_same_v<kind, TcpEstablished>) {
          return "tcp established";
        } else if constexpr (std::is_same_v<kind, TcpClose>) {
          return "tcp close";
        } else if constexpr (std::is_same_v<kind, UdpFlowAnnounced>) {
          return "udp announced";
        } else {
          return "udp expired";
        }
      },
      event);
}

std::uint64_t event_ts_ns(const NetworkEvent& event) {
  return std::visit([](const auto& value) { return value.ts_ns; }, event);
}

const ConnectionInfo& event_connection(const NetworkEvent& event) {
  return std::visit(
      [](const auto& value) -> const ConnectionInfo& { return value.connection; },
      event);
}

// --- formatting --------------------------------------------------------------

std::string format_endpoint(const Endpoint& endpoint) {
  return format_address(endpoint.address) + ':' +
         std::to_string(endpoint.port);
}

// wall = wall_ns + (ts_ns - mono_ns), derived per ADR-0003 — never stored.
std::uint64_t derive_wall_ns(std::uint64_t ts_ns, const ClockAnchor& anchor) {
  return ts_ns >= anchor.mono_ns ? anchor.wall_ns + (ts_ns - anchor.mono_ns)
                                 : anchor.wall_ns;
}

std::string format_wall_ns(std::uint64_t wall_ns) {
  const std::time_t seconds =
      static_cast<std::time_t>(wall_ns / ns_per_second);
  const auto milliseconds =
      static_cast<unsigned>((wall_ns / ns_per_millisecond) % 1000u);
  std::tm broken_down{};
#ifdef _WIN32
  // gmtime_s takes the destination first; Linux gmtime_r takes it second.
  (void)gmtime_s(&broken_down, &seconds);
#else
  gmtime_r(&seconds, &broken_down);
#endif
  // put_time renders from the same broken-down time into a growing stream —
  // the previous snprintf needed between 25 and 77 bytes for a 5-digit year
  // and the fixed 40-byte buffer truncated it (-Wformat-truncation).
  std::ostringstream out;
  out << std::put_time(&broken_down, "%Y-%m-%dT%H:%M:%S") << '.'
      << std::setw(3) << std::setfill('0') << milliseconds << 'Z';
  return out.str();
}

struct HostInfo {
  std::string os;
  std::string kernel;
  std::string arch;
};

#ifdef _WIN32
const HostInfo& host_info() {
  static const HostInfo info = [] {
    HostInfo result;
#if defined(_M_X64)
    result.arch = "x64";
#elif defined(_M_ARM64)
    result.arch = "arm64";
#elif defined(_M_IX86)
    result.arch = "x86";
#else
    result.arch = "unknown";
#endif
    // RtlGetVersion lives in ntdll.dll, which is always loaded; resolving it
    // dynamically keeps ntdll.lib out of the link line (design.md Decision 6:
    // no link library beyond iphlpapi/mincore). The documented signature is
    // NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW); NTSTATUS is LONG and the
    // Win32 API calling convention is WINAPI (__stdcall).
    using RtlGetVersionFn = LONG(WINAPI*)(RTL_OSVERSIONINFOW*);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll != nullptr) {
      const auto proc = GetProcAddress(ntdll, "RtlGetVersion");
      if (proc != nullptr) {
#pragma warning(push)
#pragma warning(disable: 4191)
        const auto rtl_get_version = reinterpret_cast<RtlGetVersionFn>(proc);
#pragma warning(pop)
        RTL_OSVERSIONINFOW version{};
        version.dwOSVersionInfoSize = static_cast<ULONG>(sizeof(version));
        if (rtl_get_version(&version) == 0) {
          result.os = "Windows";
          if (version.dwMajorVersion == 10u && version.dwMinorVersion == 0u) {
            result.os += version.dwBuildNumber >= 22000u ? " 11" : " 10";
          } else {
            result.os += " ";
            result.os += std::to_string(version.dwMajorVersion);
            result.os += ".";
            result.os += std::to_string(version.dwMinorVersion);
          }
          result.kernel = std::to_string(version.dwMajorVersion) + "." +
                          std::to_string(version.dwMinorVersion) + "." +
                          std::to_string(version.dwBuildNumber);
        }
      }
    }
    return result;
  }();
  return info;
}
#else
const HostInfo& host_info() {
  static const HostInfo info = [] {
    HostInfo result;
    struct utsname name {};
    if (uname(&name) == 0) {
      result.os = name.sysname;
      result.kernel = name.release;
      result.arch = name.machine;
    }
    return result;
  }();
  return info;
}
#endif  // _WIN32

void write_json_header(JsonWriter& writer, const ClockAnchor& anchor) {
  const HostInfo& host = host_info();
  writer.start_object();
  writer.key("type");
  writer.value_string("header");
  writer.key("product");
  writer.value_string("synsight-cli");
  writer.key("version");
  writer.value_string(synsight::version());
  writer.key("os");
  writer.value_string(host.os);
  writer.key("kernel");
  writer.value_string(host.kernel);
  writer.key("arch");
  writer.value_string(host.arch);
  writer.key("mono_ns");
  writer.value_number(anchor.mono_ns);
  writer.key("wall_ns");
  writer.value_number(anchor.wall_ns);
  writer.end_object();
}

// --- record writers (JSONL mirrors the structs field-for-field) --------------

void write_address_json(JsonWriter& writer, const IpAddress& address) {
  writer.start_object();
  writer.key("family");
  writer.value_string(address.family == AddressFamily::Ipv4 ? "Ipv4" : "Ipv6");
  writer.key("bytes");
  writer.start_array();
  for (const std::uint8_t byte : address.bytes) {
    writer.value_number(byte);
  }
  writer.end_array();
  writer.end_object();
}

void write_endpoint_json(JsonWriter& writer, const Endpoint& endpoint) {
  writer.start_object();
  writer.key("address");
  write_address_json(writer, endpoint.address);
  writer.key("port");
  writer.value_number(endpoint.port);
  writer.end_object();
}

void write_process_json(JsonWriter& writer, const ProcessInfo& process) {
  writer.start_object();
  writer.key("instance");
  writer.start_object();
  writer.key("pid");
  writer.value_signed(process.instance.pid);
  writer.key("start_time_ns");
  writer.value_number(process.instance.start_time_ns);
  writer.end_object();
  writer.key("exe_path");
  writer.value_string(process.exe_path);
  writer.key("short_name");
  writer.value_string(process.short_name);
  writer.end_object();
}

// The ConnectionInfo fields at the current nesting level (no braces), so the
// snapshot record can mirror ConnectionInfo directly while the event record
// nests it under "connection" like the NetworkEvent struct does.
void write_connection_fields(JsonWriter& writer, const ConnectionInfo& info) {
  writer.key("local");
  write_endpoint_json(writer, info.local);
  writer.key("remote");
  write_endpoint_json(writer, info.remote);
  writer.key("protocol");
  writer.value_string(protocol_name(info.protocol));
  writer.key("tcp_state");
  writer.value_string(tcp_state_name(info.tcp_state));
  writer.key("process");
  write_process_json(writer, info.process);
  writer.key("netns_inode");
  writer.value_number(info.netns_inode);
  writer.key("netns_cookie");
  writer.value_number(info.netns_cookie);
  writer.key("is_container");
  writer.value_bool(info.is_container);
  writer.key("cgroup_id");
  writer.value_number(info.cgroup_id);
  writer.key("is_external");
  writer.value_bool(info.is_external);
  writer.key("completeness");
  writer.value_number(static_cast<unsigned>(info.completeness));
}

void write_connection_json(JsonWriter& writer, const ConnectionInfo& info) {
  writer.start_object();
  write_connection_fields(writer, info);
  writer.end_object();
}

std::string snapshot_record_json(const ConnectionInfo& info) {
  JsonWriter writer;
  writer.start_object();
  writer.key("type");
  writer.value_string("snapshot");
  write_connection_fields(writer, info);
  writer.end_object();
  return writer.str();
}

void write_connection_human(OutputSink& sink, const ConnectionInfo& info) {
  std::string line;
  line += info.protocol == Protocol::Tcp ? "tcp " : "udp ";
  line += info.protocol == Protocol::Tcp ? tcp_state_name(info.tcp_state) : "-";
  line += ' ';
  line += format_endpoint(info.local);
  line += " -> ";
  line += format_endpoint(info.remote);
  line += " pid=" + std::to_string(info.process.instance.pid);
  line += " short=" + info.process.short_name;
  line += " exe=" + info.process.exe_path;
  line += " external=" + (info.is_external ? std::string("yes") : "no");
  line += " completeness=" + completeness_human(info.completeness);
  sink.write_line(line);
}

// --- sync agreement (Decision 5 suppression rule, ADR-0009 identity) ---------

enum class SuppressionVerdict { Consistent, Violation };
enum class IdentityVerdict { Agree, Disagree, Absent };

struct SyncVerdicts {
  SuppressionVerdict suppression{SuppressionVerdict::Consistent};
  IdentityVerdict identity{IdentityVerdict::Absent};
};

// ADR-0009's equivalence rule: match on the (inode, cookie) pair; where only
// one side has a value, match on the value that exists. Per-field: two
// non-zero values must be equal; a zero on either side constrains nothing.
// Both are zero across the PoC, so the pair matches trivially (Decision 5).
bool netns_pair_matches(const ConnectionInfo& left,
                        const ConnectionInfo& right) {
  if (left.netns_inode != 0 && right.netns_inode != 0 &&
      left.netns_inode != right.netns_inode) {
    return false;
  }
  if (left.netns_cookie != 0 && right.netns_cookie != 0 &&
      left.netns_cookie != right.netns_cookie) {
    return false;
  }
  return true;
}

bool same_endpoint(const Endpoint& left, const Endpoint& right) {
  return left.port == right.port && left.address.family == right.address.family &&
         left.address.bytes == right.address.bytes;
}

// The merge key of Decision 5, minus the instance identity: netns pair,
// protocol, four-tuple.
bool same_tuple(const ConnectionInfo& left, const ConnectionInfo& right) {
  return netns_pair_matches(left, right) && left.protocol == right.protocol &&
         same_endpoint(left.local, right.local) &&
         same_endpoint(left.remote, right.remote);
}

// Decision 5: an event is suppressed iff the snapshot already reflects the
// state the event transitions into (keyed by the full merge key, instance
// included); otherwise it is delivered. A delivered event that the rule says
// should have been suppressed is a violation — a boundary duplicate the
// handshake failed to suppress.
SuppressionVerdict check_suppression(const NetworkEvent& event,
                                     const Snapshot& snapshot) {
  return std::visit(
      [&snapshot](const auto& value) {
        using kind = std::decay_t<decltype(value)>;
        // TcpClose and UdpFlowExpired are always delivered (Decision 5): the
        // snapshot cannot show closed, and expiry carries no suppressible
        // transition.
        if constexpr (std::is_same_v<kind, TcpClose> ||
                      std::is_same_v<kind, UdpFlowExpired>) {
          return SuppressionVerdict::Consistent;
        } else {
          const ConnectionInfo& connection = value.connection;
          for (const ConnectionInfo& record : snapshot) {
            if (!same_tuple(connection, record)) {
              continue;
            }
            if (!(connection.process.instance == record.process.instance)) {
              continue;
            }
            if constexpr (std::is_same_v<kind, TcpEstablished>) {
              if (record.tcp_state != TcpState::Established) {
                continue;
              }
            }
            return SuppressionVerdict::Violation;
          }
          return SuppressionVerdict::Consistent;
        }
      },
      event);
}

// ADR-0009: for a record whose tuple matches the snapshot, the two views
// must agree on process identity (pid + quantised start time); a mismatch is
// reported, never silently dropped.
IdentityVerdict check_identity(const ConnectionInfo& connection,
                               const Snapshot& snapshot) {
  bool any_match = false;
  for (const ConnectionInfo& record : snapshot) {
    if (!same_tuple(connection, record)) {
      continue;
    }
    any_match = true;
    if (!(connection.process.instance == record.process.instance)) {
      return IdentityVerdict::Disagree;
    }
  }
  return any_match ? IdentityVerdict::Agree : IdentityVerdict::Absent;
}

const char* suppression_name(SuppressionVerdict verdict) {
  return verdict == SuppressionVerdict::Consistent ? "consistent" : "violation";
}

const char* identity_name(IdentityVerdict verdict) {
  switch (verdict) {
    case IdentityVerdict::Agree:
      return "agree";
    case IdentityVerdict::Disagree:
      return "disagree";
    case IdentityVerdict::Absent:
      return "absent";
  }
  return "absent";
}

// --- event output ------------------------------------------------------------

class EventPrinter {
 public:
  EventPrinter(OutputSink& sink, OutputFormat format, const ClockAnchor& anchor)
      : sink_(sink), format_(format), anchor_(anchor) {}

  void print(const NetworkEvent& event,
             const std::optional<SyncVerdicts>& sync) const {
    if (format_ == OutputFormat::Jsonl) {
      JsonWriter writer;
      writer.start_object();
      writer.key("type");
      writer.value_string("event");
      writer.key("kind");
      writer.value_string(event_kind_name(event));
      writer.key("ts_ns");
      writer.value_number(event_ts_ns(event));
      writer.key("wall_ts_ns");
      writer.value_number(derive_wall_ns(event_ts_ns(event), anchor_));
      writer.key("connection");
      write_connection_json(writer, event_connection(event));
      if (sync.has_value()) {
        writer.key("sync_check");
        writer.start_object();
        writer.key("suppression");
        writer.value_string(suppression_name(sync->suppression));
        writer.key("identity");
        writer.value_string(identity_name(sync->identity));
        writer.end_object();
      }
      writer.end_object();
      sink_.write_line(writer.str());
      return;
    }

    std::string line = "[" + format_wall_ns(derive_wall_ns(
                                event_ts_ns(event), anchor_)) +
                       "] ";
    line += event_kind_human(event);
    line += ' ';
    const ConnectionInfo& connection = event_connection(event);
    line += format_endpoint(connection.local);
    line += " -> ";
    line += format_endpoint(connection.remote);
    line += " pid=" + std::to_string(connection.process.instance.pid);
    line += " short=" + connection.process.short_name;
    line += " exe=" + connection.process.exe_path;
    line += " completeness=" + completeness_human(connection.completeness);
    if (sync.has_value()) {
      line += " sync=";
      line += suppression_name(sync->suppression);
      line += " identity=";
      line += identity_name(sync->identity);
    }
    sink_.write_line(line);
  }

 private:
  OutputSink& sink_;
  OutputFormat format_;
  const ClockAnchor& anchor_;
};

#ifndef _WIN32
// --- host probes (read-only: /proc and /sys, never a session) ----------------

// The probe answers for the process as it will run: with its effective
// credentials, not its real ones. access() consults the real uid/gid and
// reports root-only tracefs files unreadable for a file-capability binary,
// even though open() succeeds with CAP_DAC_READ_SEARCH — exactly the open
// the stream performs at attach. A read-only open is the same read-only
// probe, under the same credential view the consumer uses.
bool file_readable(const char* path) {
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  close(fd);
  return true;
}

std::optional<std::uint64_t> read_sysctl(const char* path) {
  std::ifstream input(path);
  std::int64_t value = 0;
  if (!(input >> value)) {
    return std::nullopt;
  }
  return static_cast<std::uint64_t>(value);
}

struct CapabilityProbe {
  bool cap_bpf{false};
  bool cap_perfmon{false};
  bool cap_net_admin{false};
  bool cap_dac_read_search{false};
  bool cap_sys_ptrace{false};

  // The stream-start prerequisite of the library (ADR-0013, SPEC §7): the
  // minimum that can load and attach anything on this host.
  bool stream_caps() const { return cap_bpf && cap_perfmon; }

  // The snapshot works without any caps; these two make its attribution
  // complete rather than marked (SPEC §7).
  bool full_attribution() const { return cap_dac_read_search && cap_sys_ptrace; }
};

std::optional<CapabilityProbe> probe_capabilities() {
  std::ifstream input("/proc/self/status");
  std::string line;
  while (std::getline(input, line)) {
    if (line.rfind("CapEff:", 0) != 0) {
      continue;
    }
    const auto hex_begin = line.find_first_not_of(" \t", 7);
    if (hex_begin == std::string::npos) {
      return std::nullopt;
    }
    std::uint64_t effective = 0;
    const char* const data = line.data() + hex_begin;
    const char* const end = line.data() + line.size();
    const auto [ptr, error] =
        std::from_chars(data, end, effective, 16);
    if (error != std::errc{}) {
      return std::nullopt;
    }
    (void)ptr;
    CapabilityProbe caps;
    caps.cap_bpf = (effective & bit_cap_bpf) != 0;
    caps.cap_perfmon = (effective & bit_cap_perfmon) != 0;
    caps.cap_net_admin = (effective & bit_cap_net_admin) != 0;
    caps.cap_dac_read_search = (effective & bit_cap_dac_read_search) != 0;
    caps.cap_sys_ptrace = (effective & bit_cap_sys_ptrace) != 0;
    return caps;
  }
  return std::nullopt;
}

enum class TracepointState { Present, Unreadable, Absent };

const char* tracepoint_state_name(TracepointState state) {
  switch (state) {
    case TracepointState::Present: return "present";
    case TracepointState::Unreadable: return "unreadable";
    case TracepointState::Absent: return "absent";
  }
  return "absent";
}

// Distinguishes "present but not readable" (EACCES/EPERM — the tracefs is
// mounted root-only, or perms are tightened) from "confirmed absent"
// (ENOENT/ENOTDIR). open() consults effective credentials, so a
// file-capability binary sees what attach would see.
TracepointState probe_tracepoint_id(const std::string& path) {
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    close(fd);
    return TracepointState::Present;
  }
  if (errno == EACCES || errno == EPERM) {
    return TracepointState::Unreadable;
  }
  return TracepointState::Absent;
}

struct TracepointProbe {
  TracepointState sock_inet_sock_set_state{TracepointState::Absent};
  TracepointState sched_process_exec{TracepointState::Absent};
  TracepointState sched_process_exit{TracepointState::Absent};

  bool all() const {
    return sock_inet_sock_set_state == TracepointState::Present &&
           sched_process_exec == TracepointState::Present &&
           sched_process_exit == TracepointState::Present;
  }
};

TracepointProbe probe_tracepoints(const char* tracefs_root) {
  TracepointProbe probe;
  const std::string root = tracefs_root;
  probe.sock_inet_sock_set_state =
      probe_tracepoint_id(root + "/events/sock/inet_sock_set_state/id");
  probe.sched_process_exec =
      probe_tracepoint_id(root + "/events/sched/sched_process_exec/id");
  probe.sched_process_exit =
      probe_tracepoint_id(root + "/events/sched/sched_process_exit/id");
  return probe;
}

struct HostProbe {
  bool btf{false};
  CapabilityProbe capabilities;
  std::optional<std::uint64_t> unprivileged_bpf_disabled;
  std::optional<std::uint64_t> perf_event_paranoid;
  TracepointProbe tracepoints;
};

HostProbe probe_host() {
  HostProbe probe;
  probe.btf = file_readable("/sys/kernel/btf/vmlinux");
  if (const auto caps = probe_capabilities()) {
    probe.capabilities = *caps;
  }
  probe.unprivileged_bpf_disabled =
      read_sysctl("/proc/sys/kernel/unprivileged_bpf_disabled");
  probe.perf_event_paranoid =
      read_sysctl("/proc/sys/kernel/perf_event_paranoid");
  // tracefs is mounted at either location depending on the distribution.
  const char* tracefs_root =
      file_readable("/sys/kernel/tracing") ? "/sys/kernel/tracing"
                                           : "/sys/kernel/debug/tracing";
  probe.tracepoints = probe_tracepoints(tracefs_root);
  return probe;
}

// The read-only probe verdict that check reports in place of a live start:
// BTF presence, the capability set, and required tracepoint availability
// (the sysctls are carried alongside in the report). It is not in general a
// literal prediction of the ErrorCode start() will return — the two can name
// different causes for the same host state. The library's stream_prerequisite
// is BTF + CAP_BPF + CAP_PERFMON, and its grade_attach collapses a missing
// required tracepoint into InsufficientPrivileges: on a host that passes
// the earlier probes, check reports TracepointsUnavailable where start()
// would report InsufficientPrivileges.
std::string stream_unavailable_reason(const HostProbe& probe) {
  if (!probe.btf) {
    return "BtfNotAvailable";
  }
  if (!probe.capabilities.stream_caps()) {
    return "InsufficientPrivileges";
  }
  if (!probe.tracepoints.all()) {
    return "TracepointsUnavailable";
  }
  return "";
}
#endif  // _WIN32

// --- check -------------------------------------------------------------------

const char* yes_no(bool value) { return value ? "yes" : "no"; }

#ifndef _WIN32
void write_check_record_json(OutputSink& sink, std::string_view subsystem,
                             bool supported, std::string_view reason,
                             const HostProbe& probe) {
  JsonWriter writer;
  writer.start_object();
  writer.key("type");
  writer.value_string("check");
  writer.key("subsystem");
  writer.value_string(subsystem);
  writer.key("supported");
  writer.value_bool(supported);
  if (subsystem == "snapshot") {
    writer.key("full_attribution");
    writer.value_bool(probe.capabilities.full_attribution());
  }
  if (!reason.empty()) {
    writer.key("reason");
    writer.value_string(reason);
  }
  if (subsystem == "stream") {
    writer.key("probes");
    writer.start_object();
    writer.key("btf");
    writer.value_bool(probe.btf);
    writer.key("cap_bpf");
    writer.value_bool(probe.capabilities.cap_bpf);
    writer.key("cap_perfmon");
    writer.value_bool(probe.capabilities.cap_perfmon);
    writer.key("cap_net_admin");
    writer.value_bool(probe.capabilities.cap_net_admin);
    writer.key("cap_dac_read_search");
    writer.value_bool(probe.capabilities.cap_dac_read_search);
    writer.key("cap_sys_ptrace");
    writer.value_bool(probe.capabilities.cap_sys_ptrace);
    writer.key("unprivileged_bpf_disabled");
    if (probe.unprivileged_bpf_disabled.has_value()) {
      writer.value_number(*probe.unprivileged_bpf_disabled);
    } else {
      writer.value_null();
    }
    writer.key("perf_event_paranoid");
    if (probe.perf_event_paranoid.has_value()) {
      writer.value_number(*probe.perf_event_paranoid);
    } else {
      writer.value_null();
    }
    writer.key("tracepoints");
    writer.start_object();
    writer.key("sock:inet_sock_set_state");
    writer.value_string(tracepoint_state_name(probe.tracepoints.sock_inet_sock_set_state));
    writer.key("sched:sched_process_exec");
    writer.value_string(tracepoint_state_name(probe.tracepoints.sched_process_exec));
    writer.key("sched:sched_process_exit");
    writer.value_string(tracepoint_state_name(probe.tracepoints.sched_process_exit));
    writer.end_object();
    writer.end_object();
  }
  writer.end_object();
  sink.write_line(writer.str());
}
#endif  // _WIN32

#ifdef _WIN32
// Windows check records keep the Linux check shape (type/subsystem/supported
// plus reason when unsupported) and omit the Linux-only probe fields.
void write_windows_check_record_json(OutputSink& sink,
                                     std::string_view subsystem, bool supported,
                                     std::string_view reason) {
  JsonWriter writer;
  writer.start_object();
  writer.key("type");
  writer.value_string("check");
  writer.key("subsystem");
  writer.value_string(subsystem);
  writer.key("supported");
  writer.value_bool(supported);
  if (!reason.empty()) {
    writer.key("reason");
    writer.value_string(reason);
  }
  writer.end_object();
  sink.write_line(writer.str());
}
#endif  // _WIN32

int run_check(const Options& options) {
#ifdef _WIN32
  const windows10::Windows10Probe probe = windows10::probe_windows10();
  const bool snapshot_supported = probe.snapshot_supported;
  const bool stream_supported = probe.stream_supported;
  // The agreed stream-absence convention (proposal Open Questions, design.md
  // Decision 6): the stream does not exist on Windows until windows-v2.
  const std::string stream_reason =
      stream_supported ? std::string() : std::string("InsufficientPrivileges");

  if (options.format == OutputFormat::Jsonl) {
    OutputSink sink(std::cout);
    write_windows_check_record_json(sink, "snapshot", snapshot_supported, "");
    write_windows_check_record_json(sink, "stream", stream_supported,
                                    stream_reason);
    return exit_success;
  }

  std::cout << "elevated: "
            << (probe.token_query_ok ? yes_no(probe.elevated) : "unknown")
            << '\n';
  std::cout << "iphlp: "
            << (probe.iphlp_available ? "available" : "unavailable") << '\n';
  std::cout << "snapshot: "
            << (snapshot_supported ? "supported" : "unsupported") << '\n';
  std::cout << "stream: "
            << (stream_supported ? std::string("available")
                                 : "unavailable (" + stream_reason + ")")
            << '\n';
  return exit_success;
#else
  const HostProbe probe = probe_host();
  const std::string stream_reason = stream_unavailable_reason(probe);
  const bool stream_supported = stream_reason.empty();

  if (options.format == OutputFormat::Jsonl) {
    OutputSink sink(std::cout);
    write_check_record_json(sink, "snapshot", true, "", probe);
    write_check_record_json(sink, "stream", stream_supported, stream_reason,
                            probe);
    return exit_success;
  }

  std::cout << "btf: " << (probe.btf ? "present (/sys/kernel/btf/vmlinux)"
                                     : "absent — host outside the support "
                                       "range (ADR-0013)")
            << '\n';
  std::cout << "capabilities: cap_bpf=" << yes_no(probe.capabilities.cap_bpf)
            << " cap_perfmon=" << yes_no(probe.capabilities.cap_perfmon)
            << " cap_net_admin=" << yes_no(probe.capabilities.cap_net_admin)
            << " cap_dac_read_search="
            << yes_no(probe.capabilities.cap_dac_read_search)
            << " cap_sys_ptrace=" << yes_no(probe.capabilities.cap_sys_ptrace)
            << '\n';
  std::cout << "sysctls: unprivileged_bpf_disabled="
            << (probe.unprivileged_bpf_disabled
                    ? std::to_string(*probe.unprivileged_bpf_disabled)
                    : std::string("unknown"))
            << " perf_event_paranoid="
            << (probe.perf_event_paranoid
                    ? std::to_string(*probe.perf_event_paranoid)
                    : std::string("unknown"))
            << '\n';
  std::cout << "tracepoints: sock:inet_sock_set_state="
            << tracepoint_state_name(probe.tracepoints.sock_inet_sock_set_state)
            << " sched:sched_process_exec="
            << tracepoint_state_name(probe.tracepoints.sched_process_exec)
            << " sched:sched_process_exit="
            << tracepoint_state_name(probe.tracepoints.sched_process_exit)
            << '\n';
  std::cout << "snapshot: supported";
  if (!probe.capabilities.full_attribution()) {
    std::cout << " (full attribution: no — missing cap_dac_read_search/"
                 "cap_sys_ptrace; records carry completeness marks, SS-2)";
  }
  std::cout << '\n';
  std::cout << "stream: "
            << (stream_supported ? std::string("available")
                                 : "unavailable (" + stream_reason + ")")
            << '\n';
  return exit_success;
#endif  // _WIN32
}

// --- snapshot ----------------------------------------------------------------

int run_snapshot(const Options& options) {
  // A Monitor is needed to reach take_snapshot(); it is never started, so no
  // session exists (ADR-0010: the snapshot consults only the backend).
  Monitor monitor(MonitorConfig([](const NetworkEvent&) {}));
  Snapshot snapshot;
  const ErrorCode code = monitor.take_snapshot(snapshot);
  if (code != ErrorCode::Ok) {
    std::fprintf(stderr, "synsight-cli: snapshot failed: %s\n",
                 error_code_name(code));
    return exit_operational_failure;
  }

  OutputSink sink(std::cout);
  if (options.format == OutputFormat::Jsonl) {
    for (const ConnectionInfo& info : snapshot) {
      sink.write_line(snapshot_record_json(info));
    }
  } else {
    std::cout << "snapshot: " << snapshot.size() << " connection"
              << (snapshot.size() == 1 ? "" : "s") << '\n';
    for (const ConnectionInfo& info : snapshot) {
      write_connection_human(sink, info);
    }
  }
  return exit_success;
}

// --- monitor / sync ----------------------------------------------------------

#ifndef _WIN32
void install_sigint_handler() {
  std::signal(SIGINT, handle_sigint);
}

// One iteration of the observation loop: SIGINT, the configured duration and
// a self-terminated session all end the run through the same exit.
bool observation_done(const Monitor& monitor,
                      const std::optional<std::chrono::seconds>& duration,
                      const std::chrono::steady_clock::time_point& deadline) {
  if (sigint_received != 0 || !monitor.is_running()) {
    return true;
  }
  if (duration.has_value()) {
    return std::chrono::steady_clock::now() >= deadline;
  }
  return false;
}
#endif  // _WIN32

int refuse_stream_start(std::string_view command, ErrorCode code) {
  if (code == ErrorCode::BtfNotAvailable) {
    std::fprintf(stderr,
                 "synsight-cli: %.*s: start refused: BtfNotAvailable — the "
                 "host has no /sys/kernel/btf/vmlinux and is outside the "
                 "support range (ADR-0013, SS-14)\n",
                 static_cast<int>(command.size()), command.data());
    return exit_unsupported;
  }
  if (code == ErrorCode::InsufficientPrivileges) {
    std::fprintf(stderr,
                 "synsight-cli: %.*s: start refused: InsufficientPrivileges "
                 "— the event stream needs the capability set (CAP_BPF, "
                 "CAP_PERFMON, ...); apply scripts/apply-caps.sh build "
                 "(ADR-0005, SPEC §7)\n",
                 static_cast<int>(command.size()), command.data());
    return exit_unsupported;
  }
  std::fprintf(stderr, "synsight-cli: %.*s: start failed: %s\n",
               static_cast<int>(command.size()), command.data(),
               error_code_name(code));
  return exit_operational_failure;
}

// A degraded start still runs (ADR-0013): warn on stderr, exit 0. The detail
// comes from the diagnostics ring — the linux/attach record carries the taken
// attach path (Decision 12) — or falls back to a generic note when the trace
// is disabled.
std::optional<std::string> degraded_detail(const Monitor& monitor) {
  for (const DiagnosticsRecord& record : monitor.diagnostics()) {
    if (record.module_id == "linux" && record.function_id == "attach" &&
        (record.severity == DiagnosticsSeverity::Warn ||
         record.severity == DiagnosticsSeverity::Error)) {
      return record.message;
    }
  }
  return std::nullopt;
}

void warn_degraded_start(std::string_view command, const Monitor& monitor,
                         bool diagnostics_enabled) {
  const auto detail = degraded_detail(monitor);
  if (detail.has_value()) {
    std::fprintf(stderr, "synsight-cli: warning: %.*s started degraded "
                         "(PartialCapability): %s\n",
                 static_cast<int>(command.size()), command.data(),
                 detail->c_str());
  } else if (diagnostics_enabled) {
    std::fprintf(stderr, "synsight-cli: warning: %.*s started degraded "
                         "(PartialCapability); the trace carries no attach "
                         "detail\n",
                 static_cast<int>(command.size()), command.data());
  } else {
    std::fprintf(stderr,
                 "synsight-cli: warning: %.*s started degraded "
                 "(PartialCapability); run without --no-trace for the attach "
                 "path\n",
                 static_cast<int>(command.size()), command.data());
  }
}

std::unique_ptr<std::ofstream> open_trace_file(const Options& options) {
  if (!options.trace_file.has_value()) {
    return nullptr;
  }
  auto file = std::make_unique<std::ofstream>(*options.trace_file);
  if (!file->is_open()) {
    std::fprintf(stderr, "synsight-cli: cannot open trace file: %s\n",
                 options.trace_file->c_str());
    return nullptr;
  }
  return file;
}

void write_stats_json(OutputSink& sink, const Stats& stats,
                      const ClockAnchor& anchor) {
  JsonWriter writer;
  writer.start_object();
  writer.key("type");
  writer.value_string("stats");
  writer.key("dropped_os_buffer");
  writer.value_number(stats.dropped_os_buffer);
  writer.key("dropped_internal_queue");
  writer.value_number(stats.dropped_internal_queue);
  writer.key("tcp_connect_attempt_delivered");
  writer.value_number(stats.tcp_connect_attempt_delivered);
  writer.key("tcp_established_delivered");
  writer.value_number(stats.tcp_established_delivered);
  writer.key("tcp_close_delivered");
  writer.value_number(stats.tcp_close_delivered);
  writer.key("udp_flow_announced_delivered");
  writer.value_number(stats.udp_flow_announced_delivered);
  writer.key("udp_flow_expired_delivered");
  writer.value_number(stats.udp_flow_expired_delivered);
  writer.key("callback_exceptions");
  writer.value_number(stats.callback_exceptions);
  writer.key("anchor");
  writer.start_object();
  writer.key("mono_ns");
  writer.value_number(anchor.mono_ns);
  writer.key("wall_ns");
  writer.value_number(anchor.wall_ns);
  writer.end_object();
  writer.end_object();
  sink.write_line(writer.str());
}

void write_stats_human(std::string_view command, const Stats& stats,
                       const ClockAnchor& anchor) {
  const std::uint64_t delivered = stats.tcp_connect_attempt_delivered +
                                  stats.tcp_established_delivered +
                                  stats.tcp_close_delivered +
                                  stats.udp_flow_announced_delivered +
                                  stats.udp_flow_expired_delivered;
  std::cout << command << ": delivered=" << delivered
            << " (attempt=" << stats.tcp_connect_attempt_delivered
            << " established=" << stats.tcp_established_delivered
            << " close=" << stats.tcp_close_delivered
            << " udp_announced=" << stats.udp_flow_announced_delivered
            << " udp_expired=" << stats.udp_flow_expired_delivered << ")"
            << " dropped_os_buffer=" << stats.dropped_os_buffer
            << " dropped_internal_queue=" << stats.dropped_internal_queue
            << " callback_exceptions=" << stats.callback_exceptions << '\n';
  std::cout << "clock anchor: mono_ns=" << anchor.mono_ns
            << " wall_ns=" << anchor.wall_ns << '\n';
}

// The JSONL trace dump (Decision 12): a header record carrying the clock
// anchor plus product/version/os/arch, then one record per ring entry,
// mirroring DiagnosticsRecord. scripts/trace-humanize.py consumes it.
void dump_trace(const Monitor& monitor, const ClockAnchor& anchor,
                std::ostream& out) {
  JsonWriter header;
  write_json_header(header, anchor);
  out << header.str() << '\n';
  for (const DiagnosticsRecord& record : monitor.diagnostics()) {
    JsonWriter writer;
    writer.start_object();
    writer.key("type");
    writer.value_string("trace");
    writer.key("pid");
    writer.value_signed(record.pid);
    writer.key("tid");
    writer.value_number(record.tid);
    writer.key("ts_ns");
    writer.value_number(record.ts_ns);
    writer.key("module_id");
    writer.value_string(record.module_id);
    writer.key("function_id");
    writer.value_string(record.function_id);
    writer.key("severity");
    writer.value_string(severity_name(record.severity));
    writer.key("message");
    writer.value_string(record.message);
    writer.end_object();
    out << writer.str() << '\n';
  }
}

// Shared tail of monitor/sync: the ADR-0004 stop contract after the
// observation loop, the stats, and the trace dump.
int finish_session(std::string_view command, Monitor& monitor,
                   const Options& options, std::ofstream* trace_file) {
  monitor.request_stop();
  const ErrorCode stop_code = monitor.stop(stop_timeout);
  if (stop_code == ErrorCode::Timeout) {
    std::fprintf(stderr,
                 "synsight-cli: %.*s: stop timed out after %lld ms — the "
                 "monitor is still stopping (ADR-0004)\n",
                 static_cast<int>(command.size()), command.data(),
                 static_cast<long long>(stop_timeout.count()));
    return exit_operational_failure;
  }

  const Stats stats = monitor.stats();
  const ClockAnchor anchor = monitor.clock_anchor();  // refreshed per tick
  OutputSink sink(std::cout);
  if (options.format == OutputFormat::Jsonl) {
    write_stats_json(sink, stats, anchor);
  } else {
    write_stats_human(command, stats, anchor);
  }

  if (!options.no_trace) {
    if (trace_file != nullptr) {
      dump_trace(monitor, anchor, *trace_file);
    } else {
      dump_trace(monitor, anchor, std::cerr);
    }
  }
  return exit_success;
}

// The monitor/sync event callback: writes one line per event, applying the
// sync verdicts when a sync session asked for them.
void handle_event(EventPrinter& printer, const NetworkEvent& event,
                  const Snapshot* snapshot,
                  std::atomic<std::uint64_t>* events,
                  std::atomic<std::uint64_t>* violations,
                  std::atomic<std::uint64_t>* disagreements) {
  std::optional<SyncVerdicts> verdicts;
  if (snapshot != nullptr) {
    SyncVerdicts result;
    result.suppression = check_suppression(event, *snapshot);
    result.identity = check_identity(event_connection(event), *snapshot);
    if (events != nullptr) {
      events->fetch_add(1, std::memory_order_relaxed);
    }
    if (result.suppression == SuppressionVerdict::Violation &&
        violations != nullptr) {
      violations->fetch_add(1, std::memory_order_relaxed);
    }
    if (result.identity == IdentityVerdict::Disagree &&
        disagreements != nullptr) {
      disagreements->fetch_add(1, std::memory_order_relaxed);
    }
    verdicts = result;
  }
  printer.print(event, verdicts);
}

int run_monitor(const Options& options) {
#ifdef _WIN32
  (void)options;
  // The event stream is windows-v2; refuse before constructing a Monitor or
  // touching a trace file (windows-v1 cli delta spec).
  std::fprintf(stderr,
               "synsight-cli: monitor: unsupported: the event stream does not "
               "exist on Windows (windows-v2)\n");
  return exit_unsupported;
#else
  // The trace file is opened up front (I/O errors are an operational
  // failure before the session starts) and only when tracing is on:
  // --no-trace skips the dump entirely, so no file is created.
  std::unique_ptr<std::ofstream> trace_file;
  if (!options.no_trace) {
    trace_file = open_trace_file(options);
    if (options.trace_file.has_value() && trace_file == nullptr) {
      return exit_operational_failure;
    }
  }

  OutputSink sink(std::cout);
  // The anchor is filled from the monitor before start and captured by
  // reference: every event timestamp derives from it (ADR-0003), and the
  // stats tick at the end refreshes it.
  ClockAnchor anchor{};
  EventPrinter printer(sink, options.format, anchor);
  MonitorConfig session_config(
      [&printer](const NetworkEvent& event) { printer.print(event, std::nullopt); });
  session_config.diagnostics_enabled = !options.no_trace;
  Monitor session(std::move(session_config));
  anchor = session.clock_anchor();

  const ErrorCode start_code = session.start();
  if (start_code == ErrorCode::PartialCapability) {
    warn_degraded_start("monitor", session, !options.no_trace);
  } else if (start_code != ErrorCode::Ok) {
    return refuse_stream_start("monitor", start_code);
  }

  if (options.format == OutputFormat::Jsonl) {
    JsonWriter header;
    write_json_header(header, anchor);
    sink.write_line(header.str());
  } else {
    std::fprintf(stderr,
                 "synsight-cli: monitor: session started; stop with SIGINT%s\n",
                 options.duration.has_value() ? " or --duration" : "");
  }

  install_sigint_handler();
  const std::chrono::steady_clock::time_point deadline =
      std::chrono::steady_clock::now() +
      options.duration.value_or(std::chrono::seconds{0});
  while (!observation_done(session, options.duration, deadline)) {
    std::this_thread::sleep_for(poll_interval);
  }

  return finish_session("monitor", session, options, trace_file.get());
#endif  // _WIN32
}

void write_sync_report_json(OutputSink& sink,
                            const std::uint64_t snapshot_records,
                            const std::atomic<std::uint64_t>& events,
                            const std::atomic<std::uint64_t>& violations,
                            const std::atomic<std::uint64_t>& disagreements,
                            const std::chrono::seconds& window) {
  JsonWriter writer;
  writer.start_object();
  writer.key("type");
  writer.value_string("sync_report");
  writer.key("window_seconds");
  writer.value_number(static_cast<std::uint64_t>(window.count()));
  writer.key("snapshot_records");
  writer.value_number(snapshot_records);
  writer.key("events_observed");
  writer.value_number(events.load(std::memory_order_relaxed));
  writer.key("suppression_violations");
  writer.value_number(violations.load(std::memory_order_relaxed));
  writer.key("identity_disagreements");
  writer.value_number(disagreements.load(std::memory_order_relaxed));
  writer.key("agreement");
  writer.value_bool(violations.load(std::memory_order_relaxed) == 0 &&
                    disagreements.load(std::memory_order_relaxed) == 0);
  writer.end_object();
  sink.write_line(writer.str());
}

bool sync_agrees(const std::atomic<std::uint64_t>& violations,
                 const std::atomic<std::uint64_t>& disagreements) {
  return violations.load(std::memory_order_relaxed) == 0 &&
         disagreements.load(std::memory_order_relaxed) == 0;
}

int run_sync(const Options& options) {
#ifdef _WIN32
  (void)options;
  // The event stream is windows-v2; refuse before constructing a Monitor or
  // touching a trace file (windows-v1 cli delta spec).
  std::fprintf(stderr,
               "synsight-cli: sync: unsupported: the event stream does not "
               "exist on Windows (windows-v2)\n");
  return exit_unsupported;
#else
  std::unique_ptr<std::ofstream> trace_file;
  if (!options.no_trace) {
    trace_file = open_trace_file(options);
    if (options.trace_file.has_value() && trace_file == nullptr) {
      return exit_operational_failure;
    }
  }

  Snapshot snapshot;
  std::atomic<std::uint64_t> events{0};
  std::atomic<std::uint64_t> violations{0};
  std::atomic<std::uint64_t> disagreements{0};
  OutputSink sink(std::cout);
  ClockAnchor anchor{};
  EventPrinter printer(sink, options.format, anchor);

  MonitorConfig session_config([&](const NetworkEvent& event) {
    handle_event(printer, event, &snapshot, &events, &violations,
                 &disagreements);
  });
  session_config.diagnostics_enabled = !options.no_trace;
  Monitor session(std::move(session_config));
  anchor = session.clock_anchor();

  const ErrorCode start_code = session.start_sync(snapshot);
  if (start_code == ErrorCode::PartialCapability) {
    warn_degraded_start("sync", session, !options.no_trace);
  } else if (start_code != ErrorCode::Ok) {
    return refuse_stream_start("sync", start_code);
  }

  if (options.format == OutputFormat::Jsonl) {
    JsonWriter header;
    write_json_header(header, anchor);
    sink.write_line(header.str());
    for (const ConnectionInfo& info : snapshot) {
      sink.write_line(snapshot_record_json(info));
    }
  } else {
    std::cout << "sync: initial snapshot: " << snapshot.size() << " connection"
              << (snapshot.size() == 1 ? "" : "s") << '\n';
    for (const ConnectionInfo& info : snapshot) {
      write_connection_human(sink, info);
    }
    std::fprintf(stderr,
                 "synsight-cli: sync: handshake complete; observing%s\n",
                 options.window.has_value() ? " (--window)" : "");
  }

  install_sigint_handler();
  const std::chrono::seconds window =
      options.window.value_or(default_sync_window);
  const std::chrono::steady_clock::time_point deadline =
      std::chrono::steady_clock::now() + window;
  while (!observation_done(session, window, deadline)) {
    std::this_thread::sleep_for(poll_interval);
  }

  const bool agreement = sync_agrees(violations, disagreements);
  if (options.format == OutputFormat::Jsonl) {
    write_sync_report_json(sink, snapshot.size(), events, violations,
                           disagreements, window);
  } else {
    std::cout << "sync: " << (agreement ? "agreement" : "DISAGREEMENT")
              << " — " << snapshot.size() << " snapshot records, "
              << events.load(std::memory_order_relaxed) << " events observed, "
              << violations.load(std::memory_order_relaxed)
              << " suppression violations, "
              << disagreements.load(std::memory_order_relaxed)
              << " identity disagreements\n";
  }

  const int session_result =
      finish_session("sync", session, options, trace_file.get());
  if (session_result != exit_success) {
    return session_result;
  }
  return agreement ? exit_success : exit_operational_failure;
#endif  // _WIN32
}

// --- argument parsing --------------------------------------------------------

void print_usage(std::ostream& out) {
  out << "usage: synsight-cli <command> [options]\n"
         "       synsight-cli --help | --version\n"
         "\n"
         "Commands: check, snapshot, monitor, sync. Run with --help for the "
         "full help.\n";
}

void print_help() {
  std::cout <<
      R"(usage: synsight-cli <command> [options]
       synsight-cli --help | --version

Diagnostic front end for libsynsight (SS-12, SS-13). Each command exposes one
subsystem; machine data goes to stdout, diagnostics to stderr.

commands:
  check      report per-subsystem host and privilege support from read-only
             probes (BTF, capabilities, sysctls, tracepoints); starts no
             session and loads nothing
  snapshot   print the current connection set (SOCK_DIAG + /proc, no session)
  monitor    start a stream session and print events until SIGINT or
             --duration
  sync       start with initial synchronisation, then print an agreement
             report: every delivered event is checked against the snapshot
             under the Decision 5 suppression rule, and identity agreement
             per record (ADR-0009)

options:
  --json            machine-readable JSONL records on stdout
  --no-trace        disable the diagnostics trace ring and dump (monitor, sync)
  --trace-file PATH write the JSONL trace dump to PATH instead of stderr
                    (monitor, sync)
  --duration N      run monitor for N seconds instead of until SIGINT (monitor)
  --window N        observe N seconds before the agreement report (sync)
  -h, --help        print this help and exit 0
  --version         print the version and exit 0

JSONL: every line is one JSON object with a "type" discriminator (header,
check, snapshot, event, stats, sync_report, trace). Records mirror the
library structs field-for-field; monitor and sync emit a header record
carrying the clock anchor (mono_ns, wall_ns) plus product/version/os/arch,
and each event carries ts_ns and the derived wall_ts_ns (ADR-0003). check and
snapshot records have no timestamps and no header. The trace dump (Decision
12) is a header record with the anchor plus product/version/os/arch followed
by DiagnosticsRecord entries; scripts/trace-humanize.py consumes it.

exit codes:
  0  success; on Linux a degraded start (PartialCapability) is also 0 and
     is reported on stderr
  1  operational failure (snapshot error, stream start failure; on Linux
     also stop timeout, sync disagreement, trace-file I/O error)
  2  usage error (unknown command, option or value)
  3  unsupported host or privileges: on Linux monitor/sync refused with
     InsufficientPrivileges or BtfNotAvailable; on Windows monitor/sync
     refused before a session starts — the event stream does not exist
     (windows-v2) — with a stderr diagnostic naming the stream absence
)";
}

bool parse_positive_seconds(std::string_view text, std::chrono::seconds& out) {
  const std::string owned(text);
  char* end = nullptr;
  errno = 0;
  const long value = std::strtol(owned.c_str(), &end, 10);
  if (errno != 0 || end == owned.c_str() || *end != '\0' || value <= 0 ||
      value > max_duration_seconds) {
    return false;
  }
  out = std::chrono::seconds{value};
  return true;
}

// Parses argv[2..] per command. Returns false with a message on usage errors.
bool parse_command_options(std::string_view command, int argc, char** argv,
                           Options& options, std::string& error) {
  const bool session_command = command == "monitor" || command == "sync";
  for (int index = 0; index < argc; ++index) {
    const std::string_view argument = argv[index];
    if (argument == "--json") {
      options.format = OutputFormat::Jsonl;
    } else if (argument == "--no-trace") {
      options.no_trace = true;
    } else if (argument == "--trace-file") {
      if (index + 1 >= argc) {
        error = "--trace-file requires a path";
        return false;
      }
      options.trace_file = std::string(argv[++index]);
    } else if (argument == "--duration") {
      if (index + 1 >= argc) {
        error = "--duration requires a value";
        return false;
      }
      std::chrono::seconds parsed{0};
      if (!parse_positive_seconds(argv[++index], parsed)) {
        error = "invalid value for --duration: '" +
                std::string(argv[index]) + "' (positive seconds required)";
        return false;
      }
      options.duration = parsed;
    } else if (argument == "--window") {
      if (index + 1 >= argc) {
        error = "--window requires a value";
        return false;
      }
      std::chrono::seconds parsed{0};
      if (!parse_positive_seconds(argv[++index], parsed)) {
        error = "invalid value for --window: '" + std::string(argv[index]) +
                "' (positive seconds required)";
        return false;
      }
      options.window = parsed;
    } else if (argument == "--help" || argument == "-h") {
      options.help = true;
    } else if (argument == "--version") {
      options.version = true;
    } else {
      error = "unknown option: '" + std::string(argument) + "'";
      return false;
    }
  }

  if (!session_command &&
      (options.no_trace || options.trace_file.has_value())) {
    error = "--no-trace/--trace-file apply to monitor and sync only";
    return false;
  }
  if (command != "monitor" && options.duration.has_value()) {
    error = "--duration applies to monitor only";
    return false;
  }
  if (command != "sync" && options.window.has_value()) {
    error = "--window applies to sync only";
    return false;
  }
  return true;
}

int run(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "synsight-cli: missing command\n");
    print_usage(std::cerr);
    return exit_usage_error;
  }
  const std::string command = argv[1];
  if (command == "--help" || command == "-h") {
    print_help();
    return exit_success;
  }
  if (command == "--version") {
    std::cout << "synsight-cli " << synsight::version() << '\n';
    return exit_success;
  }

  Options options;
  std::string error;
  const bool known_command = command == "check" || command == "snapshot" ||
                             command == "monitor" || command == "sync";
  if (!known_command) {
    std::fprintf(stderr, "synsight-cli: unknown command: '%s'\n",
                 command.c_str());
    print_usage(std::cerr);
    return exit_usage_error;
  }
  if (!parse_command_options(command, argc - 2, argv + 2, options, error)) {
    std::fprintf(stderr, "synsight-cli: %s\n", error.c_str());
    print_usage(std::cerr);
    return exit_usage_error;
  }
  if (options.help) {
    print_help();
    return exit_success;
  }
  if (options.version) {
    std::cout << "synsight-cli " << synsight::version() << '\n';
    return exit_success;
  }

  if (command == "check") {
    return run_check(options);
  }
  if (command == "snapshot") {
    return run_snapshot(options);
  }
  if (command == "monitor") {
    return run_monitor(options);
  }
  return run_sync(options);
}

}  // namespace synsight::cli

int main(int argc, char** argv) { return synsight::cli::run(argc, argv); }
