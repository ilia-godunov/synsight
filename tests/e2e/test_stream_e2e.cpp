// SPDX-License-Identifier: Apache-2.0
// Tasks 4.2 + 4.3 + 4.4 (e2e): the real BPF programs, the real libbpf
// perf-buffer consumer and the real stream attribution on this host. The
// binary needs the capability set (ADR-0005); it is registered as
// e2e.test_stream_e2e and excluded from the default ctest run — run it after
// `scripts/apply-caps.sh build`, directly: build/e2e/test_stream_e2e.
//
// Loopback only — no network access (AGENTS.md). The BPF programs observe
// the whole host, so every assertion filters by the owning pid and the known
// ports; unrelated host traffic is never mistaken for the test's events.
//
// - 4.2: the load path — an outbound loopback TCP connection (attempt →
//   established → close, in order, each with endpoints, state, identity and
//   attribution) and a connected-UDP datagram → UdpFlowAnnounced, delivered
//   through the real perf buffer.
// - 4.3: the graded start — the test accepts Ok and PartialCapability (a
//   degraded attach still delivers TCP), and the diagnostics ring carries
//   the taken attach path (the same record the slice-5 `check` prints).
// - 4.4: a short-lived child — it execs (capturing its path in the exec
//   cache), connects, and exits before the parent waits on its events; the
//   events outlive the process and still carry the full attribution, with no
//   ProcessExited mark (SS-5: delivery does not depend on the process being
//   alive).
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::Completeness;
using synsight::ConnectionInfo;
using synsight::DiagnosticsRecord;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::TcpClose;
using synsight::TcpConnectAttempt;
using synsight::TcpEstablished;
using synsight::TcpState;
using synsight::UdpFlowAnnounced;
using test_util::ipv4;
using test_util::same_address;

// --- Delivery sink: waits on a predicate over the events, not a bare count --
//
// The monitor observes the whole host, so a count-based wait could return on
// unrelated traffic. The predicate wait polls the delivered vector under the
// condition variable — still a wait on the observable, never a sleep.
class Sink {
 public:
  using Predicate = std::function<bool(const std::vector<NetworkEvent>&)>;

  void on_event(const NetworkEvent& event) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      events_.push_back(event);
    }
    cv_.notify_all();
  }

  std::vector<NetworkEvent> events() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
  }

  bool wait_until(const Predicate& predicate, std::chrono::milliseconds timeout) const {
    std::unique_lock<std::mutex> lock(mutex_);
    return cv_.wait_for(lock, timeout, [&] { return predicate(events_); });
  }

 private:
  mutable std::mutex mutex_;
  mutable std::condition_variable cv_;
  std::vector<NetworkEvent> events_;
};

// --- Socket helpers ------------------------------------------------------------

// RAII file descriptor (-1 is the "not yet assigned" sentinel).
class Fd {
 public:
  explicit Fd(int fd) : fd_(fd) {}
  ~Fd() {
    if (fd_ >= 0) {
      ::close(fd_);
    }
  }
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  Fd& operator=(Fd&& other) noexcept {
    if (this != &other) {
      if (fd_ >= 0) {
        ::close(fd_);
      }
      fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
  }
  int get() const { return fd_; }
  int release() { return std::exchange(fd_, -1); }

 private:
  int fd_;
};

sockaddr_in loopback_v4() {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(0x7f000001u);
  return address;
}

std::uint16_t bound_port(int fd) {
  sockaddr_in address{};
  socklen_t length = sizeof(address);
  CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0);
  return ntohs(address.sin_port);
}

Fd make_listener(const sockaddr_in& address, std::uint16_t* port) {
  Fd listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  CHECK(listener.get() >= 0);
  CHECK(::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
  CHECK(::listen(listener.get(), 1) == 0);
  *port = bound_port(listener.get());
  return listener;
}

// --- Event predicates ----------------------------------------------------------

template <typename T>
const T* as_kind(const NetworkEvent& event) {
  return std::get_if<T>(&event);
}

template <typename T>
bool has_kind(const std::vector<NetworkEvent>& events, std::int32_t pid,
              std::uint16_t remote_port) {
  for (const NetworkEvent& event : events) {
    const T* item = std::get_if<T>(&event);
    if (item != nullptr && item->connection.process.instance.pid == pid &&
        item->connection.remote.port == remote_port) {
      return true;
    }
  }
  return false;
}

template <typename T>
std::vector<const T*> of_kind(const std::vector<NetworkEvent>& events, std::int32_t pid,
                              std::uint16_t remote_port) {
  std::vector<const T*> matches;
  for (const NetworkEvent& event : events) {
    const T* item = std::get_if<T>(&event);
    if (item != nullptr && item->connection.process.instance.pid == pid &&
        item->connection.remote.port == remote_port) {
      matches.push_back(item);
    }
  }
  return matches;
}

// --- Attribution checks --------------------------------------------------------

std::string self_exe_path() {
  std::string exe(4096, '\0');
  const ssize_t length = ::readlink("/proc/self/exe", exe.data(), exe.size());
  CHECK(length > 0);
  exe.resize(static_cast<std::size_t>(length));
  return exe;
}

// The identity every one of our own records must carry: this process, a
// quantised non-zero start time, the exe path, and complete attribution.
void check_own_attribution(const ConnectionInfo& connection) {
  CHECK(connection.process.instance.pid == static_cast<std::int32_t>(::getpid()));
  CHECK(connection.process.instance.start_time_ns != 0);
  CHECK(connection.process.instance.start_time_ns % 10'000'000ull == 0);
  CHECK(connection.process.exe_path == self_exe_path());
  CHECK(connection.process.short_name == "test_stream_e2e");
  CHECK(connection.completeness == Completeness::Complete);
}

// The decisive 4.4 check: the child is gone (reaped), yet the event carries
// the full identity and path — resolved from the exec cache, not /proc.
void check_child_attribution(const ConnectionInfo& connection, std::int32_t child_pid) {
  CHECK(connection.process.instance.pid == child_pid);
  CHECK(connection.process.instance.start_time_ns != 0);
  CHECK(connection.process.instance.start_time_ns % 10'000'000ull == 0);
  CHECK(connection.process.exe_path == self_exe_path());
  CHECK(connection.process.short_name == "test_stream_e2e");
  CHECK(connection.completeness == Completeness::Complete);
}

// --- 4.2: the TCP load path ----------------------------------------------------

void test_tcp_load_path() {
  const sockaddr_in v4 = loopback_v4();
  std::uint16_t server_port = 0;
  Fd listener = make_listener(v4, &server_port);

  Sink sink;
  MonitorConfig config([&sink](const NetworkEvent& event) { sink.on_event(event); });
  config.diagnostics_enabled = true;  // capture the taken attach path (4.3)
  Monitor monitor(config);

  const ErrorCode code = monitor.start();
  CHECK(code == ErrorCode::Ok || code == ErrorCode::PartialCapability);
  CHECK(monitor.is_running());

  // The connection opens only after the attach: attempt → established, in
  // that order (tcp-events spec).
  Fd client(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
  CHECK(client.get() >= 0);
  sockaddr_in remote = v4;
  remote.sin_port = htons(server_port);
  CHECK(::connect(client.get(), reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0);
  const std::uint16_t client_port = bound_port(client.get());

  const std::int32_t pid = static_cast<std::int32_t>(::getpid());
  CHECK(sink.wait_until(
      [&](const std::vector<NetworkEvent>& events) {
        return has_kind<TcpConnectAttempt>(events, pid, server_port) &&
               has_kind<TcpEstablished>(events, pid, server_port);
      },
      10s));

  // Close is always reported (tcp-events spec).
  CHECK(::close(client.release()) == 0);
  CHECK(sink.wait_until(
      [&](const std::vector<NetworkEvent>& events) {
        return has_kind<TcpClose>(events, pid, server_port);
      },
      10s));

  // One connection: exactly one of each, in delivery order.
  const std::vector<NetworkEvent> events = sink.events();
  const std::vector<const TcpConnectAttempt*> attempts =
      of_kind<TcpConnectAttempt>(events, pid, server_port);
  const std::vector<const TcpEstablished*> established =
      of_kind<TcpEstablished>(events, pid, server_port);
  const std::vector<const TcpClose*> closes = of_kind<TcpClose>(events, pid, server_port);
  CHECK(attempts.size() == 1);
  CHECK(established.size() == 1);
  CHECK(closes.size() == 1);
  CHECK(attempts[0]->ts_ns <= established[0]->ts_ns);
  CHECK(established[0]->ts_ns <= closes[0]->ts_ns);

  // Endpoints, states and attribution on each event of the lifecycle.
  const ConnectionInfo& attempt_connection = attempts[0]->connection;
  CHECK(attempt_connection.protocol == Protocol::Tcp);
  CHECK(attempt_connection.tcp_state == TcpState::SynSent);
  CHECK(attempt_connection.local.port == client_port);
  CHECK(attempt_connection.remote.port == server_port);
  CHECK(same_address(attempt_connection.local.address, ipv4(127, 0, 0, 1)));
  CHECK(same_address(attempt_connection.remote.address, ipv4(127, 0, 0, 1)));
  CHECK(!attempt_connection.is_external);  // loopback: internal by default
  check_own_attribution(attempt_connection);

  const ConnectionInfo& established_connection = established[0]->connection;
  CHECK(established_connection.tcp_state == TcpState::Established);
  CHECK(established_connection.local.port == client_port);
  CHECK(established_connection.remote.port == server_port);
  check_own_attribution(established_connection);

  const ConnectionInfo& close_connection = closes[0]->connection;
  CHECK(close_connection.tcp_state == TcpState::FinWait1);  // the entered state
  CHECK(close_connection.local.port == client_port);
  CHECK(close_connection.remote.port == server_port);
  check_own_attribution(close_connection);

  monitor.request_stop();
  CHECK(monitor.stop(10s) == ErrorCode::Ok);
  CHECK(!monitor.is_running());

  // The delivered counters agree with the sink.
  const synsight::Stats stats = monitor.stats();
  CHECK(stats.tcp_connect_attempt_delivered >= 1);
  CHECK(stats.tcp_established_delivered >= 1);
  CHECK(stats.tcp_close_delivered >= 1);
  // dropped_os_buffer: the delta reporter swept the real per-CPU lost
  // counters; a quiet loopback run normally loses nothing, but other host
  // traffic shares the buffer, so the counter is exercised, not pinned.
  (void)stats.dropped_os_buffer;

  // The taken attach path is reported through the diagnostics ring (4.3 —
  // the slice-5 `check` prints the same record), and the session outcome
  // carries the grade.
  const std::vector<DiagnosticsRecord> records = monitor.diagnostics();
  bool attach_recorded = false;
  bool outcome_recorded = false;
  for (const DiagnosticsRecord& record : records) {
    if (record.module_id == "linux" && record.function_id == "attach") {
      attach_recorded = true;
    }
    if (record.module_id == "core" && record.function_id == "Monitor::start" &&
        record.message.find("start outcome:") != std::string::npos) {
      outcome_recorded = true;
    }
  }
  CHECK(attach_recorded);
  CHECK(outcome_recorded);
}

// --- 4.2: the UDP load path ----------------------------------------------------

void test_udp_load_path() {
  const sockaddr_in v4 = loopback_v4();
  Fd udp(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
  CHECK(udp.get() >= 0);
  CHECK(::bind(udp.get(), reinterpret_cast<const sockaddr*>(&v4), sizeof(v4)) == 0);
  const std::uint16_t local_port = bound_port(udp.get());
  sockaddr_in remote = v4;
  remote.sin_port = htons(53);  // connected UDP: a non-zero remote endpoint
  CHECK(::connect(udp.get(), reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) == 0);

  Sink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));
  const ErrorCode code = monitor.start();
  CHECK(code == ErrorCode::Ok || code == ErrorCode::PartialCapability);

  // One datagram on a connected socket: fentry/kprobe observes it, the
  // tracker announces the flow once (SS-4, design.md Decision 8).
  const char byte = 'x';
  CHECK(::send(udp.get(), &byte, 1, 0) == 1);

  const std::int32_t pid = static_cast<std::int32_t>(::getpid());
  CHECK(sink.wait_until(
      [&](const std::vector<NetworkEvent>& events) {
        return has_kind<UdpFlowAnnounced>(events, pid, 53);
      },
      10s));

  const std::vector<NetworkEvent> events = sink.events();
  const std::vector<const UdpFlowAnnounced*> announced =
      of_kind<UdpFlowAnnounced>(events, pid, 53);
  CHECK(announced.size() == 1);
  const ConnectionInfo& connection = announced[0]->connection;
  CHECK(connection.protocol == Protocol::Udp);
  CHECK(connection.tcp_state == TcpState::Unknown);
  CHECK(connection.local.port == local_port);
  CHECK(connection.remote.port == 53);
  CHECK(same_address(connection.local.address, ipv4(127, 0, 0, 1)));
  check_own_attribution(connection);

  monitor.request_stop();
  CHECK(monitor.stop(10s) == ErrorCode::Ok);
  CHECK(monitor.stats().udp_flow_announced_delivered >= 1);
}

// --- 4.4: the short-lived process ----------------------------------------------

// Child mode: connect to the parent's loopback listener and exit at once.
// The parent has already reaped the child before the events are waited on,
// so attribution cannot consult /proc — the exec cache captured the path at
// the child's exec and serves it through the grace window (design.md
// Decision 6).
[[noreturn]] void run_stream_child(const char* port_arg) {
  const std::uint16_t port = static_cast<std::uint16_t>(std::stoul(port_arg));
  const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    _exit(1);
  }
  sockaddr_in remote{};
  remote.sin_family = AF_INET;
  remote.sin_addr.s_addr = htonl(0x7f000001u);
  remote.sin_port = htons(port);
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&remote), sizeof(remote)) != 0) {
    _exit(1);
  }
  ::close(fd);
  _exit(0);
}

void test_short_lived_process() {
  const sockaddr_in v4 = loopback_v4();
  std::uint16_t server_port = 0;
  Fd listener = make_listener(v4, &server_port);

  Sink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));
  const ErrorCode code = monitor.start();
  CHECK(code == ErrorCode::Ok || code == ErrorCode::PartialCapability);

  // The port string is formatted before the fork: between fork and exec the
  // child must not malloc (another thread may hold the allocator lock).
  const std::string port = std::to_string(server_port);
  // Re-exec this binary so sched_process_exec captures its path in the exec
  // cache under the child's own (pid, start_boottime) identity. The child
  // execs by REAL path: execing the /proc/self/exe magic link would record
  // the literal string "/proc/self/exe" in the cache (bprm->filename is the
  // execve argument, not the resolved path), and a dead process's events
  // cannot resolve it afterwards.
  const std::string exe_path = self_exe_path();
  const pid_t child = ::fork();
  CHECK(child >= 0);
  if (child == 0) {
    const char* const args[] = {"test_stream_e2e", "--stream-child", port.c_str(), nullptr};
    ::execv(exe_path.c_str(), const_cast<char* const*>(args));
    _exit(1);  // exec failed
  }

  // The process is gone — fully reaped — before the events are waited on.
  int status = 0;
  CHECK(::waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  // The events outlive their process (SS-5, task 4.4): attempt,
  // established and close, all attributed to the dead child.
  const std::int32_t child_pid = static_cast<std::int32_t>(child);
  CHECK(sink.wait_until(
      [&](const std::vector<NetworkEvent>& events) {
        return has_kind<TcpConnectAttempt>(events, child_pid, server_port) &&
               has_kind<TcpEstablished>(events, child_pid, server_port) &&
               has_kind<TcpClose>(events, child_pid, server_port);
      },
      10s));

  const std::vector<NetworkEvent> events = sink.events();
  const std::vector<const TcpConnectAttempt*> attempts =
      of_kind<TcpConnectAttempt>(events, child_pid, server_port);
  const std::vector<const TcpEstablished*> established =
      of_kind<TcpEstablished>(events, child_pid, server_port);
  const std::vector<const TcpClose*> closes = of_kind<TcpClose>(events, child_pid, server_port);
  CHECK(attempts.size() == 1);
  CHECK(established.size() == 1);
  CHECK(closes.size() == 1);
  CHECK(attempts[0]->ts_ns <= established[0]->ts_ns);
  CHECK(established[0]->ts_ns <= closes[0]->ts_ns);

  // Full attribution on every event despite the process being gone: the
  // identity is self-contained in the event, the path came from the exec
  // cache, and no completeness mark was needed.
  CHECK(attempts[0]->connection.tcp_state == TcpState::SynSent);
  CHECK(attempts[0]->connection.remote.port == server_port);
  check_child_attribution(attempts[0]->connection, child_pid);
  CHECK(established[0]->connection.tcp_state == TcpState::Established);
  CHECK(established[0]->connection.remote.port == server_port);
  check_child_attribution(established[0]->connection, child_pid);
  CHECK(closes[0]->connection.tcp_state == TcpState::FinWait1);
  CHECK(closes[0]->connection.remote.port == server_port);
  check_child_attribution(closes[0]->connection, child_pid);

  monitor.request_stop();
  CHECK(monitor.stop(10s) == ErrorCode::Ok);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc == 3 && std::string(argv[1]) == "--stream-child") {
    run_stream_child(argv[2]);
  }
  test_tcp_load_path();
  test_udp_load_path();
  test_short_lived_process();
  return 0;
}
