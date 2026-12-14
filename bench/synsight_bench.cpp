// SPDX-License-Identifier: Apache-2.0
// Load generator and NFR measurement harness (poc-v1 tasks 7.1/7.2,
// design.md Decision 11, ADR-0006, SS-17).
//
// One binary, two modes:
//
//   synsight-bench generate [--tcp N] [--udp M] [--workers W]
//     Produces synthetic outbound loopback TCP/UDP activity with known counts
//     while a Monitor session observes it, then reconciles: the generator's
//     own record count must equal delivered + dropped (ADR-0006's fifth
//     invariant). The run prints the reconciliation and exits 0 iff it
//     balances. This is the generator's correctness check, not a benchmark.
//
//   synsight-bench measure --out <prefix> [--tcp N] [--udp M]
//     [--sustained-s S] [--burst-s B] [--workers W]
//     Samples the six NFR metrics over defined windows and writes the
//     measurement protocol (start/stop instants, filters, generator, host
//     state, sample size) alongside the numbers into <prefix>-protocol.json
//     and <prefix>.md (docs/economics/, ADR-0006). No target values are
//     asserted — SS-17: baselines, not gates.
//
// The binary lives under <build>/bench/ so scripts/apply-caps.sh grants it
// the capability set (ADR-0005, task 1.3); the stream needs it. Without the
// set the session is refused and the bench exits 3, matching the CLI
// convention (design.md Decision 10): 0 success, 1 operational failure
// (including an unbalanced reconciliation), 2 usage, 3 unsupported host.
//
// Load model and counting (why the reconciliation is exact):
//   - Every outbound TCP connect() is one socket with one distinct 4-tuple:
//     the BPF side marks it at SYN_SENT and emits exactly three records for a
//     successful connect (attempt at the established transition, established,
//     close at the first teardown) and exactly two for a connect that sent a
//     SYN and failed (attempt + close). A local resource error that never
//     sent a SYN emits nothing and is counted as skipped, not generated.
//   - Every UDP datagram is sent from a fresh connected socket (the BPF side
//     models connected UDP only: an unconnected socket's destination is not
//     in the socket at udp_sendmsg time and the event is filtered out), so
//     each datagram is its own flow tuple and announces exactly once. The run
//     stops before udp_idle_timeout, so no expiry is generated in-window
//     (ADR-0008: no flush on stop).
//   - The listener closes accepted sockets with a normal FIN; each client
//     RST-closes its own socket (SO_LINGER 1,0): no TIME_WAIT anywhere, so
//     the burst window cannot exhaust the ephemeral range, and a connect()
//     that returned an error never reached ESTABLISHED — the outcome
//     classification (3 records / 2 records / 0 records) is exact.
//   - Delivered counts are taken in the callback, filtered to the bench's own
//     pid, so foreign traffic on this shared host cannot unbalance the
//     accounting. Dropped counters are session-level and cannot be filtered;
//     the reconciliation notes the caveat when drops are non-zero.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "synsight/monitor.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Stats;

// --- Clock helpers (BOOTTIME is the stream's domain, ADR-0003) ----------------

std::uint64_t boottime_now_ns() {
  struct timespec ts {};
  if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

std::uint64_t wall_now_ns() {
  struct timespec ts {};
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
  return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
         static_cast<std::uint64_t>(ts.tv_nsec);
}

// --- Tiny JSON writer (the protocol file; values are pre-encoded) -------------

std::string json_string(const std::string& value) {
  std::string out;
  out += '"';
  for (const char c : value) {
    if (c == '"' || c == '\\') out += '\\';
    if (c == '\n') out += "\\n";
    else out += c;
  }
  out += '"';
  return out;
}

std::string json_num(std::uint64_t value) { return std::to_string(value); }
std::string json_num_double(double value) {
  char buffer[32];
  std::snprintf(buffer, sizeof buffer, "%.3f", value);
  return buffer;
}
std::string json_bool(bool value) { return value ? "true" : "false"; }

// Encodes {"k": v, ...} from pre-encoded values.
std::string json_object(const std::vector<std::pair<std::string, std::string>>& fields) {
  std::string out = "{";
  for (std::size_t i = 0; i < fields.size(); ++i) {
    if (i > 0) out += ',';
    out += json_string(fields[i].first);
    out += ':';
    out += fields[i].second;
  }
  out += '}';
  return out;
}

std::string json_array(const std::vector<std::string>& values) {
  std::string out = "[";
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) out += ',';
    out += values[i];
  }
  out += ']';
  return out;
}

std::string json_instant(std::uint64_t boottime_ns, std::uint64_t wall_ns) {
  return json_object({{"boottime_ns", json_num(boottime_ns)}, {"wall_ns", json_num(wall_ns)}});
}

// --- Host state for the protocol (ADR-0006: a baseline without its protocol
//     is not a baseline — the host state is what lets a later reader tell a
//     code regression from a noisy neighbour) ----------------------------------

std::string read_first_line(const char* path) {
  std::ifstream in(path);
  std::string line;
  std::getline(in, line);
  return line;
}

struct HostState {
  std::string uname_string;
  std::string loadavg;
  std::uint64_t mem_total_kib{0};
  std::uint64_t mem_available_kib{0};
  std::uint64_t hermes_processes{0};

  static HostState collect() {
    HostState state;
    struct utsname name {};
    if (::uname(&name) == 0) {
      state.uname_string = std::string(name.sysname) + " " + name.release + " " + name.machine;
    }
    state.loadavg = read_first_line("/proc/loadavg");
    std::ifstream meminfo("/proc/meminfo");
    std::string line;
    while (std::getline(meminfo, line)) {
      if (line.rfind("MemTotal:", 0) == 0) state.mem_total_kib = std::stoull(line.substr(9));
      if (line.rfind("MemAvailable:", 0) == 0)
        state.mem_available_kib = std::stoull(line.substr(13));
    }
    // Was the Hermes gateway running? (ADR-0006's named host-state question.)
    for (const auto& entry : std::filesystem::directory_iterator("/proc")) {
      if (!entry.is_directory()) continue;
      const std::string name = entry.path().filename().string();
      if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
      std::ifstream comm(entry.path() / "comm");
      std::string process_name;
      std::getline(comm, process_name);
      if (process_name == "hermes") ++state.hermes_processes;
    }
    return state;
  }
};

// --- Load generation ------------------------------------------------------------

// Per-worker outcome counters. The generator's known counts come from the
// syscall outcomes, so a failure is never silently miscounted.
struct OutcomeCounts {
  std::atomic<std::uint64_t> connects_ok{0};
  std::atomic<std::uint64_t> connects_failed_syn{0};  // SYN sent, then teardown
  std::atomic<std::uint64_t> connects_skipped{0};     // no SYN ever sent
  std::atomic<std::uint64_t> datagrams_ok{0};
  std::atomic<std::uint64_t> datagrams_skipped{0};
};

// True when a failed connect() got far enough to send a SYN: the socket
// reached SYN_SENT and its teardown emits attempt + close (2 records).
bool failed_after_syn(int err) {
  switch (err) {
    case ECONNREFUSED:
    case ECONNRESET:
    case ETIMEDOUT:
    case EHOSTUNREACH:
    case ENETUNREACH:
    case ENETDOWN:
    case EHOSTDOWN:
      return true;
    default:
      return false;  // resource/usage errors: no socket, no records
  }
}

// Explicit local-port assignment. The kernel's per-tuple-hash ephemeral
// allocator starts every allocation for the same remote tuple at the same
// hash bucket and reuses a just-freed port, so two rapid datagrams (or
// connects) to the same remote can share a 4-tuple and collapse one announce
// into a silent refresh. Binding distinct ports instead makes every record's
// 4-tuple unique by construction — the generator's known counts stay exact.
// The burst window is bounded by the port budget: allocate() fails once the
// range is exhausted and the workers stop.
class PortAllocator {
 public:
  bool allocate(std::uint16_t& port) {
    const std::uint32_t candidate = next_.fetch_add(1, std::memory_order_relaxed);
    if (candidate >= k_range_size) return false;
    port = static_cast<std::uint16_t>(k_start_port + candidate);
    return true;
  }

  bool exhausted() const { return next_.load(std::memory_order_relaxed) >= k_range_size; }

 private:
  static constexpr std::uint32_t k_start_port = 20000;
  static constexpr std::uint32_t k_range_size = 45000;  // 20000..64999
  std::atomic<std::uint32_t> next_{0};
};

int connect_loopback(std::uint16_t port, PortAllocator& ports, int* error_out) {
  const int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    *error_out = errno;
    return -1;
  }
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  for (;;) {
    std::uint16_t local_port = 0;
    if (!ports.allocate(local_port)) {
      *error_out = EADDRNOTAVAIL;  // port budget exhausted: stop, no records
      close(fd);
      return -1;
    }
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(local_port);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
      if (errno == EADDRINUSE) continue;  // taken by another process: next port
      *error_out = errno;
      close(fd);
      return -1;
    }
    break;
  }
  for (;;) {
    if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0) break;
    if (errno == EINTR) continue;
    *error_out = errno;
    close(fd);
    return -1;
  }
  // RST-close on the client: no TIME_WAIT, so the burst window cannot exhaust
  // the port budget, and the close event still fires exactly once (the
  // ESTABLISHED -> CLOSED transition). The listener closes with a normal FIN
  // (see LoopbackListener), so a connect() that returned an error never
  // reached ESTABLISHED — the outcome classification stays exact.
  struct linger reset {};
  reset.l_onoff = 1;
  reset.l_linger = 0;
  setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
  close(fd);
  return 0;
}

int send_datagram(std::uint16_t port, PortAllocator& ports, int* error_out) {
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    *error_out = errno;
    return -1;
  }
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(port);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  for (;;) {
    std::uint16_t local_port = 0;
    if (!ports.allocate(local_port)) {
      *error_out = EADDRNOTAVAIL;  // port budget exhausted: stop, no records
      close(fd);
      return -1;
    }
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(local_port);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
      if (errno == EADDRINUSE) continue;  // taken by another process: next port
      *error_out = errno;
      close(fd);
      return -1;
    }
    break;
  }
  // Connected UDP: the BPF side models connected sockets only — for an
  // unconnected socket the destination lives in the msghdr, skc_dport and
  // skc_daddr are zero at udp_sendmsg time and the fentry filters the event
  // out. connect() is local for UDP (no handshake) and cannot fail except on
  // resource errors. A fresh bound socket per datagram keeps every datagram
  // its own flow tuple — announce once, no refresh.
  if (connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0) {
    *error_out = errno;
    close(fd);
    return -1;
  }
  const char byte = 'x';
  for (;;) {
    const ssize_t sent = send(fd, &byte, 1, 0);
    if (sent == 1) break;
    if (errno == EINTR) continue;
    *error_out = errno;
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

// Paced load spread over a window: per-thread share with even slots, TCP and
// UDP interleaved so the load spans the declared window once (running TCP to
// completion before UDP would stretch the load past the window by the UDP
// share's pacing tail).
void run_paced_load(std::uint16_t port, PortAllocator& ports, std::uint64_t tcp_count,
                    std::uint64_t udp_count, unsigned workers, std::chrono::seconds window,
                    OutcomeCounts& outcomes) {
  std::vector<std::thread> threads;
  for (unsigned w = 0; w < workers; ++w) {
    const std::uint64_t tcp_share = tcp_count / workers + (w < tcp_count % workers ? 1 : 0);
    const std::uint64_t udp_share = udp_count / workers + (w < udp_count % workers ? 1 : 0);
    const std::uint64_t slots = std::max(tcp_share, udp_share);
    const auto pacing = std::chrono::nanoseconds(window) / std::max<std::uint64_t>(1, slots);
    threads.emplace_back([=, &ports, &outcomes] {
      const auto first_slot = std::chrono::steady_clock::now();
      for (std::uint64_t i = 0; i < slots; ++i) {
        if (i < tcp_share) {
          int error = 0;
          if (connect_loopback(port, ports, &error) == 0) {
            outcomes.connects_ok.fetch_add(1, std::memory_order_relaxed);
          } else if (failed_after_syn(error)) {
            outcomes.connects_failed_syn.fetch_add(1, std::memory_order_relaxed);
          } else {
            outcomes.connects_skipped.fetch_add(1, std::memory_order_relaxed);
          }
        }
        if (i < udp_share) {
          int error = 0;
          if (send_datagram(port, ports, &error) == 0) {
            outcomes.datagrams_ok.fetch_add(1, std::memory_order_relaxed);
          } else {
            outcomes.datagrams_skipped.fetch_add(1, std::memory_order_relaxed);
          }
        }
        if (pacing.count() > 0) {
          std::this_thread::sleep_until(first_slot + pacing * (i + 1));
        }
      }
    });
  }
  for (auto& thread : threads) thread.join();
}

// Unpaced load until the deadline or the port budget (the burst window).
void run_burst_load(std::uint16_t port, PortAllocator& ports, std::chrono::seconds window,
                    OutcomeCounts& outcomes) {
  std::vector<std::thread> threads;
  for (unsigned w = 0; w < std::max<unsigned>(1, std::thread::hardware_concurrency() / 2); ++w) {
    threads.emplace_back([port, &ports, window, &outcomes] {
      const auto deadline = std::chrono::steady_clock::now() + window;
      while (std::chrono::steady_clock::now() < deadline && !ports.exhausted()) {
        int error = 0;
        if (connect_loopback(port, ports, &error) == 0) {
          outcomes.connects_ok.fetch_add(1, std::memory_order_relaxed);
        } else if (failed_after_syn(error)) {
          outcomes.connects_failed_syn.fetch_add(1, std::memory_order_relaxed);
        } else {
          outcomes.connects_skipped.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto& thread : threads) thread.join();
}

// --- The loopback listener ------------------------------------------------------
//
// Completed handshakes are accepted and closed with a normal FIN; the
// clients RST-close their own sockets (SO_LINGER 1,0), so no side enters
// TIME_WAIT and the burst window cannot exhaust the ephemeral range. The
// FIN cannot race a connect() into a spurious error: accept() returns only
// for completed handshakes, by which time the client's connect() has
// returned. Inbound sockets are never marked outbound by the BPF side, so
// the listener contributes no records.

class LoopbackListener {
 public:
  LoopbackListener() {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ < 0) return;
    int one = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = 0;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd_, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0) return;
    if (listen(fd_, 128) != 0) return;
    socklen_t length = sizeof address;
    getsockname(fd_, reinterpret_cast<sockaddr*>(&address), &length);
    port_ = ntohs(address.sin_port);
    thread_ = std::thread([this] { accept_loop(); });
  }

  ~LoopbackListener() {
    if (fd_ >= 0) {
      // shutdown() wakes a thread blocked in accept(); close() alone does not
      // on Linux — the accept loop then returns EINVAL and the join completes.
      shutdown(fd_, SHUT_RDWR);
      close(fd_);
    }
    if (thread_.joinable()) thread_.join();
  }

  std::uint16_t port() const { return port_; }
  bool valid() const { return fd_ >= 0 && port_ != 0; }

 private:
  void accept_loop() {
    for (;;) {
      const int client = accept(fd_, nullptr, nullptr);
      if (client < 0) return;  // listener shut down
      // A normal FIN (no RST): the client's connect() has already returned by
      // the time a completed handshake reaches accept(), so this close can
      // never make a connect() report a spurious error. The client answers
      // the FIN (or RST-closes first); its close event fires exactly once at
      // its own first teardown transition either way.
      close(client);
    }
  }

  int fd_{-1};
  std::uint16_t port_{0};
  std::thread thread_;
};

// --- The observing session --------------------------------------------------------

struct OwnCounters {
  std::atomic<std::uint64_t> attempt{0};
  std::atomic<std::uint64_t> established{0};
  std::atomic<std::uint64_t> close{0};
  std::atomic<std::uint64_t> announced{0};
  std::atomic<std::uint64_t> expired{0};
  std::atomic<std::uint64_t> foreign{0};

  std::uint64_t delivered_own() const {
    return attempt + established + close + announced + expired;
  }
};

// Delivery-latency samples: now_ns - ts_ns at the callback, BOOTTIME domain.
class LatencySampler {
 public:
  void set_active(bool active) { active_ = active; }

  void add(std::uint64_t latency_ns) {
    if (!active_) return;
    std::lock_guard<std::mutex> lock(mutex_);
    if (samples_.size() < 1'000'000) samples_.push_back(latency_ns);
  }

  std::vector<std::uint64_t> take() {
    std::lock_guard<std::mutex> lock(mutex_);
    return std::move(samples_);
  }

 private:
  std::atomic<bool> active_{false};
  std::mutex mutex_;
  std::vector<std::uint64_t> samples_;
};

std::uint64_t percentile(const std::vector<std::uint64_t>& sorted, double p) {
  if (sorted.empty()) return 0;
  const std::size_t index =
      static_cast<std::size_t>(std::ceil(p / 100.0 * sorted.size())) - 1;
  return sorted[std::min(index, sorted.size() - 1)];
}

std::uint64_t rss_kib() {
  std::ifstream status("/proc/self/status");
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("VmRSS:", 0) == 0) return std::stoull(line.substr(6));
  }
  return 0;
}

std::uint64_t ru_maxrss_kib() {
  struct rusage usage {};
  getrusage(RUSAGE_SELF, &usage);
  return static_cast<std::uint64_t>(usage.ru_maxrss);
}

double cpu_seconds() {
  struct rusage usage {};
  getrusage(RUSAGE_SELF, &usage);
  return static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
         static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

// --- Usage -------------------------------------------------------------------------

void usage(FILE* out) {
  std::fprintf(out,
               "usage:\n"
               "  synsight-bench generate [--tcp N] [--udp M] [--workers W]\n"
               "      synthetic outbound loopback load; reconciles the generator's\n"
               "      own record count with delivered + dropped (ADR-0006).\n"
               "  synsight-bench measure --out <prefix> [--tcp N] [--udp M]\n"
               "      [--sustained-s S] [--burst-s B] [--workers W]\n"
               "      samples the six NFR metrics over defined windows; writes the\n"
               "      numbers and the measurement protocol (SS-17, ADR-0006).\n");
}

// --- Reconciliation (ADR-0006's fifth invariant) ------------------------------------

struct Reconciliation {
  std::uint64_t generated{0};
  std::uint64_t delivered_own{0};
  std::uint64_t foreign_delivered{0};
  std::uint64_t dropped_os_buffer{0};
  std::uint64_t dropped_internal_queue{0};

  bool balanced() const { return generated == delivered_own + dropped_os_buffer + dropped_internal_queue; }
};

// Waits (on the observable counters, with a deadline) until the generated
// records are accounted for, then reports.
Reconciliation reconcile(Monitor& monitor, const OwnCounters& own,
                         const OutcomeCounts& outcomes, bool udp_attached,
                         std::chrono::seconds deadline) {
  const std::uint64_t generated =
      3 * outcomes.connects_ok.load() + 2 * outcomes.connects_failed_syn.load() +
      (udp_attached ? outcomes.datagrams_ok.load() : 0);
  const auto stop = std::chrono::steady_clock::now() + deadline;
  std::uint64_t accounted = 0;
  for (;;) {
    const Stats stats = monitor.stats();
    accounted = own.delivered_own() + stats.dropped_os_buffer + stats.dropped_internal_queue;
    if (accounted >= generated) break;
    if (std::chrono::steady_clock::now() >= stop) break;
    std::this_thread::sleep_for(25ms);
  }
  const Stats stats = monitor.stats();
  return Reconciliation{generated,
                        own.delivered_own(),
                        own.foreign.load(),
                        stats.dropped_os_buffer,
                        stats.dropped_internal_queue};
}

void print_reconciliation(const Reconciliation& reconciliation, const OwnCounters& own,
                          bool udp_attached) {
  std::printf("reconciliation:\n");
  std::printf("  generated records:        %llu\n",
              static_cast<unsigned long long>(reconciliation.generated));
  std::printf("  delivered (own pid):      %llu  (attempt=%llu established=%llu close=%llu "
              "announced=%llu expired=%llu)\n",
              static_cast<unsigned long long>(reconciliation.delivered_own),
              static_cast<unsigned long long>(own.attempt.load()),
              static_cast<unsigned long long>(own.established.load()),
              static_cast<unsigned long long>(own.close.load()),
              static_cast<unsigned long long>(own.announced.load()),
              static_cast<unsigned long long>(own.expired.load()));
  std::printf("  delivered (foreign):      %llu (excluded from the balance)\n",
              static_cast<unsigned long long>(reconciliation.foreign_delivered));
  std::printf("  dropped_os_buffer:        %llu\n",
              static_cast<unsigned long long>(reconciliation.dropped_os_buffer));
  std::printf("  dropped_internal_queue:   %llu\n",
              static_cast<unsigned long long>(reconciliation.dropped_internal_queue));
  std::printf("  delivered + dropped:      %llu\n",
              static_cast<unsigned long long>(reconciliation.delivered_own +
                                              reconciliation.dropped_os_buffer +
                                              reconciliation.dropped_internal_queue));
  if (reconciliation.balanced()) {
    std::printf("  balance: generated == delivered + dropped\n");
  } else {
    std::printf("  balance: IMBALANCED by %llu records\n",
                static_cast<unsigned long long>(
                    reconciliation.generated > reconciliation.delivered_own +
                                                reconciliation.dropped_os_buffer +
                                                reconciliation.dropped_internal_queue
                        ? reconciliation.generated - reconciliation.delivered_own -
                              reconciliation.dropped_os_buffer -
                              reconciliation.dropped_internal_queue
                        : 0));
    if (reconciliation.dropped_os_buffer + reconciliation.dropped_internal_queue > 0) {
      std::printf("  (note: a small residual with non-zero dropped_os_buffer is the\n"
                  "   kernel-side LOST-record boundary tail under burst overflow —\n"
                  "   perf_output_begin materialises a PERF_RECORD_LOST only on the\n"
                  "   next successful write; see src/linux/lost_counter.hpp. The\n"
                  "   dropped counters are also session-level, so foreign traffic on\n"
                  "   this shared host can contribute drops)\n");
    }
    if (!udp_attached) {
      std::printf("  (note: UDP was not attached (PartialCapability); datagrams were\n"
                  "   excluded from the generated count)\n");
    }
  }
}

// --- The generate mode (task 7.1) ------------------------------------------------

struct GenerateOptions {
  std::uint64_t tcp{300};
  std::uint64_t udp{300};
  unsigned workers{4};
  std::chrono::seconds settle{15};
};

int run_generate(const GenerateOptions& options) {
  LoopbackListener listener;
  if (!listener.valid()) {
    std::fprintf(stderr, "synsight-bench: cannot create the loopback listener\n");
    return 1;
  }

  OutcomeCounts outcomes;
  OwnCounters own;
  LatencySampler latency;  // unused in generate mode
  const int own_pid = getpid();

  Monitor monitor(MonitorConfig([&](const NetworkEvent& event) {
    const std::int32_t event_pid = std::visit(
        [](const auto& item) -> std::int32_t { return item.connection.process.instance.pid; },
        event);
    if (event_pid == own_pid) {
      switch (event.index()) {
        case 0: own.attempt.fetch_add(1, std::memory_order_relaxed); break;
        case 1: own.established.fetch_add(1, std::memory_order_relaxed); break;
        case 2: own.close.fetch_add(1, std::memory_order_relaxed); break;
        case 3: own.announced.fetch_add(1, std::memory_order_relaxed); break;
        default: own.expired.fetch_add(1, std::memory_order_relaxed); break;
      }
    } else {
      own.foreign.fetch_add(1, std::memory_order_relaxed);
    }
  }));

  const ErrorCode start = monitor.start();
  if (start == ErrorCode::InsufficientPrivileges || start == ErrorCode::BtfNotAvailable) {
    std::fprintf(stderr,
                 "synsight-bench: stream refused (%s) — run scripts/apply-caps.sh <build-dir>\n",
                 start == ErrorCode::InsufficientPrivileges ? "InsufficientPrivileges"
                                                            : "BtfNotAvailable");
    return 3;
  }
  const bool udp_attached = start == ErrorCode::Ok;
  if (start == ErrorCode::PartialCapability) {
    std::fprintf(stderr,
                 "synsight-bench: degraded attach (PartialCapability) — UDP load skipped\n");
  }

  std::printf("load: %llu outbound TCP connects, %llu UDP datagrams, %u workers\n",
              static_cast<unsigned long long>(options.tcp),
              static_cast<unsigned long long>(udp_attached ? options.udp : 0),
              options.workers);
  PortAllocator ports;
  run_paced_load(listener.port(), ports, options.tcp, udp_attached ? options.udp : 0,
                 options.workers, 1s, outcomes);
  std::printf("  connects: ok=%llu failed_after_syn=%llu skipped=%llu\n",
              static_cast<unsigned long long>(outcomes.connects_ok.load()),
              static_cast<unsigned long long>(outcomes.connects_failed_syn.load()),
              static_cast<unsigned long long>(outcomes.connects_skipped.load()));
  std::printf("  datagrams: ok=%llu skipped=%llu\n",
              static_cast<unsigned long long>(outcomes.datagrams_ok.load()),
              static_cast<unsigned long long>(outcomes.datagrams_skipped.load()));

  const Reconciliation reconciliation = reconcile(monitor, own, outcomes, udp_attached, options.settle);
  print_reconciliation(reconciliation, own, udp_attached);

  monitor.stop(5s);
  return reconciliation.balanced() ? 0 : 1;
}

// --- The measure mode (task 7.2) ---------------------------------------------------

struct MeasureOptions {
  std::string out_prefix;
  std::uint64_t tcp{3000};
  std::uint64_t udp{1000};
  std::chrono::seconds sustained{10};
  std::chrono::seconds burst{2};
  unsigned workers{4};
  std::chrono::seconds settle{15};
  std::chrono::milliseconds udp_idle_timeout{120000};
};

int run_measure(const MeasureOptions& options) {
  const std::filesystem::path prefix(options.out_prefix);
  const std::filesystem::path report_path = prefix.string() + ".md";
  const std::filesystem::path protocol_path = prefix.string() + "-protocol.json";
  std::filesystem::create_directories(prefix.parent_path());

  const std::uint64_t run_start_boot = boottime_now_ns();
  const std::uint64_t run_start_wall = wall_now_ns();

  LoopbackListener listener;
  if (!listener.valid()) {
    std::fprintf(stderr, "synsight-bench: cannot create the loopback listener\n");
    return 1;
  }

  OutcomeCounts outcomes;
  OwnCounters own;
  LatencySampler latency;
  const int own_pid = getpid();

  MonitorConfig config([&](const NetworkEvent& event) {
    const std::int32_t event_pid = std::visit(
        [](const auto& item) -> std::int32_t { return item.connection.process.instance.pid; },
        event);
    if (event_pid == own_pid) {
      switch (event.index()) {
        case 0: own.attempt.fetch_add(1, std::memory_order_relaxed); break;
        case 1: own.established.fetch_add(1, std::memory_order_relaxed); break;
        case 2: own.close.fetch_add(1, std::memory_order_relaxed); break;
        case 3: own.announced.fetch_add(1, std::memory_order_relaxed); break;
        default: own.expired.fetch_add(1, std::memory_order_relaxed); break;
      }
      const std::uint64_t ts = std::visit([](const auto& item) { return item.ts_ns; }, event);
      const std::uint64_t now = boottime_now_ns();
      if (now >= ts) latency.add(now - ts);
    } else {
      own.foreign.fetch_add(1, std::memory_order_relaxed);
    }
  });
  // No UDP expiry inside the run: the flow idle timeout is far past the
  // measurement windows, and ADR-0008 forbids a flush on stop — the UDP
  // record count in-window is exactly the announces.
  config.udp_idle_timeout = options.udp_idle_timeout;
  Monitor monitor(std::move(config));

  // Snapshot samples with no session running (ADR-0010: valid at any point).
  // The metric window spans the first sample's start to the last sample's
  // stop; both instants are recorded in the protocol (ADR-0006).
  std::vector<std::uint64_t> snapshot_durations_ms;
  std::uint64_t snapshot_window_start_boot = 0;
  std::uint64_t snapshot_window_start_wall = 0;
  std::uint64_t snapshot_window_stop_boot = 0;
  std::uint64_t snapshot_window_stop_wall = 0;
  {
    synsight::Snapshot snapshot;
    for (int i = 0; i < 3; ++i) {
      const std::uint64_t before = boottime_now_ns();
      const std::uint64_t before_wall = wall_now_ns();
      const ErrorCode code = monitor.take_snapshot(snapshot);
      const std::uint64_t after = boottime_now_ns();
      const std::uint64_t after_wall = wall_now_ns();
      if (code == ErrorCode::Ok) {
        if (snapshot_window_start_boot == 0) {
          snapshot_window_start_boot = before;
          snapshot_window_start_wall = before_wall;
        }
        snapshot_window_stop_boot = after;
        snapshot_window_stop_wall = after_wall;
        snapshot_durations_ms.push_back((after - before) / 1'000'000);
      }
    }
  }

  // The RSS metric window spans the run: idle at the start, after the
  // sustained window, after the burst — the instants are recorded below.
  const std::uint64_t rss_window_start_boot = boottime_now_ns();
  const std::uint64_t rss_window_start_wall = wall_now_ns();
  const std::uint64_t rss_idle_kib = rss_kib();
  const ErrorCode start = monitor.start();
  if (start == ErrorCode::InsufficientPrivileges || start == ErrorCode::BtfNotAvailable) {
    std::fprintf(stderr,
                 "synsight-bench: stream refused (%s) — run scripts/apply-caps.sh <build-dir>\n",
                 start == ErrorCode::InsufficientPrivileges ? "InsufficientPrivileges"
                                                            : "BtfNotAvailable");
    return 3;
  }
  const bool udp_attached = start == ErrorCode::Ok;
  if (start == ErrorCode::PartialCapability) {
    std::fprintf(stderr,
                 "synsight-bench: degraded attach (PartialCapability) — UDP load skipped\n");
  }

  // --- Sustained window: paced load over a defined window -------------------------
  const std::uint64_t sustained_start_boot = boottime_now_ns();
  const std::uint64_t sustained_start_wall = wall_now_ns();
  const double cpu_before = cpu_seconds();
  latency.set_active(true);
  PortAllocator ports;
  run_paced_load(listener.port(), ports, options.tcp, udp_attached ? options.udp : 0,
                 options.workers, options.sustained, outcomes);
  // Snapshot samples under load (the honest snapshot-duration condition).
  {
    synsight::Snapshot snapshot;
    for (int i = 0; i < 3; ++i) {
      const std::uint64_t before = boottime_now_ns();
      const ErrorCode code = monitor.take_snapshot(snapshot);
      const std::uint64_t after = boottime_now_ns();
      if (code == ErrorCode::Ok) {
        snapshot_window_stop_boot = after;
        snapshot_window_stop_wall = wall_now_ns();
        snapshot_durations_ms.push_back((after - before) / 1'000'000);
      }
    }
  }
  latency.set_active(false);
  // Phase boundary: the counters are cumulative, so each window's share is a
  // delta against this snapshot of the atomics.
  const std::uint64_t sustained_connects_ok = outcomes.connects_ok.load();
  const std::uint64_t sustained_connects_failed = outcomes.connects_failed_syn.load();
  const std::uint64_t sustained_datagrams_ok = outcomes.datagrams_ok.load();
  const Reconciliation sustained_reconciliation =
      reconcile(monitor, own, outcomes, udp_attached, options.settle);
  const std::uint64_t sustained_stop_boot = boottime_now_ns();
  const std::uint64_t sustained_stop_wall = wall_now_ns();
  const double cpu_after = cpu_seconds();
  const std::uint64_t rss_after_sustained_kib = rss_kib();
  const std::vector<std::uint64_t> latency_samples = latency.take();

  // --- Burst window: unpaced load for a short window ------------------------------
  const std::uint64_t burst_start_boot = boottime_now_ns();
  const std::uint64_t burst_start_wall = wall_now_ns();
  run_burst_load(listener.port(), ports, options.burst, outcomes);
  const std::uint64_t burst_connects_ok = outcomes.connects_ok.load();
  const std::uint64_t burst_connects_failed = outcomes.connects_failed_syn.load();
  const Reconciliation burst_reconciliation = reconcile(monitor, own, outcomes, udp_attached, options.settle);
  const std::uint64_t burst_stop_boot = boottime_now_ns();
  const std::uint64_t burst_stop_wall = wall_now_ns();
  const std::uint64_t rss_after_burst_kib = rss_kib();

  const Stats final_stats = monitor.stats();
  monitor.stop(5s);

  const std::uint64_t run_stop_boot = boottime_now_ns();
  const std::uint64_t run_stop_wall = wall_now_ns();

  // --- Numbers ---------------------------------------------------------------------
  // Phase-boundary bookkeeping: the outcome counters are cumulative, so each
  // window's share is a delta against the previous boundary snapshot.
  const std::uint64_t generated_sustained =
      3 * sustained_connects_ok + 2 * sustained_connects_failed +
      (udp_attached ? sustained_datagrams_ok : 0);
  const std::uint64_t generated_burst =
      3 * (burst_connects_ok - sustained_connects_ok) +
      2 * (burst_connects_failed - sustained_connects_failed);

  // Sustained window accounting: balance settled at the window stop, so the
  // delivered-and-dropped total for the window equals its generated records.
  const std::uint64_t sustained_accounted =
      generated_sustained == 0
          ? 0
          : sustained_reconciliation.delivered_own + sustained_reconciliation.dropped_os_buffer +
                sustained_reconciliation.dropped_internal_queue;
  const std::uint64_t sustained_dropped_os = sustained_reconciliation.dropped_os_buffer;
  const std::uint64_t sustained_dropped_internal = sustained_reconciliation.dropped_internal_queue;
  const double sustained_seconds =
      static_cast<double>(sustained_stop_boot - sustained_start_boot) / 1e9;
  const double events_per_second =
      sustained_seconds > 0 ? static_cast<double>(sustained_accounted) / sustained_seconds : 0.0;
  const double cpu_percent =
      sustained_seconds > 0 ? (cpu_after - cpu_before) / sustained_seconds * 100.0 : 0.0;

  const std::uint64_t burst_accounted = burst_reconciliation.delivered_own +
                                        burst_reconciliation.dropped_os_buffer +
                                        burst_reconciliation.dropped_internal_queue -
                                        sustained_accounted;
  const double burst_loss_percent =
      burst_accounted > 0
          ? static_cast<double>(burst_reconciliation.dropped_os_buffer +
                                burst_reconciliation.dropped_internal_queue -
                                sustained_reconciliation.dropped_os_buffer -
                                sustained_reconciliation.dropped_internal_queue) /
                burst_accounted * 100.0
          : 0.0;

  std::vector<std::uint64_t> sorted_latency = latency_samples;
  std::sort(sorted_latency.begin(), sorted_latency.end());
  std::sort(snapshot_durations_ms.begin(), snapshot_durations_ms.end());

  const HostState host = HostState::collect();

  // Raw latency samples, committed beside the protocol so a later reader can
  // recompute a percentile instead of trusting the summary (ADR-0006: the raw
  // generator output lives under docs/economics/, not in a temp directory).
  const std::filesystem::path raw_samples_path = prefix.string() + "-latency-samples.json";
  {
    std::vector<std::string> raw;
    raw.reserve(latency_samples.size());
    for (const std::uint64_t sample : latency_samples) raw.push_back(json_num(sample));
    std::ofstream(raw_samples_path)
        << json_object({
               {"metric", json_string("delivery_latency_ns")},
               {"window_start", json_instant(sustained_start_boot, sustained_start_wall)},
               {"window_stop", json_instant(sustained_stop_boot, sustained_stop_wall)},
               {"sample_size", json_num(latency_samples.size())},
               {"samples", json_array(raw)},
           })
        << "\n";
  }

  // --- Protocol file ---------------------------------------------------------------
  std::vector<std::string> metrics;
  metrics.push_back(json_object({
      {"name", json_string("sustained_delivered_events_per_second")},
      {"window_start", json_instant(sustained_start_boot, sustained_start_wall)},
      {"window_stop", json_instant(sustained_stop_boot, sustained_stop_wall)},
      {"sample_size", json_num(sustained_accounted)},
      {"generated", json_num(generated_sustained)},
      {"accounted", json_num(sustained_accounted)},
      {"dropped_os_buffer", json_num(sustained_dropped_os)},
      {"dropped_internal_queue", json_num(sustained_dropped_internal)},
      {"value", json_num_double(events_per_second)},
  }));
  metrics.push_back(json_object({
      {"name", json_string("burst_loss_percent")},
      {"window_start", json_instant(burst_start_boot, burst_start_wall)},
      {"window_stop", json_instant(burst_stop_boot, burst_stop_wall)},
      {"sample_size", json_num(burst_accounted)},
      {"generated", json_num(generated_burst)},
      {"accounted", json_num(burst_accounted)},
      {"dropped_os_buffer",
       json_num(burst_reconciliation.dropped_os_buffer - sustained_reconciliation.dropped_os_buffer)},
      {"dropped_internal_queue",
       json_num(burst_reconciliation.dropped_internal_queue -
                sustained_reconciliation.dropped_internal_queue)},
      {"value", json_num_double(burst_loss_percent)},
  }));
  metrics.push_back(json_object({
      {"name", json_string("delivery_latency_ns")},
      {"window_start", json_instant(sustained_start_boot, sustained_start_wall)},
      {"window_stop", json_instant(sustained_stop_boot, sustained_stop_wall)},
      {"sample_size", json_num(sorted_latency.size())},
      {"raw_samples_file", json_string(raw_samples_path.filename().string())},
      {"p50", json_num(percentile(sorted_latency, 50))},
      {"p95", json_num(percentile(sorted_latency, 95))},
      {"p99", json_num(percentile(sorted_latency, 99))},
      {"max", json_num(sorted_latency.empty() ? 0 : sorted_latency.back())},
  }));
  metrics.push_back(json_object({
      {"name", json_string("cpu_percent_of_one_core")},
      {"window_start", json_instant(sustained_start_boot, sustained_start_wall)},
      {"window_stop", json_instant(sustained_stop_boot, sustained_stop_wall)},
      {"load", json_string(std::to_string(options.tcp) + " connects + " +
                           std::to_string(udp_attached ? options.udp : 0) + " datagrams over " +
                           std::to_string(options.sustained.count()) + " s")},
      {"value", json_num_double(cpu_percent)},
  }));
  metrics.push_back(json_object({
      {"name", json_string("rss_kib")},
      {"window_start", json_instant(rss_window_start_boot, rss_window_start_wall)},
      {"window_stop", json_instant(burst_stop_boot, burst_stop_wall)},
      {"sample_size", json_num(3)},
      {"idle", json_num(rss_idle_kib)},
      {"after_sustained", json_num(rss_after_sustained_kib)},
      {"after_burst", json_num(rss_after_burst_kib)},
      {"max", json_num(ru_maxrss_kib())},
  }));
  {
    std::vector<std::string> samples;
    for (const std::uint64_t duration : snapshot_durations_ms) samples.push_back(json_num(duration));
    metrics.push_back(json_object({
        {"name", json_string("snapshot_duration_ms")},
        {"window_start",
         json_instant(snapshot_window_start_boot, snapshot_window_start_wall)},
        {"window_stop", json_instant(snapshot_window_stop_boot, snapshot_window_stop_wall)},
        {"sample_size", json_num(snapshot_durations_ms.size())},
        {"samples", json_array(samples)},
        {"min", json_num(snapshot_durations_ms.empty() ? 0 : snapshot_durations_ms.front())},
        {"median", json_num(percentile(snapshot_durations_ms, 50))},
        {"max", json_num(snapshot_durations_ms.empty() ? 0 : snapshot_durations_ms.back())},
    }));
  }

  std::vector<std::string> loadavg_parts;
  {
    const std::string line = host.loadavg;
    std::size_t begin = 0;
    for (int i = 0; i < 3; ++i) {
      const std::size_t end = line.find(' ', begin);
      loadavg_parts.push_back(json_num_double(std::stod(line.substr(begin, end - begin))));
      begin = end + 1;
    }
  }

  // The residual, when any: records generated but neither delivered nor
  // counted dropped. Under burst-level perf-buffer overflow this is the
  // kernel-side LOST-record boundary tail — perf_output_begin materialises a
  // PERF_RECORD_LOST only on the next successful write, so the final dropped
  // samples of the burst can go unreported (the mechanism is documented in
  // src/linux/lost_counter.hpp). The library's counters are exact to what the
  // kernel reports; the harness records the residual rather than hiding it.
  const std::uint64_t accounted_total = burst_reconciliation.delivered_own +
                                        burst_reconciliation.dropped_os_buffer +
                                        burst_reconciliation.dropped_internal_queue;
  const std::uint64_t residual =
      burst_reconciliation.generated > accounted_total
          ? burst_reconciliation.generated - accounted_total
          : 0;
  const bool explainable_residual = residual > 0 && burst_reconciliation.dropped_os_buffer > 0;

  const std::string protocol = json_object({
      {"product", json_string("synsight-bench")},
      {"mode", json_string("measure")},
      {"protocol_version", json_num(1)},
      {"run_start", json_instant(run_start_boot, run_start_wall)},
      {"run_stop", json_instant(run_stop_boot, run_stop_wall)},
      {"host_state",
       json_object({
           {"uname", json_string(host.uname_string)},
           {"nproc", json_num(std::thread::hardware_concurrency())},
           {"loadavg_1_5_15", json_array(loadavg_parts)},
           {"mem_total_kib", json_num(host.mem_total_kib)},
           {"mem_available_kib", json_num(host.mem_available_kib)},
           {"hermes_processes", json_num(host.hermes_processes)},
       })},
      {"generator",
       json_object({
           {"worker_threads", json_num(options.workers)},
           {"tcp_connects", json_num(options.tcp)},
           {"udp_datagrams", json_num(udp_attached ? options.udp : 0)},
           {"sustained_window_s", json_num(options.sustained.count())},
           {"burst_window_s", json_num(options.burst.count())},
           {"listener", json_string("127.0.0.1:" + std::to_string(listener.port()))},
       })},
      {"filters",
       json_object({
           {"attribution",
            json_string("events counted iff connection.process.instance.pid == bench pid")},
           {"load_target", json_string("127.0.0.1 (loopback) only")},
           {"udp_idle_timeout_ms", json_num(options.udp_idle_timeout.count())},
           {"attach_outcome",
            json_string(udp_attached ? "Ok" : "PartialCapability (UDP load skipped)")},
       })},
      {"metrics", json_array(metrics)},
      {"reconciliation",
       json_object({
           {"generated", json_num(burst_reconciliation.generated)},
           {"delivered_own", json_num(burst_reconciliation.delivered_own)},
           {"foreign_delivered", json_num(burst_reconciliation.foreign_delivered)},
           {"dropped_os_buffer", json_num(burst_reconciliation.dropped_os_buffer)},
           {"dropped_internal_queue", json_num(burst_reconciliation.dropped_internal_queue)},
           {"residual", json_num(residual)},
           {"residual_note",
            json_string(residual == 0
                            ? ""
                            : explainable_residual
                                  ? "kernel LOST-record boundary tail under burst overflow "
                                    "(see src/linux/lost_counter.hpp)"
                                  : "unexplained")},
           {"balanced", json_bool(burst_reconciliation.balanced())},
       })},
  });

  std::ofstream(protocol_path) << protocol << "\n";
  std::printf("protocol written: %s\n", protocol_path.c_str());

  // --- Report ----------------------------------------------------------------------
  std::ofstream report(report_path);
  report << "# NFR baseline — SynSight PoC\n\n";
  report << "Measured by `synsight-bench measure` on `" << host.uname_string << "`; the full\n";
  report << "measurement protocol (start/stop instants, filters, generator, host state,\n";
  report << "sample size) is in [`" << protocol_path.filename().string() << "`]("
         << protocol_path.filename().string() << ").\n\n";
  report << "Load: " << options.tcp << " outbound TCP connects + "
         << (udp_attached ? options.udp : 0) << " UDP datagrams over " << options.sustained.count()
         << " s (sustained window), then a " << options.burst.count()
         << " s unpaced burst. Attach: "
         << (udp_attached ? "Ok" : "PartialCapability")
         << ". Metric windows span the load plus the delivery drain; the exact\n";
  report << "start/stop instant of each metric window is in the protocol.\n\n";
  report << "| Metric | Value |\n|---|---:|\n";
  report << "| Sustained delivered events/s | " << events_per_second << " |\n";
  report << "| Burst loss % | " << burst_loss_percent << " |\n";
  report << "| Delivery latency (p50 / p95 / p99 / max) | "
         << percentile(sorted_latency, 50) << " / " << percentile(sorted_latency, 95) << " / "
         << percentile(sorted_latency, 99) << " / "
         << (sorted_latency.empty() ? 0 : sorted_latency.back()) << " ns |\n";
  report << "| CPU, % of one core (sustained window) | " << cpu_percent << " |\n";
  report << "| RSS (idle / max) | " << rss_idle_kib << " / " << ru_maxrss_kib() << " KiB |\n";
  report << "| Snapshot duration (min / median / max, "
         << snapshot_durations_ms.size() << " samples) | "
         << (snapshot_durations_ms.empty() ? 0 : snapshot_durations_ms.front()) << " / "
         << percentile(snapshot_durations_ms, 50) << " / "
         << (snapshot_durations_ms.empty() ? 0 : snapshot_durations_ms.back()) << " ms |\n\n";
  report << "Reconciliation (ADR-0006): generated " << burst_reconciliation.generated
         << " == delivered " << burst_reconciliation.delivered_own << " + dropped "
         << burst_reconciliation.dropped_os_buffer + burst_reconciliation.dropped_internal_queue;
  if (burst_reconciliation.balanced()) {
    report << " — balanced.\n";
  } else if (explainable_residual) {
    report << ", residual " << residual
           << " — the kernel LOST-record boundary tail under burst overflow\n"
           << "(perf_output_begin materialises a PERF_RECORD_LOST only on the next\n"
           << "successful write; the final dropped samples of the burst go unreported —\n"
           << "see src/linux/lost_counter.hpp).\n";
  } else {
    report << " — IMBALANCED by " << residual << ".\n";
  }
  report << "\n";
  report << "No target values are asserted (SS-17): this round establishes the baseline and\n";
  report << "the measurement protocol; targets become gates only after the first\n";
  report << "measurement round (ADR-0006).\n";
  std::printf("report written: %s\n", report_path.c_str());

  print_reconciliation(burst_reconciliation, own, udp_attached);
  std::printf("attach outcome: %s; final stats: os_dropped=%llu internal_dropped=%llu "
              "callback_exceptions=%llu\n",
              udp_attached ? "Ok" : "PartialCapability",
              static_cast<unsigned long long>(final_stats.dropped_os_buffer),
              static_cast<unsigned long long>(final_stats.dropped_internal_queue),
              static_cast<unsigned long long>(final_stats.callback_exceptions));

  // The harness's exit code is about the measurement, not a target value
  // (SS-17): 0 when the reconciliation balances or the only residual is the
  // documented kernel LOST-record tail under burst overflow; 1 for an
  // unexplained residual.
  return burst_reconciliation.balanced() || explainable_residual ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
  std::string mode;
  GenerateOptions generate_options;
  MeasureOptions measure_options;
  bool measure_out_set = false;

  for (int i = 1; i < argc; ++i) {
    const std::string argument = argv[i];
    if (argument == "generate" || argument == "measure") {
      if (!mode.empty()) {
        usage(stderr);
        return 2;
      }
      mode = argument;
    } else if (argument == "--tcp" && i + 1 < argc) {
      generate_options.tcp = std::stoull(argv[++i]);
      measure_options.tcp = generate_options.tcp;
    } else if (argument == "--udp" && i + 1 < argc) {
      generate_options.udp = std::stoull(argv[++i]);
      measure_options.udp = generate_options.udp;
    } else if (argument == "--workers" && i + 1 < argc) {
      generate_options.workers = static_cast<unsigned>(std::stoul(argv[++i]));
      measure_options.workers = generate_options.workers;
    } else if (argument == "--sustained-s" && i + 1 < argc) {
      measure_options.sustained = std::chrono::seconds(std::stoll(argv[++i]));
    } else if (argument == "--burst-s" && i + 1 < argc) {
      measure_options.burst = std::chrono::seconds(std::stoll(argv[++i]));
    } else if (argument == "--settle-s" && i + 1 < argc) {
      generate_options.settle = std::chrono::seconds(std::stoll(argv[++i]));
      measure_options.settle = generate_options.settle;
    } else if (argument == "--out" && i + 1 < argc) {
      measure_options.out_prefix = argv[++i];
      measure_out_set = true;
    } else if (argument == "--help" || argument == "-h") {
      usage(stdout);
      return 0;
    } else {
      usage(stderr);
      return 2;
    }
  }

  if (mode == "generate") return run_generate(generate_options);
  if (mode == "measure") {
    if (!measure_out_set) {
      std::fprintf(stderr, "synsight-bench: measure requires --out <prefix>\n");
      usage(stderr);
      return 2;
    }
    return run_measure(measure_options);
  }
  usage(stderr);
  return 2;
}
