// SPDX-License-Identifier: Apache-2.0
// Tasks 3.1 + 3.3 + 3.4 (e2e): the real SOCK_DIAG + /proc snapshot on this
// host, unprivileged. Enumerates sockets the test process itself holds
// (loopback only, no network access): TCP v4/v6/v4-mapped with states,
// connected UDP (v4 + v6), and an unconnected UDP socket that must NOT
// appear. A dumpable=0 child proves an unreadable path still yields a record
// with the matching completeness mark (SS-2). No monitor is constructed —
// the snapshot works without a session (SS-1).
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "platform_backend.hpp"
#include "proc_walk.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::Completeness;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Protocol;
using synsight::Snapshot;
using synsight::TcpState;
using synsight::detail::PlatformBackend;
using synsight::detail::make_backend;
using synsight::detail::set_backend_factory;
using synsight::linux::parse_netns_inode;
using synsight::linux::path_basename;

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

 private:
  int fd_;
};

std::uint16_t bound_port(int fd, int family) {
  if (family == AF_INET) {
    sockaddr_in address{};
    socklen_t length = sizeof(address);
    CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    return ntohs(address.sin_port);
  }
  sockaddr_in6 address{};
  socklen_t length = sizeof(address);
  CHECK(::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0);
  return ntohs(address.sin6_port);
}

// An established TCP pair; the listener stays open so the snapshot also
// reports it in state Listen.
struct TcpPair {
  Fd listener;
  Fd client;
  Fd server;
  std::uint16_t server_port{0};
  std::uint16_t client_port{0};
};

TcpPair make_tcp_pair(int family, const sockaddr* bind_address, socklen_t bind_length) {
  TcpPair pair{
      Fd(::socket(family, SOCK_STREAM, 0)),
      Fd(::socket(family, SOCK_STREAM, 0)),
      Fd(-1),
  };
  CHECK(pair.listener.get() >= 0);
  CHECK(pair.client.get() >= 0);
  CHECK(::bind(pair.listener.get(), bind_address, bind_length) == 0);
  CHECK(::listen(pair.listener.get(), 1) == 0);
  pair.server_port = bound_port(pair.listener.get(), family);
  if (family == AF_INET) {
    sockaddr_in address{};
    std::memcpy(&address, bind_address, sizeof(address));
    address.sin_port = htons(pair.server_port);
    CHECK(::connect(pair.client.get(), reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)) == 0);
  } else {
    sockaddr_in6 address{};
    std::memcpy(&address, bind_address, sizeof(address));
    address.sin6_port = htons(pair.server_port);
    CHECK(::connect(pair.client.get(), reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)) == 0);
  }
  pair.server = Fd(::accept(pair.listener.get(), nullptr, nullptr));
  CHECK(pair.server.get() >= 0);
  pair.client_port = bound_port(pair.client.get(), family);
  return pair;
}

sockaddr_in loopback_v4() {
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(0x7f000001u);
  return address;
}

sockaddr_in6 loopback_v6() {
  sockaddr_in6 address{};
  address.sin6_family = AF_INET6;
  address.sin6_addr = in6addr_loopback;
  return address;
}

// A connected UDP socket (a non-zero remote endpoint).
struct UdpConnected {
  Fd socket;
  std::uint16_t local_port{0};
};

UdpConnected make_connected_udp(int family, const sockaddr* bind_address,
                                socklen_t bind_length) {
  UdpConnected udp{Fd(::socket(family, SOCK_DGRAM, 0)), 0};
  CHECK(udp.socket.get() >= 0);
  CHECK(::bind(udp.socket.get(), bind_address, bind_length) == 0);
  udp.local_port = bound_port(udp.socket.get(), family);
  if (family == AF_INET) {
    sockaddr_in remote{};
    std::memcpy(&remote, bind_address, sizeof(remote));
    remote.sin_port = htons(53);  // need not exist: connect(2) on UDP
    CHECK(::connect(udp.socket.get(), reinterpret_cast<const sockaddr*>(&remote),
                    sizeof(remote)) == 0);
  } else {
    sockaddr_in6 remote{};
    std::memcpy(&remote, bind_address, sizeof(remote));
    remote.sin6_port = htons(53);
    CHECK(::connect(udp.socket.get(), reinterpret_cast<const sockaddr*>(&remote),
                    sizeof(remote)) == 0);
  }
  return udp;
}

// --- Snapshot lookup helpers ---------------------------------------------------

bool address_is(const synsight::IpAddress& address, AddressFamily family,
                std::initializer_list<std::uint8_t> expected) {
  if (address.family != family) {
    return false;
  }
  std::size_t i = 0;
  for (const std::uint8_t byte : expected) {
    if (i >= 16 || address.bytes[i] != byte) {
      return false;
    }
    ++i;
  }
  return true;
}

const ConnectionInfo* find_tcp(const Snapshot& snapshot, std::uint16_t local_port,
                               std::uint16_t remote_port) {
  for (const ConnectionInfo& record : snapshot) {
    if (record.protocol == Protocol::Tcp && record.local.port == local_port &&
        record.remote.port == remote_port) {
      return &record;
    }
  }
  return nullptr;
}

const ConnectionInfo* find_udp(const Snapshot& snapshot, std::uint16_t local_port) {
  for (const ConnectionInfo& record : snapshot) {
    if (record.protocol == Protocol::Udp && record.local.port == local_port) {
      return &record;
    }
  }
  return nullptr;
}

const ConnectionInfo* find_listener(const Snapshot& snapshot, std::uint16_t port) {
  for (const ConnectionInfo& record : snapshot) {
    if (record.protocol == Protocol::Tcp && record.tcp_state == TcpState::Listen &&
        record.local.port == port) {
      return &record;
    }
  }
  return nullptr;
}

// The identity every one of our records must carry: this process, quantised
// start time, the exe path /proc reports, the host netns inode, complete.
void check_own_identity(const ConnectionInfo& record) {
  CHECK(record.process.instance.pid == static_cast<std::int32_t>(::getpid()));
  CHECK(record.process.instance.start_time_ns != 0);
  CHECK(record.process.instance.start_time_ns % 10'000'000ull == 0);
  std::string exe(4096, '\0');
  const ssize_t exe_length = ::readlink("/proc/self/exe", exe.data(), exe.size());
  CHECK(exe_length > 0);
  exe.resize(static_cast<std::size_t>(exe_length));
  CHECK(record.process.exe_path == exe);
  CHECK(record.process.short_name == path_basename(exe));
  std::string netns(4096, '\0');
  const ssize_t netns_length = ::readlink("/proc/self/ns/net", netns.data(), netns.size());
  CHECK(netns_length > 0);
  netns.resize(static_cast<std::size_t>(netns_length));
  const std::optional<std::uint64_t> netns_inode = parse_netns_inode(netns);
  CHECK(netns_inode && record.netns_inode == *netns_inode);
  CHECK(record.netns_cookie == 0);  // zero on the snapshot path (ADR-0009)
  CHECK(!record.is_container);
  CHECK(record.cgroup_id == 0);
  CHECK(record.completeness == Completeness::Complete);
}

// This binary is the unprivileged path (ADR-0010): it must run with no
// effective capabilities. With cap_sys_ptrace + cap_dac_read_search the /proc
// walk CAN read an undumpable child's fd directory, so the ProcessExited mark
// the SS-2 assertion below depends on is absent and the test fails at the
// completeness CHECK with no hint that the environment is at fault. Guard up
// front so a capability mis-grant (scripts/apply-caps.sh must not grant to
// this binary) fails here, loudly, instead of mid-run.
void check_no_effective_caps() {
  std::ifstream status("/proc/self/status");
  CHECK(static_cast<bool>(status));
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind("CapEff:", 0) != 0) {
      continue;
    }
    if (line != "CapEff:\t0000000000000000") {
      std::fprintf(stderr,
                   "test_snapshot_e2e must run unprivileged (ADR-0010) but has "
                   "effective capabilities (%s). The snapshot e2e binary must not be "
                   "granted file capabilities — see scripts/apply-caps.sh; strip them "
                   "with setcap -r and run again.\n",
                   line.c_str());
      std::exit(1);
    }
    return;
  }
  std::fprintf(stderr, "test_snapshot_e2e: CapEff line missing from /proc/self/status\n");
  std::exit(1);
}

// --- 3.1 + 3.4: the live snapshot enumerates real sockets -----------------------

void test_live_snapshot_records() {
  const sockaddr_in v4 = loopback_v4();
  const sockaddr_in6 v6 = loopback_v6();
  TcpPair tcp4 = make_tcp_pair(AF_INET, reinterpret_cast<const sockaddr*>(&v4), sizeof(v4));
  TcpPair tcp6 = make_tcp_pair(AF_INET6, reinterpret_cast<const sockaddr*>(&v6), sizeof(v6));

  // IPv4-mapped: a dual-stack v6 listener on :: accepts a v4 connection; the
  // accepted socket is family Ipv6 with ::ffff:127.0.0.1 on both ends.
  sockaddr_in6 any6{};
  any6.sin6_family = AF_INET6;
  any6.sin6_addr = in6addr_any;
  Fd mapped_listener(::socket(AF_INET6, SOCK_STREAM, 0));
  CHECK(mapped_listener.get() >= 0);
  const int v6_only_off = 0;
  CHECK(::setsockopt(mapped_listener.get(), IPPROTO_IPV6, IPV6_V6ONLY, &v6_only_off,
                     sizeof(v6_only_off)) == 0);
  CHECK(::bind(mapped_listener.get(), reinterpret_cast<const sockaddr*>(&any6),
               sizeof(any6)) == 0);
  CHECK(::listen(mapped_listener.get(), 1) == 0);
  const std::uint16_t mapped_port = bound_port(mapped_listener.get(), AF_INET6);
  Fd mapped_client(::socket(AF_INET, SOCK_STREAM, 0));
  CHECK(mapped_client.get() >= 0);
  sockaddr_in mapped_remote{};
  mapped_remote.sin_family = AF_INET;
  mapped_remote.sin_addr.s_addr = htonl(0x7f000001u);
  mapped_remote.sin_port = htons(mapped_port);
  CHECK(::connect(mapped_client.get(), reinterpret_cast<const sockaddr*>(&mapped_remote),
                  sizeof(mapped_remote)) == 0);
  Fd mapped_server(::accept(mapped_listener.get(), nullptr, nullptr));
  CHECK(mapped_server.get() >= 0);
  const std::uint16_t mapped_client_port = bound_port(mapped_client.get(), AF_INET);

  UdpConnected udp4 = make_connected_udp(AF_INET, reinterpret_cast<const sockaddr*>(&v4),
                                         sizeof(v4));
  UdpConnected udp6 = make_connected_udp(AF_INET6, reinterpret_cast<const sockaddr*>(&v6),
                                         sizeof(v6));

  // Unconnected UDP: bound, no remote endpoint — must NOT appear (the only
  // kind without a remote endpoint is the unconnected one, design.md
  // Decision 4).
  Fd unconnected_udp(::socket(AF_INET, SOCK_DGRAM, 0));
  CHECK(unconnected_udp.get() >= 0);
  CHECK(::bind(unconnected_udp.get(), reinterpret_cast<const sockaddr*>(&v4), sizeof(v4)) == 0);
  const std::uint16_t unconnected_port = bound_port(unconnected_udp.get(), AF_INET);

  // The snapshot works with no monitor at all — the default backend only
  // (SS-1, task 3.4's wiring).
  set_backend_factory({});
  std::unique_ptr<PlatformBackend> backend = make_backend();
  Snapshot snapshot;
  CHECK(backend->take_snapshot(snapshot) == ErrorCode::Ok);
  CHECK(!snapshot.empty());  // smoke: a live snapshot returns records

  // The v4 pair: both directions, established, correctly attributed.
  const ConnectionInfo* v4_server = find_tcp(snapshot, tcp4.server_port, tcp4.client_port);
  CHECK(v4_server != nullptr);
  CHECK(address_is(v4_server->local.address, AddressFamily::Ipv4, {127, 0, 0, 1}));
  CHECK(address_is(v4_server->remote.address, AddressFamily::Ipv4, {127, 0, 0, 1}));
  CHECK(v4_server->tcp_state == TcpState::Established);
  check_own_identity(*v4_server);
  const ConnectionInfo* v4_client = find_tcp(snapshot, tcp4.client_port, tcp4.server_port);
  CHECK(v4_client != nullptr);
  CHECK(v4_client->tcp_state == TcpState::Established);
  check_own_identity(*v4_client);

  // The listener, in state Listen.
  const ConnectionInfo* v4_listener = find_listener(snapshot, tcp4.server_port);
  CHECK(v4_listener != nullptr);
  CHECK(v4_listener->remote.port == 0);
  CHECK(v4_listener->tcp_state == TcpState::Listen);

  // The v6 pair: ::1, family Ipv6.
  const ConnectionInfo* v6_server = find_tcp(snapshot, tcp6.server_port, tcp6.client_port);
  CHECK(v6_server != nullptr);
  CHECK(v6_server->local.address.family == AddressFamily::Ipv6);
  CHECK(address_is(v6_server->local.address, AddressFamily::Ipv6,
                   {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
  CHECK(v6_server->tcp_state == TcpState::Established);
  check_own_identity(*v6_server);

  // The v4-mapped accepted socket: family stays Ipv6, canonical
  // ::ffff:127.0.0.1 on both ends, represented without loss (snapshot spec).
  const ConnectionInfo* mapped = find_tcp(snapshot, mapped_port, mapped_client_port);
  CHECK(mapped != nullptr);
  CHECK(mapped->local.address.family == AddressFamily::Ipv6);
  CHECK(address_is(mapped->local.address, AddressFamily::Ipv6,
                   {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}));
  CHECK(address_is(mapped->remote.address, AddressFamily::Ipv6,
                   {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1}));
  CHECK(mapped->tcp_state == TcpState::Established);
  check_own_identity(*mapped);
  // The v4 client side of the same connection keeps its own family.
  const ConnectionInfo* mapped_client_record = find_tcp(snapshot, mapped_client_port, mapped_port);
  CHECK(mapped_client_record != nullptr);
  CHECK(mapped_client_record->local.address.family == AddressFamily::Ipv4);
  check_own_identity(*mapped_client_record);

  // Connected UDP: present, protocol Udp, no TCP state, remote endpoint set.
  const ConnectionInfo* udp4_record = find_udp(snapshot, udp4.local_port);
  CHECK(udp4_record != nullptr);
  CHECK(udp4_record->remote.port == 53);
  CHECK(udp4_record->tcp_state == TcpState::Unknown);
  check_own_identity(*udp4_record);
  const ConnectionInfo* udp6_record = find_udp(snapshot, udp6.local_port);
  CHECK(udp6_record != nullptr);
  CHECK(udp6_record->remote.port == 53);
  CHECK(udp6_record->local.address.family == AddressFamily::Ipv6);
  check_own_identity(*udp6_record);

  // Unconnected UDP: absent.
  CHECK(find_udp(snapshot, unconnected_port) == nullptr);

  // Deterministic re-run: the held connections are all still there.
  Snapshot again;
  CHECK(backend->take_snapshot(again) == ErrorCode::Ok);
  CHECK(find_tcp(again, tcp4.server_port, tcp4.client_port) != nullptr);
  CHECK(find_tcp(again, tcp6.server_port, tcp6.client_port) != nullptr);
  CHECK(find_tcp(again, mapped_port, mapped_client_port) != nullptr);
  CHECK(find_udp(again, udp4.local_port) != nullptr);
  CHECK(find_udp(again, udp6.local_port) != nullptr);
}

// --- 3.3: an unreadable path still yields a marked record -----------------------

// Two pipes keep the handshake race-free: the report pipe carries the child's
// port report (nothing else reads it, so the report arrives intact), and the
// lifetime pipe carries no data at all — the parent holds its write end open
// while it takes the snapshot, so the child's read blocks until the parent
// closes it (EOF). A single pipe cannot do both: the child's blocking read
// would consume the first byte of its own report before the parent drains it
// (the parent's write end is closed, so the read returns the buffered byte or
// EOF instead of blocking), which both truncates the report and releases the
// child — closing the pair — before the snapshot runs.
void test_unreadable_path_still_yields_record() {
  int report_pipe[2];
  int lifetime_pipe[2];
  CHECK(::pipe(report_pipe) == 0);
  CHECK(::pipe(lifetime_pipe) == 0);
  const pid_t child = ::fork();
  CHECK(child >= 0);
  if (child == 0) {
    // Child: an established loopback pair held open, with the process made
    // undumpable so the parent's /proc walk cannot read its fd directory
    // (EACCES — the unreadable path of SS-2). Report the ports, then block on
    // the lifetime pipe until the parent closes its write end (EOF).
    ::close(report_pipe[0]);
    ::close(lifetime_pipe[1]);
    ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    const sockaddr_in v4 = loopback_v4();
    TcpPair pair = make_tcp_pair(AF_INET, reinterpret_cast<const sockaddr*>(&v4), sizeof(v4));
    const std::string port = std::to_string(pair.server_port) + " " +
                             std::to_string(pair.client_port) + "\n";
    const ssize_t written = ::write(report_pipe[1], port.data(), port.size());
    ::close(report_pipe[1]);
    if (written != static_cast<ssize_t>(port.size())) {
      _exit(1);
    }
    char byte = 0;
    const ssize_t read_back = ::read(lifetime_pipe[0], &byte, 1);  // blocks until EOF
    _exit(read_back == 0 ? 0 : 1);
  }

  ::close(report_pipe[1]);
  ::close(lifetime_pipe[0]);
  // Wait on the observable (the child's port report), not a sleep.
  std::string report;
  {
    pollfd poll_fd{report_pipe[0], POLLIN, 0};
    CHECK(::poll(&poll_fd, 1, 10'000) == 1);
    char byte = 0;
    while (report.empty() || report.back() != '\n') {
      CHECK(::read(report_pipe[0], &byte, 1) == 1);
      report.push_back(byte);
    }
  }
  const std::size_t split = report.find(' ');
  CHECK(split != std::string::npos);
  const std::uint16_t child_port = static_cast<std::uint16_t>(std::stoul(report.substr(0, split)));
  const std::uint16_t child_client_port =
      static_cast<std::uint16_t>(std::stoul(report.substr(split + 1)));

  // The child still holds the pair open: the lifetime pipe's write end is
  // open, so the child's read blocks and its sockets stay in the table.
  std::unique_ptr<PlatformBackend> backend = make_backend();
  Snapshot snapshot;
  CHECK(backend->take_snapshot(snapshot) == ErrorCode::Ok);

  // The accepted socket's record is still returned with its endpoints, marked
  // with the matching reason: the walk cannot map the inode (the fd
  // directory is EACCES for an undumpable process), so the owner is
  // indistinguishable from one that exited mid-walk — ProcessExited
  // (design.md Decision 4). The listener side of the pair is reported the
  // same way.
  const ConnectionInfo* record = find_tcp(snapshot, child_port, child_client_port);
  CHECK(record != nullptr);
  CHECK(record->tcp_state == TcpState::Established);
  CHECK(address_is(record->local.address, AddressFamily::Ipv4, {127, 0, 0, 1}));
  CHECK(address_is(record->remote.address, AddressFamily::Ipv4, {127, 0, 0, 1}));
  CHECK((static_cast<std::uint8_t>(record->completeness) &
         static_cast<std::uint8_t>(Completeness::ProcessExited)) != 0);
  CHECK(record->process.instance.pid == 0);
  CHECK(record->process.exe_path.empty());
  CHECK(record->process.short_name.empty());
  CHECK(record->netns_inode == 0);
  const ConnectionInfo* child_listener = find_listener(snapshot, child_port);
  CHECK(child_listener != nullptr);
  CHECK((static_cast<std::uint8_t>(child_listener->completeness) &
         static_cast<std::uint8_t>(Completeness::ProcessExited)) != 0);

  ::close(lifetime_pipe[1]);  // EOF: the child exits
  int status = 0;
  CHECK(::waitpid(child, &status, 0) == child);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

}  // namespace

int main() {
  check_no_effective_caps();
  test_live_snapshot_records();
  test_unreadable_path_still_yields_record();
  return 0;
}
