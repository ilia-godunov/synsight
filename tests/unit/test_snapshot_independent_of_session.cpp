// SPDX-License-Identifier: Apache-2.0
// Task 3.4: the Linux backend is the default behind make_backend(), and
// take_snapshot() consults only the backend — never session state — so its
// output is identical with or without a running monitor (ADR-0010,
// design.md Decision 2). The session side runs against the fake backend; the
// snapshot side is the real Linux backend enumerating a loopback connection
// the test process itself holds (unprivileged, no network access). The
// stub's start_stream behaviour stays intact: InsufficientPrivileges
// (SPEC §7) until the stream lands with slice 4.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>

#include "fake_backend.hpp"
#include "linux_backend.hpp"
#include "proc_walk.hpp"
#include "synsight/monitor.hpp"
#include "test_util.hpp"

namespace {

using namespace std::chrono_literals;
using synsight::Completeness;
using synsight::ConnectionInfo;
using synsight::ErrorCode;
using synsight::Monitor;
using synsight::MonitorConfig;
using synsight::NetworkEvent;
using synsight::Protocol;
using synsight::Snapshot;
using synsight::TcpState;
using synsight::detail::StreamSource;
using synsight::detail::make_backend;
using synsight::detail::set_backend_factory;
using synsight::linux::LinuxBackend;
using test_util::EventSink;

// An established loopback TCP pair held by the test process, so the real
// enumeration has a deterministic record to report. RAII: everything closes
// on destruction.
class LoopbackTcpPair {
 public:
  LoopbackTcpPair() {
    listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
    client_ = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(listener_ >= 0 && client_ >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7f000001u);
    CHECK(::bind(listener_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    CHECK(::listen(listener_, 1) == 0);
    socklen_t length = sizeof(address);
    CHECK(::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    server_port_ = ntohs(address.sin_port);
    CHECK(::connect(client_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    server_ = ::accept(listener_, nullptr, nullptr);
    CHECK(server_ >= 0);
    length = sizeof(address);
    CHECK(::getsockname(client_, reinterpret_cast<sockaddr*>(&address), &length) == 0);
    client_port_ = ntohs(address.sin_port);
  }

  ~LoopbackTcpPair() {
    for (const int fd : {server_, client_, listener_}) {
      if (fd >= 0) {
        ::close(fd);
      }
    }
  }

  std::uint16_t server_port() const { return server_port_; }
  std::uint16_t client_port() const { return client_port_; }

 private:
  int listener_{-1};
  int client_{-1};
  int server_{-1};
  std::uint16_t server_port_{0};
  std::uint16_t client_port_{0};
};

// The record of this pair as seen from the server side: local = the listener
// port, remote = the client's ephemeral port, both loopback.
const ConnectionInfo* find_pair(const Snapshot& snapshot, const LoopbackTcpPair& pair) {
  for (const ConnectionInfo& record : snapshot) {
    if (record.protocol == Protocol::Tcp && record.local.port == pair.server_port() &&
        record.remote.port == pair.client_port()) {
      return &record;
    }
  }
  return nullptr;
}

std::string read_self_link(const char* path) {
  std::string buffer(4096, '\0');
  const ssize_t length = ::readlink(path, buffer.data(), buffer.size());
  CHECK(length > 0);
  buffer.resize(static_cast<std::size_t>(length));
  return buffer;
}

// A socket pair held by the test process: before, during and after a fake
// session, the Linux backend reports it with identical identity — the
// snapshot path never consults session state (ADR-0010).
void test_snapshot_unaffected_by_session_state() {
  LoopbackTcpPair pair;

  // The default backend is the Linux one: it enumerates the held pair (the
  // old stub returned an empty snapshot), and start_stream still reports
  // InsufficientPrivileges (SPEC §7; the stream is slice 4's job).
  set_backend_factory({});
  std::unique_ptr<synsight::detail::PlatformBackend> default_backend = make_backend();
  Snapshot via_default;
  CHECK(default_backend->take_snapshot(via_default) == ErrorCode::Ok);
  CHECK(find_pair(via_default, pair) != nullptr);
  std::unique_ptr<StreamSource> source;
  CHECK(default_backend->start_stream(source) == ErrorCode::InsufficientPrivileges);
  CHECK(source == nullptr);

  // A separate LinuxBackend instance drives the snapshot side; the monitor
  // session below runs against the fake backend, so the two never share
  // state — which is exactly the contract: the snapshot answers from the OS.
  LinuxBackend backend;

  Snapshot before;
  CHECK(backend.take_snapshot(before) == ErrorCode::Ok);
  const ConnectionInfo* before_record = find_pair(before, pair);
  CHECK(before_record != nullptr);

  // Session running (fake-backed).
  auto channel = std::make_shared<test_util::FakeChannel>();
  auto state = std::make_shared<test_util::FakeBackendState>();
  set_backend_factory(
      [channel, state] { return std::make_unique<test_util::FakeBackend>(channel, state); });
  EventSink sink;
  Monitor monitor(MonitorConfig([&sink](const NetworkEvent& event) { sink.on_event(event); }));
  Snapshot during;
  CHECK(monitor.start_sync(during) == ErrorCode::Ok);
  CHECK(monitor.is_running());

  Snapshot mid;
  CHECK(backend.take_snapshot(mid) == ErrorCode::Ok);
  const ConnectionInfo* mid_record = find_pair(mid, pair);
  CHECK(mid_record != nullptr);

  CHECK(monitor.stop(2s) == ErrorCode::Ok);

  Snapshot after;
  CHECK(backend.take_snapshot(after) == ErrorCode::Ok);
  const ConnectionInfo* after_record = find_pair(after, pair);
  CHECK(after_record != nullptr);

  // Identical identity regardless of session state: same process instance,
  // same endpoints, same completeness, and the attribution matches what the
  // test process itself reads from /proc.
  for (const ConnectionInfo* record : {before_record, mid_record, after_record}) {
    CHECK(record->process.instance == before_record->process.instance);
    CHECK(record->process.instance.pid == static_cast<std::int32_t>(::getpid()));
    CHECK(record->process.instance.start_time_ns != 0);
    CHECK(record->process.instance.start_time_ns % 10'000'000ull == 0);
    CHECK(record->process.exe_path == read_self_link("/proc/self/exe"));
    CHECK(record->process.short_name ==
          synsight::linux::path_basename(record->process.exe_path));
    CHECK(record->netns_inode ==
          synsight::linux::parse_netns_inode(read_self_link("/proc/self/ns/net")));
    CHECK(record->tcp_state == TcpState::Established);
    CHECK(record->completeness == Completeness::Complete);
  }
  set_backend_factory({});
}

}  // namespace

int main() {
  test_snapshot_unaffected_by_session_state();
  return 0;
}
