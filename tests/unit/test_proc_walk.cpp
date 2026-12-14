// SPDX-License-Identifier: Apache-2.0
// Tasks 3.2 + 3.3: the /proc walk — inode -> PID resolution from fd symlinks,
// executable path and short name, start-time quantisation (ADR-0003), the
// netns inode (ADR-0009) — driven hermetically by a fixture /proc tree
// (filesystem access separated from parsing), plus a completeness mark per
// failure reason (SS-2): AccessDenied, ProcessExited, PartialMetadata,
// NetnsUnavailable. No record is dropped on enrichment failure.
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "proc_walk.hpp"
#include "test_util.hpp"

namespace {

using synsight::AddressFamily;
using synsight::Completeness;
using synsight::Protocol;
using synsight::TcpState;
using synsight::linux::ProcAttribution;
using synsight::linux::ProcFs;
using synsight::linux::RealProcFs;
using synsight::linux::SocketRecord;
using synsight::linux::parse_fd_socket_inode;
using synsight::linux::parse_netns_inode;
using synsight::linux::parse_stat_start_time;
using synsight::linux::path_basename;
using synsight::linux::quantise_floor;

// --- Fixture /proc tree -------------------------------------------------------

// A temporary directory laid out like /proc, removed on destruction. Symlink
// targets are strings (readlink returns them verbatim), so dangling targets
// model the procfs links exactly ("net:[...]", "socket:[...]", "/opt/app").
class FixtureTree {
 public:
  explicit FixtureTree(std::string_view tag) {
    root_ = std::filesystem::temp_directory_path() /
            ("synsight-" + std::string(tag) + "-" + std::to_string(::getpid()) + "-" +
             std::to_string(counter_++));
    std::filesystem::create_directories(root_);
  }

  ~FixtureTree() {
    std::error_code error;
    std::filesystem::remove_all(root_, error);
  }

  const std::filesystem::path& root() const { return root_; }

  std::filesystem::path dir(int pid) const { return root_ / std::to_string(pid); }

  void make_pid_dir(int pid) {
    std::filesystem::create_directories(dir(pid) / "fd");
    std::filesystem::create_directories(dir(pid) / "ns");
  }

  void write_stat(int pid, std::string_view line) {
    std::ofstream(dir(pid) / "stat") << line;
  }

  void make_exe(int pid, std::string_view target) {
    std::filesystem::create_symlink(target, dir(pid) / "exe");
  }

  void make_netns(int pid, std::uint64_t inode) {
    std::filesystem::create_symlink("net:[" + std::to_string(inode) + "]",
                                    dir(pid) / "ns" / "net");
  }

  void make_fd(int pid, int fd, std::string_view target) {
    std::filesystem::create_symlink(target, dir(pid) / "fd" / std::to_string(fd));
  }

 private:
  static int counter_;
  std::filesystem::path root_;
};

int FixtureTree::counter_ = 0;

// Field 22 is starttime; the comm (field 2) may contain spaces/parens.
std::string make_stat_line(int pid, std::string_view comm, std::uint64_t starttime_ticks) {
  return std::to_string(pid) + " (" + std::string(comm) +
         ") S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 " +
         std::to_string(starttime_ticks) + "\n";
}

// The standard fixture: one process per enrichment outcome, plus non-process
// entries the walk must ignore.
void build_fixture(FixtureTree& fixture) {
  fixture.make_pid_dir(1000);
  fixture.make_exe(1000, "/opt/synsight/target-app");
  fixture.write_stat(1000, make_stat_line(1000, "target-app", 123456));
  fixture.make_netns(1000, 4026531840);
  fixture.make_fd(1000, 3, "socket:[1111]");
  fixture.make_fd(1000, 4, "/etc/passwd");     // not a socket: ignored
  fixture.make_fd(1000, 5, "pipe:[999]");      // not a socket: ignored

  fixture.make_pid_dir(2000);                  // no exe entry (gone mid-walk)
  fixture.write_stat(2000, make_stat_line(2000, "gone-app", 2000));
  fixture.make_netns(2000, 4026531841);
  fixture.make_fd(2000, 3, "socket:[2222]");

  fixture.make_pid_dir(3000);                  // no stat: field-level failure
  fixture.make_exe(3000, "/opt/partial-app");
  fixture.make_netns(3000, 4026531842);
  fixture.make_fd(3000, 3, "socket:[3333]");

  fixture.make_pid_dir(3100);                  // no ns/net: NetnsUnavailable
  fixture.make_exe(3100, "/opt/nonetns-app");
  fixture.write_stat(3100, make_stat_line(3100, "nonetns-app", 3100));
  fixture.make_fd(3100, 3, "socket:[4444]");

  fixture.make_pid_dir(4000);                  // unreadable pid dir
  fixture.make_fd(4000, 3, "socket:[5555]");
  std::filesystem::permissions(fixture.dir(4000), std::filesystem::perms::none,
                               std::filesystem::perm_options::replace);

  // Non-process entries the pid listing must skip.
  std::filesystem::create_directories(fixture.root() / "self");
  std::filesystem::create_directories(fixture.root() / "123abc");
  std::ofstream(fixture.root() / "999");       // numeric, but a file
}

void restore_fixture_permissions(FixtureTree& fixture) {
  // Let the destructor clean the mode-000 directory up.
  std::filesystem::permissions(fixture.dir(4000), std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::add);
}

SocketRecord make_socket(std::uint32_t inode) {
  SocketRecord socket;
  socket.protocol = Protocol::Tcp;
  socket.tcp_state = TcpState::Established;
  socket.inode = inode;
  socket.local.address = test_util::ipv4(127, 0, 0, 1);
  socket.local.port = 1;
  socket.remote.address = test_util::ipv4(127, 0, 0, 1);
  socket.remote.port = 2;
  return socket;
}

const SocketRecord* find(const std::vector<SocketRecord>& sockets, std::uint32_t inode) {
  for (const SocketRecord& socket : sockets) {
    if (socket.inode == inode) {
      return &socket;
    }
  }
  return nullptr;
}

bool marked(const SocketRecord& socket, Completeness flag) {
  return (static_cast<std::uint8_t>(socket.completeness) &
          static_cast<std::uint8_t>(flag)) != 0;
}

// --- The fixture walk (3.2 + 3.3) ----------------------------------------------

void test_fixture_walk() {
  FixtureTree fixture("walk");
  build_fixture(fixture);

  std::vector<SocketRecord> sockets;
  for (const std::uint32_t inode : {1111u, 2222u, 3333u, 4444u, 5555u, 9999u}) {
    sockets.push_back(make_socket(inode));
  }
  // The walk: tick duration and quantum as on this host (USER_HZ = 100).
  RealProcFs fs(fixture.root().string());
  ProcAttribution attribution{fs, 10'000'000, 10'000'000};
  attribution.apply(sockets);

  // Every record is still present — enrichment failure never drops a record
  // (SS-2), and one failure does not drop others.
  CHECK(sockets.size() == 6);
  for (const std::uint32_t inode : {1111u, 2222u, 3333u, 4444u, 5555u, 9999u}) {
    CHECK(find(sockets, inode) != nullptr);
  }

  // 1000: everything resolves — inode -> PID via the fd symlink, exe path,
  // short name, quantised start time (ADR-0003), netns inode (ADR-0009).
  const SocketRecord* complete = find(sockets, 1111);
  CHECK(complete->process.instance.pid == 1000);
  CHECK(complete->process.instance.start_time_ns == 123456ull * 10'000'000ull);
  CHECK(complete->process.exe_path == "/opt/synsight/target-app");
  CHECK(complete->process.short_name == "target-app");
  CHECK(complete->netns_inode == 4026531840);
  CHECK(complete->completeness == Completeness::Complete);

  // 2000: the exe is gone — the owner exited mid-walk (SS-2 process-exited).
  const SocketRecord* gone = find(sockets, 2222);
  CHECK(gone->process.instance.pid == 2000);
  CHECK(gone->process.instance.start_time_ns == 2000ull * 10'000'000ull);  // resolved
  CHECK(gone->process.exe_path.empty());
  CHECK(gone->process.short_name.empty());
  CHECK(gone->netns_inode == 4026531841);  // resolved
  CHECK(gone->completeness == Completeness::ProcessExited);

  // 3000: stat unreadable — field-level failure, the fields that resolved
  // are still there (SS-2 partial metadata).
  const SocketRecord* partial = find(sockets, 3333);
  CHECK(partial->process.instance.pid == 3000);
  CHECK(partial->process.instance.start_time_ns == 0);
  CHECK(partial->process.exe_path == "/opt/partial-app");
  CHECK(partial->process.short_name == "partial-app");
  CHECK(partial->netns_inode == 4026531842);
  CHECK(partial->completeness == Completeness::PartialMetadata);

  // 3100: ns/net unreadable — the zero-value netns mark (ADR-0009).
  const SocketRecord* nonetns = find(sockets, 4444);
  CHECK(nonetns->process.instance.pid == 3100);
  CHECK(nonetns->process.instance.start_time_ns == 3100ull * 10'000'000ull);
  CHECK(nonetns->process.exe_path == "/opt/nonetns-app");
  CHECK(nonetns->netns_inode == 0);
  CHECK(nonetns->completeness == Completeness::NetnsUnavailable);

  // 4000: the pid directory is unreadable — the inode maps to nobody.
  // (As root the fd listing would succeed and the missing exe yields the
  // same mark, so assert the bit rather than the exact flag set.)
  const SocketRecord* unreadable = find(sockets, 5555);
  CHECK(marked(*unreadable, Completeness::ProcessExited));
  CHECK(unreadable->process.instance.pid == 0);
  CHECK(unreadable->process.exe_path.empty());
  CHECK(unreadable->netns_inode == 0);

  // 9999: no fd symlink owns the inode — the owner exited between the
  // SOCK_DIAG dump and the walk (design.md Decision 4; also the TIME_WAIT
  // shape, whose inode is zero).
  const SocketRecord* unmapped = find(sockets, 9999);
  CHECK(unmapped->completeness == Completeness::ProcessExited);
  CHECK(unmapped->process.instance.pid == 0);
  CHECK(unmapped->process.instance.start_time_ns == 0);
  CHECK(unmapped->process.exe_path.empty());
  CHECK(unmapped->process.short_name.empty());
  CHECK(unmapped->netns_inode == 0);

  restore_fixture_permissions(fixture);
}

void test_start_time_quantisation() {
  FixtureTree fixture("quant");
  fixture.make_pid_dir(1000);
  fixture.make_exe(1000, "/opt/synsight/app");
  fixture.write_stat(1000, make_stat_line(1000, "app", 123456));
  fixture.make_netns(1000, 1);
  fixture.make_fd(1000, 3, "socket:[1111]");

  std::vector<SocketRecord> sockets{make_socket(1111)};

  // tick == quantum (USER_HZ = 100, the support target): exact ticks × tick.
  RealProcFs fs(fixture.root().string());
  ProcAttribution exact{fs, 10'000'000, 10'000'000};
  exact.apply(sockets);
  CHECK(find(sockets, 1111)->process.instance.start_time_ns ==
        123456ull * 10'000'000ull);
  CHECK(find(sockets, 1111)->process.instance.start_time_ns % 10'000'000ull == 0);

  // A finer tick granularity (USER_HZ = 250 -> 4 ms): the value is floored
  // to the 10 ms quantum so snapshot and stream still agree (ADR-0003).
  ProcAttribution quantised{fs, 4'000'000, 10'000'000};
  quantised.apply(sockets);
  // 123456 × 4 ms = 493,824 ms -> floored to the 10 ms quantum: 493,820 ms.
  CHECK(find(sockets, 1111)->process.instance.start_time_ns == 493'820'000'000ull);
}

// --- AccessDenied (3.3) ---------------------------------------------------------

// The exe readlink fails with EACCES exactly when the ptrace check denies the
// walker (in real procfs that blocks the fd listing too, so on a live host
// the owner would be unmapped instead; the race — readable at map time,
// denied at enrich time — is the case SS-2 names). A plain fixture directory
// cannot deny one entry while its siblings stay readable, so the test scripts
// the ProcFs seam: readlink_exe for one pid returns EACCES, everything else
// delegates to the real fixture fs.
class DeniedExeProcFs final : public ProcFs {
 public:
  DeniedExeProcFs(ProcFs& inner, std::int32_t denied_pid)
      : inner_(inner), denied_pid_(denied_pid) {}

  std::vector<std::int32_t> list_pids() const override { return inner_.list_pids(); }
  std::vector<std::string> list_fds(std::int32_t pid) const override {
    return inner_.list_fds(pid);
  }
  std::optional<std::string> readlink_fd(std::int32_t pid,
                                         std::string_view name) const override {
    return inner_.readlink_fd(pid, name);
  }
  std::optional<std::string> readlink_exe(std::int32_t pid, int& err) const override {
    if (pid == denied_pid_) {
      err = EACCES;
      return std::nullopt;
    }
    return inner_.readlink_exe(pid, err);
  }
  std::optional<std::string> readlink_netns(std::int32_t pid, int& err) const override {
    return inner_.readlink_netns(pid, err);
  }
  std::optional<std::string> read_stat(std::int32_t pid) const override {
    return inner_.read_stat(pid);
  }

 private:
  ProcFs& inner_;
  std::int32_t denied_pid_;
};

void test_access_denied_mark() {
  FixtureTree fixture("eacces");
  fixture.make_pid_dir(6000);
  fixture.make_exe(6000, "/opt/denied-app");  // would resolve; the seam denies it
  fixture.write_stat(6000, make_stat_line(6000, "denied-app", 6000));
  fixture.make_netns(6000, 4026531843);
  fixture.make_fd(6000, 3, "socket:[6666]");
  fixture.make_pid_dir(1000);
  fixture.make_exe(1000, "/opt/synsight/target-app");
  fixture.write_stat(1000, make_stat_line(1000, "target-app", 1000));
  fixture.make_netns(1000, 4026531840);
  fixture.make_fd(1000, 3, "socket:[1111]");

  RealProcFs real_fs(fixture.root().string());
  DeniedExeProcFs denied_fs{real_fs, 6000};

  std::vector<SocketRecord> sockets{make_socket(6666), make_socket(1111)};
  ProcAttribution attribution{denied_fs, 10'000'000, 10'000'000};
  attribution.apply(sockets);

  // The denied record is still returned with the fields that resolved, marked
  // access denied (SS-2: distinguishable reason, never dropped).
  const SocketRecord* denied = find(sockets, 6666);
  CHECK(denied->process.instance.pid == 6000);
  CHECK(denied->process.instance.start_time_ns == 6000ull * 10'000'000ull);
  CHECK(denied->netns_inode == 4026531843);
  CHECK(denied->process.exe_path.empty());
  CHECK(denied->process.short_name.empty());
  CHECK(denied->completeness == Completeness::AccessDenied);

  // The sibling record is unaffected (SS-2: one failure does not drop others).
  const SocketRecord* sibling = find(sockets, 1111);
  CHECK(sibling->completeness == Completeness::Complete);
  CHECK(sibling->process.exe_path == "/opt/synsight/target-app");
}

// The undumpable-child shape (3.3, pins the e2e expectation): a process whose
// pid directory exists (so the walk visits it) but whose fd listing is denied
// with EACCES — exactly what PR_SET_DUMPABLE 0 produces for an unprivileged
// walker on a live host. The inode maps to nobody, so the socket record is
// still returned with the ProcessExited mark, zeroed owner fields, and its
// wire facts (protocol, state, endpoints) untouched. A plain fixture tree
// cannot deny the fd listing of one pid while its siblings stay readable, so
// the test scripts the ProcFs seam.
class UndumpableProcFs final : public ProcFs {
 public:
  UndumpableProcFs(ProcFs& inner, std::int32_t undumpable_pid)
      : inner_(inner), undumpable_pid_(undumpable_pid) {}

  std::vector<std::int32_t> list_pids() const override { return inner_.list_pids(); }
  std::vector<std::string> list_fds(std::int32_t pid) const override {
    if (pid == undumpable_pid_) {
      return {};  // the ptrace check denies the fd directory (EACCES)
    }
    return inner_.list_fds(pid);
  }
  std::optional<std::string> readlink_fd(std::int32_t pid,
                                         std::string_view name) const override {
    return inner_.readlink_fd(pid, name);
  }
  std::optional<std::string> readlink_exe(std::int32_t pid, int& err) const override {
    return inner_.readlink_exe(pid, err);
  }
  std::optional<std::string> readlink_netns(std::int32_t pid, int& err) const override {
    return inner_.readlink_netns(pid, err);
  }
  std::optional<std::string> read_stat(std::int32_t pid) const override {
    return inner_.read_stat(pid);
  }

 private:
  ProcFs& inner_;
  std::int32_t undumpable_pid_;
};

void test_undumpable_child_shape() {
  FixtureTree fixture("undumpable");
  fixture.make_pid_dir(7000);  // listed, visited, but the fd listing is denied
  fixture.make_exe(7000, "/opt/undumpable-app");
  fixture.write_stat(7000, make_stat_line(7000, "undumpable-app", 7000));
  fixture.make_netns(7000, 4026531844);
  fixture.make_fd(7000, 3, "socket:[7777]");  // the seam denies the listing
  fixture.make_pid_dir(1000);
  fixture.make_exe(1000, "/opt/synsight/target-app");
  fixture.write_stat(1000, make_stat_line(1000, "target-app", 1000));
  fixture.make_netns(1000, 4026531840);
  fixture.make_fd(1000, 3, "socket:[1111]");

  RealProcFs real_fs(fixture.root().string());
  UndumpableProcFs undumpable_fs{real_fs, 7000};

  std::vector<SocketRecord> sockets{make_socket(7777), make_socket(1111)};
  ProcAttribution attribution{undumpable_fs, 10'000'000, 10'000'000};
  attribution.apply(sockets);

  // The denied record is still returned, wire facts intact, owner fields
  // zeroed and marked ProcessExited — the exact shape the e2e test asserts
  // for a live PR_SET_DUMPABLE 0 child (SS-2, design.md Decision 4).
  const SocketRecord* undumpable = find(sockets, 7777);
  CHECK(undumpable->protocol == Protocol::Tcp);
  CHECK(undumpable->tcp_state == TcpState::Established);
  CHECK(undumpable->local.port == 1);
  CHECK(undumpable->remote.port == 2);
  CHECK(undumpable->completeness == Completeness::ProcessExited);
  CHECK(undumpable->process.instance.pid == 0);
  CHECK(undumpable->process.instance.start_time_ns == 0);
  CHECK(undumpable->process.exe_path.empty());
  CHECK(undumpable->process.short_name.empty());
  CHECK(undumpable->netns_inode == 0);

  // The sibling record is unaffected (SS-2: one failure does not drop others).
  const SocketRecord* sibling = find(sockets, 1111);
  CHECK(sibling->completeness == Completeness::Complete);
  CHECK(sibling->process.instance.pid == 1000);
  CHECK(sibling->process.exe_path == "/opt/synsight/target-app");
}

// --- Pure parsers (3.2) ---------------------------------------------------------

void test_parse_stat_start_time() {
  const std::uint64_t tick = 10'000'000;

  const std::optional<std::uint64_t> plain =
      parse_stat_start_time(make_stat_line(1234, "app", 42), tick, tick);
  CHECK(plain && *plain == 42ull * 10'000'000ull);

  // The comm may contain spaces and parentheses; the split is at the LAST ')'.
  const std::string tricky = "1234 (we(ird) co mm) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 42\n";
  const std::optional<std::uint64_t> parens = parse_stat_start_time(tricky, tick, tick);
  CHECK(parens && *parens == 42ull * 10'000'000ull);

  CHECK(!parse_stat_start_time("no closing paren S 1", tick, tick));
  CHECK(!parse_stat_start_time("1234 (app) S 1 1 1 0 -1 4194304", tick, tick));  // short
  CHECK(!parse_stat_start_time(
      "1234 (app) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 not-a-number\n",
      tick, tick));
}

void test_quantise_floor_values() {
  CHECK(quantise_floor(123, 10) == 120);
  CHECK(quantise_floor(10, 10) == 10);
  CHECK(quantise_floor(0, 10) == 0);
  CHECK(quantise_floor(7, 4) == 4);
  CHECK(quantise_floor(5, 0) == 5);  // defensive: no division by zero
}

void test_parse_fd_socket_inode_values() {
  CHECK(parse_fd_socket_inode("socket:[12345]") == std::optional<std::uint32_t>(12345));
  CHECK(parse_fd_socket_inode("socket:[0]") == std::optional<std::uint32_t>(0));
  CHECK(!parse_fd_socket_inode("pipe:[99]"));
  CHECK(!parse_fd_socket_inode("/etc/passwd"));
  CHECK(!parse_fd_socket_inode("socket:[]"));
  CHECK(!parse_fd_socket_inode("socket:[123"));
  CHECK(!parse_fd_socket_inode("socket:[99999999999]"));  // overflows uint32
  CHECK(!parse_fd_socket_inode("socket:[12x]"));
}

void test_parse_netns_inode_values() {
  CHECK(parse_netns_inode("net:[4026531840]") == std::optional<std::uint64_t>(4026531840));
  CHECK(!parse_netns_inode("mnt:[5]"));
  CHECK(!parse_netns_inode("garbage"));
  CHECK(!parse_netns_inode("net:[]"));
}

void test_path_basename_values() {
  CHECK(path_basename("/usr/bin/app") == "app");
  CHECK(path_basename("app") == "app");
  CHECK(path_basename("/") == "");
  CHECK(path_basename("") == "");
  CHECK(path_basename("/usr/bin/") == "bin");
}

}  // namespace

int main() {
  test_fixture_walk();
  test_start_time_quantisation();
  test_access_denied_mark();
  test_undumpable_child_shape();
  test_parse_stat_start_time();
  test_quantise_floor_values();
  test_parse_fd_socket_inode_values();
  test_parse_netns_inode_values();
  test_path_basename_values();
  return 0;
}
