// SPDX-License-Identifier: Apache-2.0
// Task 4.4 (unit): stream-side attribution — exec-cache first (with the
// truncation mark), /proc fallback for pre-existing processes with the
// identity check (a mismatched start time means PID reuse), completeness
// marks when both fail, and the exit grace-window predicate. All hermetic:
// the cache is a lambda, /proc is a fixture tree (SS-15).
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "stream_attribution.hpp"
#include "test_util.hpp"

namespace {

using synsight::Completeness;
using synsight::ConnectionInfo;
using synsight::Protocol;
using synsight::TcpState;
using synsight::linux::ExecCacheEntry;
using synsight::linux::RealProcFs;
using synsight::linux::StreamAttributor;
using synsight::linux::exec_entry_expired;

constexpr std::uint64_t tick = 10'000'000;     // 10 ms ticks (USER_HZ = 100)
constexpr std::uint64_t quantum = 10'000'000;  // the start-time quantum

// --- Fixture /proc tree -------------------------------------------------------

class FixtureTree {
 public:
  explicit FixtureTree(std::string_view tag) {
    root_ = std::filesystem::temp_directory_path() /
            ("synsight-attrib-" + std::string(tag) + "-" + std::to_string(::getpid()));
    std::filesystem::create_directories(root_);
  }
  ~FixtureTree() {
    std::error_code error;
    std::filesystem::remove_all(root_, error);
  }
  const std::filesystem::path& root() const { return root_; }
  std::filesystem::path dir(int pid) const { return root_ / std::to_string(pid); }
  void make_pid_dir(int pid) { std::filesystem::create_directories(dir(pid)); }
  void write_stat(int pid, std::uint64_t starttime_ticks) {
    std::ofstream(dir(pid) / "stat")
        << std::to_string(pid) << " (fixture-app) S 1 1 1 0 -1 4194304 0 0 0 0 0 "
           "0 0 0 20 0 1 0 " << std::to_string(starttime_ticks) << "\n";
  }
  void make_exe(int pid, std::string_view target) {
    std::filesystem::create_symlink(target, dir(pid) / "exe");
  }

 private:
  std::filesystem::path root_;
};

// starttime_ticks 123456 -> 1,234,560,000,000 ns quantised.
constexpr std::uint64_t fixture_start_ns = 123456ull * tick;
// An event start_boottime inside the same 10 ms quantum.
constexpr std::uint64_t event_start_ns = fixture_start_ns + 5'000'000;

std::uint8_t completeness_bits(const ConnectionInfo& connection) {
  return static_cast<std::uint8_t>(connection.completeness);
}

bool has_mark(const ConnectionInfo& connection, Completeness flag) {
  return (completeness_bits(connection) & static_cast<std::uint8_t>(flag)) != 0;
}

// --- Cache-hit paths ----------------------------------------------------------

void test_cache_hit() {
  // The exec cache serves the path; /proc is never consulted. The lambda
  // receives the event's (pid, exact start_boottime) — the same key the exec
  // tracepoint wrote.
  FixtureTree fixture("cache-hit");  // no pid 42: /proc would fail loudly
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(
      [](std::int32_t pid, std::uint64_t start_boottime_ns)
          -> std::optional<ExecCacheEntry> {
        CHECK(pid == 42);
        CHECK(start_boottime_ns == event_start_ns);
        return ExecCacheEntry{"/usr/bin/cached-app", false};
      },
      proc, tick, quantum);

  ConnectionInfo connection;
  connection.protocol = Protocol::Tcp;
  attributor.apply(connection, 42, event_start_ns);
  CHECK(connection.process.instance.pid == 42);
  CHECK(connection.process.instance.start_time_ns == fixture_start_ns);  // quantised
  CHECK(connection.process.exe_path == "/usr/bin/cached-app");
  CHECK(connection.process.short_name == "cached-app");
  CHECK(connection.completeness == Completeness::Complete);
}

void test_cache_hit_truncated_marks_partial() {
  FixtureTree fixture("truncated");
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(
      [](std::int32_t, std::uint64_t) -> std::optional<ExecCacheEntry> {
        return ExecCacheEntry{"/very/long/prefix", true};
      },
      proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 7, event_start_ns);
  CHECK(connection.process.exe_path == "/very/long/prefix");
  CHECK(has_mark(connection, Completeness::PartialMetadata));
}

// --- /proc fallback paths -----------------------------------------------------

StreamAttributor::CacheLookup cache_miss() {
  return [](std::int32_t, std::uint64_t) -> std::optional<ExecCacheEntry> {
    return std::nullopt;
  };
}

void test_proc_fallback_resolves() {
  // A pre-existing process: no exec observed, /proc confirms the identity.
  FixtureTree fixture("fallback");
  fixture.make_pid_dir(1000);
  fixture.write_stat(1000, 123456);
  fixture.make_exe(1000, "/opt/synsight/preexisting-app");
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 1000, event_start_ns);
  CHECK(connection.process.instance.pid == 1000);
  CHECK(connection.process.instance.start_time_ns == fixture_start_ns);
  CHECK(connection.process.exe_path == "/opt/synsight/preexisting-app");
  CHECK(connection.process.short_name == "preexisting-app");
  CHECK(connection.completeness == Completeness::Complete);
}

void test_proc_fallback_start_time_mismatch_is_pid_reuse() {
  // The pid now belongs to a different process (start time disagrees): the
  // event's owner is gone, and the new occupant's path must NOT be attached.
  FixtureTree fixture("reuse");
  fixture.make_pid_dir(2000);
  fixture.write_stat(2000, 999999);  // a different start time
  fixture.make_exe(2000, "/opt/reused-pid-app");
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 2000, event_start_ns);
  CHECK(has_mark(connection, Completeness::ProcessExited));
  CHECK(connection.process.exe_path.empty());
  CHECK(connection.process.short_name.empty());
  CHECK(connection.process.instance.pid == 2000);  // identity still carried
}

void test_proc_fallback_exe_gone_is_process_exited() {
  // Identity confirmed, but the exe readlink fails with ENOENT (a zombie or
  // an owner that exited between the reads): ProcessExited.
  FixtureTree fixture("exe-gone");
  fixture.make_pid_dir(3000);
  fixture.write_stat(3000, 123456);  // no exe symlink
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 3000, event_start_ns);
  CHECK(has_mark(connection, Completeness::ProcessExited));
  CHECK(connection.process.exe_path.empty());
}

void test_proc_fallback_stat_unreadable_is_access_denied() {
  // Both the stat and the exe reads are denied (an undumpable process owned
  // by someone else): AccessDenied.
  FixtureTree fixture("stat-denied");
  fixture.make_pid_dir(3200);
  fixture.write_stat(3200, 123456);
  fixture.make_exe(3200, "/opt/denied-app");
  std::filesystem::permissions(fixture.dir(3200), std::filesystem::perms::none,
                               std::filesystem::perm_options::replace);
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 3200, event_start_ns);
  CHECK(has_mark(connection, Completeness::AccessDenied));
  CHECK(connection.process.exe_path.empty());

  std::filesystem::permissions(fixture.dir(3200), std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::add);
}

void test_proc_fallback_process_gone() {
  // No /proc entry at all: the owner exited.
  FixtureTree fixture("gone");
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 4000, event_start_ns);
  CHECK(has_mark(connection, Completeness::ProcessExited));
  CHECK(connection.process.exe_path.empty());
}

void test_proc_fallback_unverifiable_identity_is_partial() {
  // The stat is unreadable but the exe readlink succeeds (an unusual corner:
  // the process exists, its identity cannot be confirmed): the record is
  // delivered without a path, marked PartialMetadata — never a possibly
  // mislabelled path.
  FixtureTree fixture("unverifiable");
  fixture.make_pid_dir(3300);
  fixture.write_stat(3300, 123456);
  fixture.make_exe(3300, "/opt/unverifiable-app");
  // Make only the stat file unreadable, keep the exe readable.
  std::filesystem::permissions(fixture.dir(3300) / "stat",
                               std::filesystem::perms::none,
                               std::filesystem::perm_options::replace);
  RealProcFs proc(fixture.root());
  StreamAttributor attributor(cache_miss(), proc, tick, quantum);
  ConnectionInfo connection;
  attributor.apply(connection, 3300, event_start_ns);
  CHECK(has_mark(connection, Completeness::PartialMetadata));
  CHECK(connection.process.exe_path.empty());

  std::filesystem::permissions(fixture.dir(3300) / "stat",
                               std::filesystem::perms::owner_all,
                               std::filesystem::perm_options::add);
}

// --- The grace-window predicate ------------------------------------------------

void test_exec_entry_expired_predicate() {
  constexpr std::uint64_t grace = 10'000'000'000;  // 10 s
  CHECK(!exec_entry_expired(0, 1'000, grace));                  // never exited
  CHECK(!exec_entry_expired(1'000, 1'000 + grace, grace));      // at the boundary
  CHECK(exec_entry_expired(1'000, 1'000 + grace + 1, grace));   // past it
  CHECK(exec_entry_expired(1'000, 0, grace));                   // clock skew: expired
}

}  // namespace

int main() {
  test_cache_hit();
  test_cache_hit_truncated_marks_partial();
  test_proc_fallback_resolves();
  test_proc_fallback_start_time_mismatch_is_pid_reuse();
  test_proc_fallback_exe_gone_is_process_exited();
  test_proc_fallback_stat_unreadable_is_access_denied();
  test_proc_fallback_process_gone();
  test_proc_fallback_unverifiable_identity_is_partial();
  test_exec_entry_expired_predicate();
  return 0;
}
