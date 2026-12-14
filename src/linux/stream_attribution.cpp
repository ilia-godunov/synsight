// SPDX-License-Identifier: Apache-2.0
#include "stream_attribution.hpp"

#include <cerrno>

namespace synsight::linux {

namespace {

void mark_completeness(ConnectionInfo& connection, Completeness flag) {
  connection.completeness = static_cast<Completeness>(
      static_cast<std::uint8_t>(connection.completeness) |
      static_cast<std::uint8_t>(flag));
}

}  // namespace

StreamAttributor::StreamAttributor(CacheLookup cache, ProcFs& proc,
                                   std::uint64_t tick_ns, std::uint64_t quantum_ns)
    : cache_(std::move(cache)), proc_(proc), tick_ns_(tick_ns), quantum_ns_(quantum_ns) {}

void StreamAttributor::apply(ConnectionInfo& connection, std::int32_t pid,
                             std::uint64_t start_boottime_ns) const {
  // Identity first: pid + start time quantised to the snapshot's quantum, so
  // both attribution paths produce the same ProcessInstanceId (ADR-0003).
  connection.process.instance.pid = pid;
  connection.process.instance.start_time_ns =
      quantise_floor(start_boottime_ns, quantum_ns_);

  // Path 1: the exec cache. Keyed by (pid, start_boottime), so a PID reused
  // by a newer process never serves the dead process's events (Decision 6).
  if (const std::optional<ExecCacheEntry> cached = cache_(pid, start_boottime_ns)) {
    connection.process.exe_path = cached->path;
    connection.process.short_name = path_basename(cached->path);
    if (cached->truncated) {
      mark_completeness(connection, Completeness::PartialMetadata);
    }
    return;
  }

  // Path 2: /proc, for processes that predate the session (no exec observed).
  // The start time read must match the event's quantised start_boottime:
  // a mismatch means the pid was reused and the event's owner is gone.
  const std::optional<std::string> stat = proc_.read_stat(pid);
  if (stat && parse_stat_start_time(*stat, tick_ns_, quantum_ns_) ==
                  quantise_floor(start_boottime_ns, quantum_ns_)) {
    int err = 0;
    const std::optional<std::string> exe = proc_.readlink_exe(pid, err);
    if (exe) {
      connection.process.exe_path = *exe;
      connection.process.short_name = path_basename(*exe);
      return;
    }
    if (err == EACCES) {
      mark_completeness(connection, Completeness::AccessDenied);
      return;
    }
    if (err == ENOENT) {
      // The owner exited between the stat read and the exe read (or is a
      // zombie): the identity held, the path is gone.
      mark_completeness(connection, Completeness::ProcessExited);
      return;
    }
    mark_completeness(connection, Completeness::PartialMetadata);
    return;
  }

  if (stat) {
    // The start time disagrees: the pid was reused and the event's owner is
    // gone. The path of the new occupant must not be attached to the event.
    mark_completeness(connection, Completeness::ProcessExited);
    return;
  }

  // The stat read failed: disambiguate a denied path from a gone process
  // through the exe readlink's errno.
  int err = 0;
  if (proc_.readlink_exe(pid, err)) {
    // The process exists but its identity cannot be confirmed; attaching its
    // path to the event would risk a PID-reuse mislabel, so the record is
    // delivered without a path, marked.
    mark_completeness(connection, Completeness::PartialMetadata);
    return;
  }
  if (err == EACCES) {
    mark_completeness(connection, Completeness::AccessDenied);
    return;
  }
  // ENOENT: the process is gone (or its /proc entry is unreadable).
  mark_completeness(connection, Completeness::ProcessExited);
}

}  // namespace synsight::linux
