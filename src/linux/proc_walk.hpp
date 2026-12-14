// SPDX-License-Identifier: Apache-2.0
#pragma once

// The /proc side of the snapshot walk (ADR-0010, task 3.2): the
// socket:[inode] -> PID mapping from /proc/[pid]/fd/* symlinks, the executable
// path and short name, the start time from /proc/[pid]/stat field 22
// (ADR-0003), and the netns inode from /proc/[pid]/ns/net (ADR-0009).
//
// Filesystem access is separated from parsing: ProcFs is the thin access seam
// (RealProcFs in production, a fixture /proc tree or a scripted stand-in in
// the hermetic tests), and the parse_* functions are pure over strings.

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "netlink_diag.hpp"

namespace synsight::linux {

// The process start-time quantum (ADR-0003): one clock tick on this host
// (USER_HZ = 100 -> 10 ms). The walk reads the tick duration from
// sysconf(_SC_CLK_TCK), never hard-codes it (ADR-0003).
constexpr std::uint64_t default_tick_ns = 10'000'000;

// value_ns rounded down to a multiple of quantum_ns (the snapshot source and
// the stream source must produce the same identifier, so both quantise down,
// ADR-0003).
std::uint64_t quantise_floor(std::uint64_t value_ns, std::uint64_t quantum_ns);

// Field 22 of /proc/[pid]/stat: starttime in clock ticks since boot. The comm
// (field 2) may contain spaces and parentheses, so the fields are split at
// the last ')'. Returns the quantised BOOTTIME start time, or nullopt when
// the field is missing or malformed.
std::optional<std::uint64_t> parse_stat_start_time(std::string_view stat_line,
                                                   std::uint64_t tick_ns,
                                                   std::uint64_t quantum_ns);

// "socket:[12345]" -> 12345; anything else (regular files, pipes, anon_inode,
// malformed targets) -> nullopt.
std::optional<std::uint32_t> parse_fd_socket_inode(std::string_view link_target);

// "net:[4026531840]" -> 4026531840; anything else -> nullopt.
std::optional<std::uint64_t> parse_netns_inode(std::string_view link_target);

// Basename of a path ("/usr/bin/app" -> "app"; "/" -> "").
std::string path_basename(std::string_view path);

// --- Filesystem access seam ---------------------------------------------------

// What the walk needs from /proc. The real implementation reads the mounted
// procfs; hermetic tests point it at a fixture tree or script it, so the walk
// is testable with no privileges and no kernel (SS-15).
class ProcFs {
 public:
  virtual ~ProcFs() = default;

  // Numeric pid directory names under the root (self, thread-self and other
  // non-numeric entries are skipped; unreadable entries are skipped too).
  virtual std::vector<std::int32_t> list_pids() const = 0;

  // The fd entry names of /proc/[pid]/fd; empty when the directory cannot be
  // read (EACCES for a process the walker may not inspect, ENOENT when it is
  // gone).
  virtual std::vector<std::string> list_fds(std::int32_t pid) const = 0;

  // readlink of /proc/[pid]/fd/<name>. Returns nullopt on failure.
  virtual std::optional<std::string> readlink_fd(std::int32_t pid,
                                                 std::string_view name) const = 0;

  // readlink of /proc/[pid]/exe. `err` carries the failure's errno
  // (EACCES -> AccessDenied, ENOENT -> the owner is gone mid-walk); 0 on
  // success.
  virtual std::optional<std::string> readlink_exe(std::int32_t pid, int& err) const = 0;

  // readlink of /proc/[pid]/ns/net. `err` as above; nullopt on failure.
  virtual std::optional<std::string> readlink_netns(std::int32_t pid, int& err) const = 0;

  // The contents of /proc/[pid]/stat; nullopt when it cannot be read.
  virtual std::optional<std::string> read_stat(std::int32_t pid) const = 0;
};

// The production implementation over the mounted procfs (or a fixture tree
// rooted elsewhere).
class RealProcFs final : public ProcFs {
 public:
  explicit RealProcFs(std::string root);

  std::vector<std::int32_t> list_pids() const override;
  std::vector<std::string> list_fds(std::int32_t pid) const override;
  std::optional<std::string> readlink_fd(std::int32_t pid,
                                         std::string_view name) const override;
  std::optional<std::string> readlink_exe(std::int32_t pid, int& err) const override;
  std::optional<std::string> readlink_netns(std::int32_t pid, int& err) const override;
  std::optional<std::string> read_stat(std::int32_t pid) const override;

 private:
  std::string root_;
  std::optional<std::string> read_link(std::string_view path, int& err) const;
};

// --- Attribution ---------------------------------------------------------------

// Adds a completeness flag to a record (the flags are bit-flags).
void mark_completeness(SocketRecord& record, Completeness flag);

// Enriches socket records with process attribution: one walk of
// /proc/[pid]/fd/* builds the inode -> PID map; per-process metadata (exe,
// start time, netns inode) is read during the same visit. No record is
// dropped because enrichment failed (SS-2) — the matching Completeness mark
// is set instead:
//
//   owner unknown       -> ProcessExited (the owner is gone mid-walk —
//                          design.md Decision 4; also covers TIME_WAIT
//                          buckets, whose inode is zero)
//   exe readlink EACCES  -> AccessDenied
//   exe readlink ENOENT  -> ProcessExited (owner gone between map and enrich)
//   any other field
//   level failure        -> PartialMetadata
//   ns/net unreadable    -> NetnsUnavailable (netns_inode stays zero,
//                          ADR-0009)
//
// netns_cookie is zero on the snapshot path by construction (ADR-0009).
class ProcAttribution {
 public:
  // tick_ns: the stat clock-tick duration (1e9 / sysconf(_SC_CLK_TCK));
  // quantum_ns: the start-time quantisation quantum (the same tick duration,
  // ADR-0003). The fs reference must outlive the attribution.
  ProcAttribution(ProcFs& fs, std::uint64_t tick_ns, std::uint64_t quantum_ns);

  void apply(std::vector<SocketRecord>& sockets);

 private:
  ProcFs& fs_;
  std::uint64_t tick_ns_;
  std::uint64_t quantum_ns_;
};

}  // namespace synsight::linux
