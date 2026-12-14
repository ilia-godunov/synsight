// SPDX-License-Identifier: Apache-2.0
#include "proc_walk.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <system_error>
#include <unordered_map>
#include <utility>

namespace synsight::linux {

namespace {

// The largest /proc/[pid]/stat line we bother reading (comm is capped at 15
// characters plus parentheses; real lines are a few hundred bytes).
constexpr std::size_t stat_read_limit = 1 << 16;

// "123" -> 123; anything non-numeric -> nullopt.
template <typename Integer>
std::optional<Integer> parse_integer(std::string_view text) {
  Integer value = 0;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (error != std::errc{} || end != text.data() + text.size()) {
    return std::nullopt;
  }
  return value;
}

// "name:[123]" -> 123; anything else -> nullopt. Used for fd symlink targets
// ("socket:[inode]") and the netns link ("net:[inode]").
std::optional<std::uint64_t> parse_bracketed_inode(std::string_view target,
                                                   std::string_view prefix) {
  if (!target.starts_with(prefix) || target.size() < prefix.size() + 3) {
    return std::nullopt;
  }
  const std::string_view inner = target.substr(prefix.size());
  if (inner.front() != '[' || inner.back() != ']') {
    return std::nullopt;
  }
  return parse_integer<std::uint64_t>(inner.substr(1, inner.size() - 2));
}

// readlink(2) on one path; `err` carries the errno on failure (0 on success).
std::optional<std::string> read_link_raw(std::string_view path, int& err) {
  std::string buffer;
  buffer.resize(4096);
  for (;;) {
    const ssize_t length =
        ::readlink(std::string(path).c_str(), buffer.data(), buffer.size());
    if (length < 0) {
      err = errno;
      return std::nullopt;
    }
    if (static_cast<std::size_t>(length) < buffer.size()) {
      err = 0;
      buffer.resize(static_cast<std::size_t>(length));
      return buffer;
    }
    buffer.resize(buffer.size() * 2);  // grew while we were reading
  }
}

}  // namespace

std::uint64_t quantise_floor(std::uint64_t value_ns, std::uint64_t quantum_ns) {
  if (quantum_ns == 0) {
    return value_ns;
  }
  return value_ns - value_ns % quantum_ns;
}

std::optional<std::uint64_t> parse_stat_start_time(std::string_view stat_line,
                                                   std::uint64_t tick_ns,
                                                   std::uint64_t quantum_ns) {
  // The comm (field 2) may contain spaces and parentheses; the fields after
  // it start at the LAST ')' of the line. A trailing newline (text-file
  // convention; the real /proc line has none) is not part of a field.
  if (!stat_line.empty() && stat_line.back() == '\n') {
    stat_line.remove_suffix(1);
  }
  const std::size_t comm_end = stat_line.rfind(')');
  if (comm_end == std::string_view::npos) {
    return std::nullopt;
  }
  std::size_t position = comm_end + 1;
  std::optional<std::uint64_t> starttime;
  for (int field = 3; field <= 22; ++field) {  // starttime is field 22
    while (position < stat_line.size() && stat_line[position] == ' ') {
      ++position;
    }
    const std::size_t token_end = stat_line.find(' ', position);
    const std::string_view token = stat_line.substr(position, token_end - position);
    if (token.empty()) {
      return std::nullopt;  // fewer than 22 fields
    }
    if (field == 22) {
      starttime = parse_integer<std::uint64_t>(token);
      if (!starttime) {
        return std::nullopt;
      }
    }
    position = token_end == std::string_view::npos ? stat_line.size() : token_end + 1;
  }
  return quantise_floor(*starttime * tick_ns, quantum_ns);
}

std::optional<std::uint32_t> parse_fd_socket_inode(std::string_view link_target) {
  const std::optional<std::uint64_t> inode = parse_bracketed_inode(link_target, "socket:");
  if (!inode || *inode > std::numeric_limits<std::uint32_t>::max()) {
    return std::nullopt;
  }
  return static_cast<std::uint32_t>(*inode);
}

std::optional<std::uint64_t> parse_netns_inode(std::string_view link_target) {
  return parse_bracketed_inode(link_target, "net:");
}

std::string path_basename(std::string_view path) {
  // basename(3) semantics: a trailing slash is not part of the name.
  std::string_view trimmed = path;
  while (trimmed.size() > 1 && trimmed.back() == '/') {
    trimmed.remove_suffix(1);
  }
  return std::filesystem::path(trimmed).filename().string();
}

// --- RealProcFs ----------------------------------------------------------------

RealProcFs::RealProcFs(std::string root) : root_(std::move(root)) {}

std::optional<std::string> RealProcFs::read_link(std::string_view path, int& err) const {
  const std::filesystem::path full = std::filesystem::path(root_) / path;
  return read_link_raw(full.native(), err);
}

std::vector<std::int32_t> RealProcFs::list_pids() const {
  std::vector<std::int32_t> pids;
  std::error_code error;
  for (const auto& entry : std::filesystem::directory_iterator(root_, error)) {
    const std::string name = entry.path().filename().string();
    if (name.empty() || (name[0] < '0' || name[0] > '9')) {
      continue;  // self, thread-self, mountinfo, ...
    }
    if (const auto pid = parse_integer<std::int32_t>(name)) {
      if (entry.is_directory(error)) {
        pids.push_back(*pid);
      }
    }
  }
  return pids;
}

std::vector<std::string> RealProcFs::list_fds(std::int32_t pid) const {
  std::vector<std::string> names;
  std::error_code error;
  const std::filesystem::path directory = std::filesystem::path(root_) /
                                           std::to_string(pid) / "fd";
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    names.push_back(entry.path().filename().string());
  }
  return names;
}

std::optional<std::string> RealProcFs::readlink_fd(std::int32_t pid,
                                                   std::string_view name) const {
  int err = 0;
  const std::filesystem::path full =
      std::filesystem::path(std::to_string(pid)) / "fd" / name;
  return read_link(full.native(), err);
}

std::optional<std::string> RealProcFs::readlink_exe(std::int32_t pid, int& err) const {
  const std::filesystem::path full = std::filesystem::path(std::to_string(pid)) / "exe";
  return read_link(full.native(), err);
}

std::optional<std::string> RealProcFs::readlink_netns(std::int32_t pid, int& err) const {
  const std::filesystem::path full = std::filesystem::path(std::to_string(pid)) / "ns" / "net";
  return read_link(full.native(), err);
}

std::optional<std::string> RealProcFs::read_stat(std::int32_t pid) const {
  std::ifstream file(std::filesystem::path(root_) / std::to_string(pid) / "stat",
                     std::ios::binary);
  if (!file) {
    return std::nullopt;
  }
  std::string content;
  content.resize(stat_read_limit);
  file.read(content.data(), static_cast<std::streamsize>(content.size()));
  content.resize(static_cast<std::size_t>(file.gcount()));
  return content;
}

// --- ProcAttribution -----------------------------------------------------------

void mark_completeness(SocketRecord& record, Completeness flag) {
  record.completeness = static_cast<Completeness>(
      static_cast<std::uint8_t>(record.completeness) | static_cast<std::uint8_t>(flag));
}

namespace {

// Per-process metadata gathered during the walk's single pass (the same visit
// that lists the fd directory, so the map and the metadata describe the same
// process instance; a pid recycled between visits would otherwise mix them).
struct ProcMeta {
  std::optional<std::string> exe_path;
  int exe_errno{0};
  std::optional<std::uint64_t> start_time_ns;
  std::uint64_t netns_inode{0};
  bool has_netns{false};
};

void attribute_one(SocketRecord& socket,
                   const std::unordered_map<std::uint32_t, std::int32_t>& owner,
                   const std::unordered_map<std::int32_t, ProcMeta>& metadata) {
  const auto owner_it = owner.find(socket.inode);
  if (owner_it == owner.end()) {
    // No owner: the process exited between the SOCK_DIAG dump and the walk,
    // or the walker may not inspect it (design.md Decision 4: still
    // returned, completeness process_exited). Also covers TIME_WAIT buckets,
    // whose inode is zero.
    mark_completeness(socket, Completeness::ProcessExited);
    return;
  }
  const ProcMeta& meta = metadata.at(owner_it->second);
  socket.process.instance.pid = owner_it->second;
  if (meta.start_time_ns) {
    socket.process.instance.start_time_ns = *meta.start_time_ns;
  } else {
    mark_completeness(socket, Completeness::PartialMetadata);
  }
  if (meta.exe_path) {
    socket.process.exe_path = *meta.exe_path;
    socket.process.short_name = path_basename(*meta.exe_path);
  } else if (meta.exe_errno == EACCES) {
    mark_completeness(socket, Completeness::AccessDenied);
  } else if (meta.exe_errno == ENOENT) {
    mark_completeness(socket, Completeness::ProcessExited);  // gone mid-walk
  } else {
    mark_completeness(socket, Completeness::PartialMetadata);
  }
  if (meta.has_netns) {
    socket.netns_inode = meta.netns_inode;
  } else {
    mark_completeness(socket, Completeness::NetnsUnavailable);
  }
}

}  // namespace

ProcAttribution::ProcAttribution(ProcFs& fs, std::uint64_t tick_ns,
                                 std::uint64_t quantum_ns)
    : fs_(fs), tick_ns_(tick_ns), quantum_ns_(quantum_ns) {}

void ProcAttribution::apply(std::vector<SocketRecord>& sockets) {
  std::unordered_map<std::uint32_t, std::int32_t> owner;   // inode -> pid
  std::unordered_map<std::int32_t, ProcMeta> metadata;     // pid -> metadata
  for (const std::int32_t pid : fs_.list_pids()) {
    ProcMeta meta;
    meta.exe_path = fs_.readlink_exe(pid, meta.exe_errno);
    if (const auto stat = fs_.read_stat(pid)) {
      meta.start_time_ns = parse_stat_start_time(*stat, tick_ns_, quantum_ns_);
    }
    int err = 0;
    if (const auto netns = fs_.readlink_netns(pid, err)) {
      if (const auto inode = parse_netns_inode(*netns)) {
        meta.netns_inode = *inode;
        meta.has_netns = true;
      }
    }
    for (const std::string& name : fs_.list_fds(pid)) {
      if (const auto target = fs_.readlink_fd(pid, name)) {
        if (const auto inode = parse_fd_socket_inode(*target)) {
          owner.emplace(*inode, pid);  // the first pid wins
        }
      }
    }
    metadata.emplace(pid, std::move(meta));
  }
  for (SocketRecord& socket : sockets) {
    attribute_one(socket, owner, metadata);
  }
}

}  // namespace synsight::linux
