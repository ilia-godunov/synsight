// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace synsight {

// --- Addresses ---------------------------------------------------------------

// Width of the address byte array: 4 bytes used for Ipv4, 16 for Ipv6.
constexpr std::size_t ip_address_bytes = 16;

enum class AddressFamily : std::uint8_t {
  Ipv4,
  Ipv6,
};

// Address representation, lossless for IPv4, IPv6 and IPv4-mapped IPv6
// (snapshot spec: "addresses are represented without loss").
//
// For Ipv4, the address lives in bytes[0..3] and the rest is zero. For Ipv6,
// all bytes are meaningful and an IPv4-mapped address keeps its canonical
// ::ffff:a.b.c.d form (v4 in bytes[12..15]).
struct IpAddress {
  AddressFamily family{AddressFamily::Ipv4};
  std::array<std::uint8_t, ip_address_bytes> bytes{};
};

// One endpoint of a connection: address plus port (port in host byte order).
struct Endpoint {
  IpAddress address;
  std::uint16_t port{0};
};

// CIDR-style prefix, used by the classifier's ordered rule list
// (design.md Decision 9). prefix_len counts from the most significant bit:
// 0..32 for Ipv4, 0..128 for Ipv6.
struct IpPrefix {
  IpAddress address;
  std::uint8_t prefix_len{0};
};

// --- Protocol and TCP state --------------------------------------------------

enum class Protocol : std::uint8_t {
  Tcp,
  Udp,
};

// TCP connection state, meaningful only when protocol is Tcp. The state set
// mirrors what SOCK_DIAG reports (ADR-0010); Unknown covers states outside it.
enum class TcpState : std::uint8_t {
  Unknown,
  Listen,
  SynSent,
  SynReceived,
  Established,
  FinWait1,
  FinWait2,
  CloseWait,
  Closing,
  LastAck,
  TimeWait,
  Closed,
};

// --- Process attribution ------------------------------------------------------

// Process instance identity that survives PID reuse (SS-5, ADR-0003).
struct ProcessInstanceId {
  std::int32_t pid{0};

  // BOOTTIME process start time, quantised to a 10 ms quantum so the snapshot
  // source (/proc, tick granularity) and the stream source (eBPF,
  // nanosecond-exact) produce the same value for the same process (ADR-0003).
  std::uint64_t start_time_ns{0};

  bool operator==(const ProcessInstanceId&) const = default;
};

// Owning process of a record. Identity is pid + start time; the executable
// path is enrichment and is deliberately excluded from the identity
// (design.md Decision 5).
struct ProcessInfo {
  ProcessInstanceId instance;

  // Empty when the path could not be resolved; the record is then marked with
  // the matching Completeness reason (SS-2, design.md Decision 6).
  std::string exe_path;

  // Basename of exe_path; empty when exe_path is empty.
  std::string short_name;
};

// --- Completeness -------------------------------------------------------------

// Why a record is incomplete, as bit flags; Complete (zero) means all fields
// resolved. SS-2 requires the record to be returned with a distinguishable
// reason, never dropped because enrichment failed.
enum class Completeness : std::uint8_t {
  Complete = 0,
  // The caller lacks the rights to resolve the process's executable path.
  AccessDenied = 1u << 0,
  // The owning process exited between enumeration and attribution.
  ProcessExited = 1u << 1,
  // Only part of the process metadata could be resolved.
  PartialMetadata = 1u << 2,
  // A netns identifier is zero where the other collection path has a value
  // (the zero-value netns mark, ADR-0009).
  NetnsUnavailable = 1u << 3,
};

// --- The shared connection shape ----------------------------------------------

// The common connection-identity shape shared by snapshot records and every
// event kind, so the two views are comparable field-for-field (ADR-0009,
// design.md Decision 2).
struct ConnectionInfo {
  Endpoint local;
  Endpoint remote;

  // No default on purpose: no value is a safe fallback, and a producer that
  // forgets to set it must not be able to silently claim one.
  Protocol protocol;

  // The TCP state where applicable; Unknown for UDP records.
  TcpState tcp_state{TcpState::Unknown};

  ProcessInfo process;

  // Network namespace identity (ADR-0009). Either field may be zero when
  // unavailable on that collection path; see Completeness::NetnsUnavailable.
  std::uint64_t netns_inode{0};
  std::uint64_t netns_cookie{0};

  // Derived from whether the namespace differs from the host's, independent of
  // which identifier established it (ADR-0009).
  bool is_container{false};

  // Reserved; zero-filled in the PoC, collection across namespaces is a
  // separate change (SPEC §5).
  std::uint64_t cgroup_id{0};

  // Classification result, computed once per record by the core so snapshot
  // and stream classify identically (design.md Decision 9).
  bool is_external{false};

  Completeness completeness{Completeness::Complete};
};

// The snapshot: the current set of TCP connections and connected UDP sockets,
// returned as a caller-provided container (SS-1, design.md Decision 2).
using Snapshot = std::vector<ConnectionInfo>;

// --- Classification rules -----------------------------------------------------

// What a rule forces a range to be (design.md Decision 9, SS-7).
enum class ClassificationForce : std::uint8_t {
  // force_in: not external, regardless of the default category.
  ForceInternal,
  // force_out: external, regardless of the default category.
  ForceExternal,
};

// One ordered classifier rule: (prefix, force). Rules are applied in order;
// the first matching prefix decides (design.md Decision 9).
struct ClassificationRule {
  IpPrefix prefix;
  ClassificationForce force{ClassificationForce::ForceInternal};
};

}  // namespace synsight
