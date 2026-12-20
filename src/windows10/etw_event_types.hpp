// SPDX-License-Identifier: Apache-2.0
#pragma once

// Shared ETW event value types (design.md Decisions 3/4, tasks.md 1.1/1.3).
// Platform-free and header-only: the plan model, the payload parser, the
// Windows transport and the ticked state machine / process cache / pipeline
// all construct these values member-by-member, so their shapes are stable.

#include <cstdint>
#include <string>

#include "synsight/connection.hpp"

namespace synsight::windows10 {

// Lifecycle opcodes of the Microsoft-Windows-Kernel-Network provider that the
// decoder maps (design.md Decision 3's corrected manifest-pinned map, Variant A
// per Decision 2). The members below are the manifest-pinned map (Decision 3);
// values are symbolic only (never serialized), so member order carries no wire
// meaning. The numbers below are the manifest opcodes, and the EventIds carry
// the family (TCPv4 10-18, TCPv6 26-32 and 34, UDPv4 42/43/49, UDPv6 58/59):
//   ConnectionEstablished = opcode 12 (EventId 12/28)
//   DataSent              = opcode 10 (EventId 10/26)
//   DataReceived          = opcode 11 (EventId 11/27)
//   DisconnectIssued      = opcode 13 (EventId 13/29)
//   UdpDataSent           = opcode 42 (EventId 42/58)
//   UdpDataReceived       = opcode 43 (EventId 43/59)
// Manifest opcode 15 "Connection accepted" (EventId 15/31) was removed under
// Variant A: it fires only on the accepting side (inbound) and is consumed
// with no record, so the plan-based decoder NEVER produces a member for it.
enum class NetworkTaskOpcode : std::uint8_t {
  // TCP manifest opcode 12 "Connection attempted" (EventId 12/28): the
  // client-side established signal under Variant A (design.md Decision 2). It
  // fires after the 3-way handshake completes, opens the lifecycle and
  // projects TcpTransition{Established}.
  ConnectionEstablished,
  DataSent,             // TCP manifest opcode 10: Data sent
  DataReceived,         // TCP manifest opcode 11: Data received
  DisconnectIssued,     // TCP manifest opcode 13: Disconnect issued
  // Manifest opcode 16 "Reconnect attempted" is outside Decision 3's map: the
  // plan-based decoder NEVER produces a member for it (EventIds 16/32 are
  // consumed with no record).
  UdpDataSent,          // UDP manifest opcode 42: Data sent over UDP
  UdpDataReceived,      // UDP manifest opcode 43: Data received over UDP
  Unknown,
};

struct NetworkTaskEvent {
  NetworkTaskOpcode opcode{NetworkTaskOpcode::Unknown};
  // No default on purpose (connection.hpp): the decoder sets it per protocol.
  Protocol protocol;
  std::int32_t pid{0};
  Endpoint local;   // saddr / sport (port in host byte order)
  Endpoint remote;  // daddr / dport (port in host byte order)
};

struct ProcessEvent {
  std::uint32_t event_id{0};  // 1 = ProcessStart, 2 = ProcessStop
  std::int32_t pid{0};
  std::uint64_t process_sequence_number{0};
  std::uint64_t create_time_100ns{0};  // raw FILETIME (100 ns ticks)
  std::string image_name;              // UTF-8 (UnicodeString) or ASCII bytes
};

}  // namespace synsight::windows10
