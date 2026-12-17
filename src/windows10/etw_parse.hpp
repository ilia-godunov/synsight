// SPDX-License-Identifier: Apache-2.0
#pragma once

// ETW payload decoders for the Microsoft-Windows-Kernel-Network events
// KERNEL_NETWORK_TASK_TCPIP / KERNEL_NETWORK_TASK_UDPIP (design.md Decision 3,
// tasks.md 1.1).
//
// Pure functions of bytes -> record, platform-free on purpose: no Windows
// header, no OS call, no ntohs/arpa dependency. The documented manifest
// payload templates (the WDK netevent.h NETWORK_PACKET / NETWORK_PACKET_V6
// shape, corroborated semantically by the spike: payload PID correct on every
// opcode, connid == 0 in every captured event) are encoded as explicit
// offsets and little-endian / network-order byte reads over
// std::span<const std::uint8_t>, so the fixture tests in tests/unit/ run on
// Linux CI and the fixtures are byte-stable on any host.
//
// Payload layouts (Microsoft-Windows-Kernel-Network manifest; IPv4 = 28
// bytes, IPv6 = 52 bytes):
//   IPv4:  0 size u32 LE (ignored) | 4 PID u32 LE | 8 daddr[4] | 12 saddr[4]
//          | 16 dport u16 network order | 18 sport u16 network order
//          | 20 seqnum u32 LE (ignored) | 24 connid u32 LE (ignored)
//   IPv6:  0 size u32 LE (ignored) | 4 PID u32 LE | 8 daddr[16] | 24 saddr[16]
//          | 40 dport u16 network order | 42 sport u16 network order
//          | 44 seqnum u32 LE (ignored) | 48 connid u32 LE (ignored)
//
// The address family is inferred from the payload length: 28 -> IPv4, 52 ->
// IPv6, anything else decodes to no record. Address bytes are network-order
// bytes copied verbatim (the memory bytes ARE the address); ports are read
// with the explicit big-endian swap. `connid` is 0 in every captured event
// and is deliberately excluded from every key (design.md Decisions 2, 3);
// `size`, `seqnum` and `connid` are never projected into the record.
//
// OUTBOUND reading: saddr/sport -> `local` and daddr/dport -> `remote` is the
// outbound convention (design.md Decision 2). Only outbound records are ever
// emitted by the product; inbound accepts are dropped by the state machine
// (task 2.1), not by the decoder — every opcode is decoded here, including
// UDP receive and TCP data send/receive, and the consume/drop decisions
// belong to the state machine (design.md Decision 3).
//
// IPv6 is SPECIFIED-BUT-UNPINNED (design.md Decision 6): the spike captured
// IPv4 traffic only, so the IPv6 binary payload layout comes from the
// manifest and has no live capture in this repo. It is pinned by a live
// fixture at slice 4 (tasks.md 4.3/4.4).

#include <cstdint>
#include <optional>
#include <span>

#include "synsight/connection.hpp"

namespace synsight::windows10 {

// The eight documented opcodes plus Unknown. The TCP and UDP opcode numbers
// overlap (10/11 exist in both tasks), hence the per-task entry points below
// and this shared classification enum.
enum class NetworkTaskOpcode : std::uint8_t {
  ConnectionAttempted,  // TCP opcode 10: Connection attempted
  ConnectionAccepted,   // TCP opcode 11: Connection accepted
  DataSent,             // TCP opcode 12: Data sent
  DataReceived,         // TCP opcode 13: Data received
  DisconnectIssued,     // TCP opcode 14: Disconnect issued
  ReconnectAttempted,   // TCP opcode 15: Reconnect attempted
  UdpDataSent,          // UDP opcode 10: Data sent over UDP
  UdpDataReceived,      // UDP opcode 11: Data received over UDP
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

// Decodes one KERNEL_NETWORK_TASK_TCPIP payload. Opcodes (manifest):
// 10 Connection attempted, 11 Connection accepted, 12 Data sent,
// 13 Data received, 14 Disconnect issued, 15 Reconnect attempted.
// Returns nullopt for an unknown opcode or a payload length other than 28
// (IPv4) / 52 (IPv6) — truncation and any other length decode to no record.
std::optional<NetworkTaskEvent> decode_tcpip_event(
    std::uint8_t opcode, std::span<const std::uint8_t> payload);

// Decodes one KERNEL_NETWORK_TASK_UDPIP payload. Opcodes (manifest):
// 10 Data sent over UDP, 11 Data received over UDP (the opcode numbers
// overlap the TCP task's, hence the separate entry point). Returns nullopt
// for an unknown opcode or a payload length other than 28 / 52.
std::optional<NetworkTaskEvent> decode_udpip_event(
    std::uint8_t opcode, std::span<const std::uint8_t> payload);

}  // namespace synsight::windows10
