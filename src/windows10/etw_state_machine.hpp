// SPDX-License-Identifier: Apache-2.0
#pragma once

// The ETW connection state machine (design.md Decisions 2/3, tasks.md 2.1):
// maps a decoded KERNEL_NETWORK_TASK_TCPIP / KERNEL_NETWORK_TASK_UDPIP event
// (plus an injected QPC timestamp and the pipeline's process attribution) to
// the seam's BackendRecord.
//
// Pure and platform-free: no Windows header, no OS call, no clock read. The
// event stream is expected in session order; all internal bookkeeping uses the
// session's native QPC domain (the pipeline translates to the product domain
// once, at emission — design.md Decision 1). The state machine is independent
// of the ETW payload layouts (the slice-1 decoder produces NetworkTaskEvent
// for both address families, design.md Decision 3).
//
// Rules (design.md Decisions 2/3, Variant A):
//   * Connection established (manifest opcode 12 "Connection attempted",
//     EventId 12/28) -> TcpTransition{Established}, projected
//     TcpState::Established. It is the client-side post-handshake signal, so
//     it opens the lifecycle: with no entry for the key one is created
//     (established_reported = true, closed = false, established_qpc and
//     ordering_qpc = qpc, the established-time attribution stored) and the
//     record is emitted. A second 12 with no intervening close
//     (established_reported already true) is swallowed. When the entry's close
//     reset established_reported to false (a fresh connection after the old
//     one closed), Established is reported again and the entry is refreshed.
//   * Disconnect issued (opcode 13) -> TcpTransition{Close} unconditionally
//     (no close-dedup flag); the entry is marked closed and established_reported
//     reset to false (so a later 12 on the tuple re-reports Established), but
//     the entry is NOT evicted, so a later duplicate close on the same tuple
//     still finds it. Projected TcpState::Closed.
//   * TCP Data sent / Data received, UDP Data received, Unknown -> consumed,
//     no transition and no record.
//   * UDP Data sent -> one UdpDatagram per event, projected TcpState::Unknown.
// Opcode 15 "Connection accepted" is inbound-only and never reaches the state
// machine (the decoder classifies EventId 15/31 consumed with no record);
// opcode 16 "Reconnect attempted" is SYN retransmission, likewise consumed
// with no record. No path in the Windows stream produces
// TcpTransitionKind::Attempt: Variant A projects Established -> Close only
// (Decision 2's limitations).
//
// The per-connection key is the five-tuple (local address, local port, remote
// address, remote port, PID); the address family is part of the address
// comparison (a v4-mapped-v6 address is its own key — never normalised away).
// `connid` is deliberately absent (the spike captured connid == 0 in every
// event). Direction is not a key component: only connections that completed
// the client-side handshake (opcode 12) enter the table.
//
// Bounded state (Decision 3): capacity 16 384 entries. Under pressure a new
// entry evicts, in order: (1) closed entries, oldest first; (2) oldest active
// entries, last. Two tiers only: a failed connect emits no opcode 12, so it
// never creates an entry. "Oldest" is the smallest ordering timestamp — the
// QPC of the entry's most recent lifecycle transition (establish/close; data
// events never touch it). Evictions are counted, not silent.
//
// `EventsLost` (`flush()` / `on_events_lost()`) empties the connection table:
// a lost 12/13 makes the per-entry flag state unreliable, so post-loss
// lifecycle signals (12/13) rebuild entries from the events that follow.
//
// Close attribution fallback (Decision 4, socket-outlives-process edge) is
// composed in EtwPipeline: the close record carries the attribution supplied
// to `handle()`. The pipeline reads an entry's established-time attribution
// back through `established_attribution_for(local, remote)` (four-tuple
// correlation) when the process cache cannot resolve the close's payload PID.

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

#include "etw_event_types.hpp"
#include "platform_backend.hpp"
#include "synsight/connection.hpp"

namespace synsight::windows10 {

// The process attribution the pipeline resolved for one event: either the
// cache join's ProcessInfo (resolved == true, completeness Complete) or the
// snapshot's un-attributed pid-0 mark (resolved == false, completeness
// ProcessExited) — never a guessed process.
struct ProcessAttribution {
  synsight::ProcessInfo process;
  synsight::Completeness completeness{synsight::Completeness::Complete};
  bool resolved{false};
};

// The snapshot's pid-0 un-attributed mark (windows-v1 Decision 2, design.md
// Decision 4): pid 0, zero start time, empty exe path/short name, marked
// Completeness::ProcessExited.
ProcessAttribution unattributed_attribution();

// The five-tuple connection key (design.md Decision 3). The endpoints compare
// full IpAddress values (family + all 16 bytes) so a v4-mapped-v6 address
// stays distinct from its 4-byte IPv4 form.
struct ConnectionKey {
  synsight::Endpoint local;
  synsight::Endpoint remote;
  std::int32_t pid{0};
};

struct ConnectionKeyLess {
  bool operator()(const ConnectionKey& lhs, const ConnectionKey& rhs) const;
};

class ConnectionStateMachine {
 public:
  static constexpr std::size_t capacity = 16'384;

  // Eviction counters (design.md Decision 3 Risks): bounded state makes loss
  // visible instead of silent. Counters are cumulative and are not reset by
  // flush().
  struct EvictionCounters {
    std::uint64_t evicted_closed{0};
    std::uint64_t evicted_active{0};
  };

  ConnectionStateMachine() = default;

  // Consumes one decoded network event stamped at QPC `qpc`, with `ts_ns` the
  // product-domain timestamp the pipeline computed for it, and `attribution`
  // the pipeline's attribution decision for this event (cache join, or the
  // close fallback, or the un-attributed mark). Appends zero or one
  // BackendRecord to `out` (one event never produces more than one record).
  void handle(const NetworkTaskEvent& event, std::uint64_t qpc,
              std::uint64_t ts_ns, const ProcessAttribution& attribution,
              std::vector<synsight::detail::BackendRecord>& out);

  // Four-tuple correlation for the socket-outlives-process close fallback
  // (Decision 4): the established-time attribution stored on the state-machine
  // entry matching (local, remote), ignoring the payload PID. When several
  // entries share the four-tuple (PID reuse of a tuple), the entry whose most
  // recent establishment timestamp is latest wins. nullopt when the tuple is
  // untracked.
  std::optional<ProcessAttribution> established_attribution_for(
      const synsight::Endpoint& local, const synsight::Endpoint& remote) const;

  // EventsLost (Decision 3): empties the connection table so the per-entry
  // flag state after a loss is rebuilt from post-loss lifecycle signals.
  // `on_events_lost()` is the named alias the transport calls.
  void flush();
  void on_events_lost() { flush(); }

  std::size_t entry_count() const { return entries_.size(); }
  const EvictionCounters& eviction_counters() const { return counters_; }

 private:
  struct Entry {
    bool established_reported{false};
    bool closed{false};
    std::uint64_t established_qpc{0};  // QPC of the most recent Established
    std::uint64_t ordering_qpc{0};     // QPC of the most recent lifecycle transition
    ProcessAttribution attribution;    // attributed at the most recent Established
  };

  using Table = std::map<ConnectionKey, Entry, ConnectionKeyLess>;

  // Evicts one entry if the table is at capacity, honouring the Decision 3
  // order: closed oldest-first, then oldest active.
  void evict_one_for_capacity();

  Table entries_;
  EvictionCounters counters_;
};

}  // namespace synsight::windows10
