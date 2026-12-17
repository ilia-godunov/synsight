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
// of the ETW payload layouts (the slice-1 decoder produces NetworkTaskEvent;
// the v6 layout is specified-but-unpinned, design.md Decision 6).
//
// Rules (design.md Decision 3):
//   * Connection attempted / Reconnect attempted -> TcpTransition{Attempt}
//     every occurrence, projected TcpState::SynSent; a fresh lifecycle opens
//     (established_reported = false, closed = false, ordering timestamp
//     refreshed) and the attempt-time attribution is stored on the entry.
//   * Connection accepted -> TcpTransition{Established} only when an entry
//     exists for the five-tuple key, its lifecycle is open, an Attempt
//     preceded it and established_reported is false ("attempt-annotated
//     outbound", Decision 2); the flag is then set. A second accept with no
//     intervening attempt is swallowed. An unattempted accept is inbound and
//     dropped with no record at all (Decision 2's conservative over-drop).
//   * Disconnect issued -> TcpTransition{Close} unconditionally (no
//     close-dedup flag); the entry's lifecycle is marked closed but the entry
//     is NOT evicted, so a later duplicate close on the same tuple still finds
//     it. Projected TcpState::Closed.
//   * TCP Data sent / Data received, UDP Data received, Unknown -> consumed,
//     no transition and no record.
//   * UDP Data sent -> one UdpDatagram per event, projected TcpState::Unknown.
//
// The per-connection key is the five-tuple (local address, local port, remote
// address, remote port, PID); the address family is part of the address
// comparison (a v4-mapped-v6 address is its own key — never normalised away).
// `connid` is deliberately absent (the spike captured connid == 0 in every
// event). Direction is not a key component: only attempted connections enter
// the table.
//
// Bounded state (Decision 3): capacity 16 384 entries. Under pressure a new
// entry evicts, in order: (1) closed entries, oldest first; (2) never-
// established (failed-attempt) entries, oldest first; (3) oldest active
// entries, last. "Oldest" is the smallest ordering timestamp — the QPC of the
// entry's most recent lifecycle transition (attempt/accept/close; data events
// never touch it). Evictions are counted, not silent.
//
// `EventsLost` (`flush()` / `on_events_lost()`) empties the table: accepts
// after a loss must be re-annotated by post-loss attempts, never annotated by
// a pre-loss attempt.
//
// Close attribution fallback (Decision 4, socket-outlives-process edge) is
// composed in EtwPipeline: the close record carries the attribution supplied
// to `handle()`. The pipeline reads an entry's attempt-time attribution back
// through `attempt_attribution_for(local, remote)` (four-tuple correlation)
// when the process cache cannot resolve the close's payload PID.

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
    std::uint64_t evicted_never_established{0};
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
  // (Decision 4): the attempt-time attribution stored on the state-machine
  // entry matching (local, remote), ignoring the payload PID. When several
  // entries share the four-tuple (PID reuse of a tuple), the entry whose most
  // recent attempt is latest wins. nullopt when the tuple is untracked.
  std::optional<ProcessAttribution> attempt_attribution_for(
      const synsight::Endpoint& local, const synsight::Endpoint& remote) const;

  // EventsLost (Decision 3): empties the attempt table so accepts after a loss
  // must be re-annotated by post-loss attempts. `on_events_lost()` is the
  // named alias the transport calls.
  void flush();
  void on_events_lost() { flush(); }

  std::size_t entry_count() const { return entries_.size(); }
  const EvictionCounters& eviction_counters() const { return counters_; }

 private:
  struct Entry {
    bool established_reported{false};
    bool closed{false};
    std::uint64_t attempt_qpc{0};   // QPC of the most recent Attempt
    std::uint64_t ordering_qpc{0};  // QPC of the most recent lifecycle transition
    ProcessAttribution attribution; // attributed at the most recent Attempt
  };

  using Table = std::map<ConnectionKey, Entry, ConnectionKeyLess>;

  // Evicts one entry if the table is at capacity, honouring the Decision 3
  // order: closed oldest-first, then never-established oldest-first, then
  // oldest active.
  void evict_one_for_capacity();

  Table entries_;
  EvictionCounters counters_;
};

}  // namespace synsight::windows10
