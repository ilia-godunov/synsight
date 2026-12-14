// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "synsight/connection.hpp"
#include "synsight/network_event.hpp"

namespace synsight::detail {

std::uint64_t event_timestamp(const NetworkEvent& event) noexcept;

// The snapshot-derived suppression index of the initial-synchronisation
// handshake (SS-6, design.md Decision 5). Events are compared against the
// snapshot, keyed on the connection's instance identity: the netns pair under
// ADR-0009's equivalence rule (both zero in the PoC — the rule is in place
// for when collection lands), the protocol, the four-tuple and the
// ProcessInstanceId. Attribution strings are deliberately excluded
// (design.md Decision 5).
//
// An event is suppressed iff the snapshot already reflects the state it
// transitions into:
//
//   TcpConnectAttempt   — suppressed when the tuple is in the snapshot in
//                         any state
//   TcpEstablished      — suppressed when the snapshot shows it established
//   TcpClose            — always delivered (the snapshot cannot show closed)
//   UdpFlowAnnounced    — suppressed when the snapshot contains the flow
//   UdpFlowExpired      — always delivered
//
// merge_staged() applies the index to the staged batch; the monitor keeps the
// index alive until the handshake completes, so a record the collector read
// while the walk was in progress but routed after the merge is suppressed by
// the same rule instead of bypassing it (SS-6: no duplicates at the
// boundary).
class SyncIndex {
 public:
  explicit SyncIndex(const Snapshot& snapshot);
  ~SyncIndex();

  SyncIndex(const SyncIndex&) = delete;
  SyncIndex& operator=(const SyncIndex&) = delete;
  SyncIndex(SyncIndex&&) = delete;
  SyncIndex& operator=(SyncIndex&&) = delete;

  // True when the snapshot already reflects the state the event transitions
  // into — the event is a duplicate at the boundary and is not delivered.
  [[nodiscard]] bool is_suppressed(const NetworkEvent& event) const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// The state-based suppression pass (SS-6): filters staged events through the
// index and returns the survivors in timestamp order. A connection that
// opened and closed entirely inside the walk is absent from the snapshot, so
// its attempt, established and close all survive — delivered exactly once, in
// order, with no gap (SS-6).
std::vector<NetworkEvent> merge_staged(std::vector<NetworkEvent> staged, const SyncIndex& index);

}  // namespace synsight::detail
