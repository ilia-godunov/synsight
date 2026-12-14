// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>

namespace synsight {

// Result of a session operation (ADR-0004, ADR-0013, SPEC §7).
//
// ErrorCode exists only for session operations — start*(), take_snapshot() and
// the stop() helper. Per-record incompleteness is NOT an ErrorCode: it is a
// Completeness mark carried on the record itself, because SS-2 requires the
// record to be returned, not an error to be reported (design.md Decision 2).
enum class ErrorCode : std::uint8_t {
  Ok = 0,

  // stop() was called from the dispatcher thread. This is the single meaning
  // of InvalidContext in the whole API (ADR-0004).
  InvalidContext,

  // stop(timeout) expired before the monitor finished; the monitor stays in
  // the "stopping" state and the caller decides what to do. A normal outcome,
  // not an error (ADR-0004).
  Timeout,

  // The kernel exposes no /sys/kernel/btf/vmlinux; the host is outside the
  // support range. There is no on-target rebuild fallback (ADR-0013, SS-14).
  BtfNotAvailable,

  // The event stream requires the capability set and none is held
  // (SPEC §7, ADR-0005). The snapshot path is unaffected.
  InsufficientPrivileges,

  // The session started, but a subsystem degraded — e.g. the UDP fentry attach
  // failed and the kprobe fallback failed too, while TCP monitoring still runs
  // (ADR-0013, SPEC §7).
  PartialCapability,
};

}  // namespace synsight
