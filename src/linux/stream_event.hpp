// SPDX-License-Identifier: Apache-2.0
#pragma once

// Projection of the BPF wire event onto the seam's BackendRecord
// (design.md Decision 7): the event carries (pid, start_boottime, four-tuple,
// ts_ns, kind); the normalisation to the internal record shape — addresses,
// ports, TCP state, attribution — happens here, in user space.

#include <optional>

#include "platform_backend.hpp"
#include "synsight_bpf.h"

namespace synsight::linux {

class StreamAttributor;

// Decodes one perf-buffer sample into a BackendRecord with stream-side
// attribution applied (design.md Decision 6). Returns nullopt for samples
// that do not map to a record (unknown kind or family — impossible from the
// programs above, defended against anyway).
//
// The TCP state carried on transitions mirrors the state the transition
// enters (the snapshot's state set), so sync comparisons see the same shape.
std::optional<synsight::detail::BackendRecord> decode_stream_event(
    const synsight_event& event, const StreamAttributor& attributor);

}  // namespace synsight::linux
