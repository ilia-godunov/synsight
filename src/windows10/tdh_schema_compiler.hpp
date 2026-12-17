// SPDX-License-Identifier: Apache-2.0
#pragma once

// The Windows-only TDH schema compiler (design.md Decision 3, tasks.md
// 1.1/1.3): compiles the runtime TDH schema for
// (ProviderGuid, EventId, Version, Is64Bit) into the OS-independent
// EventLayoutPlan. This header is platform-free — no <tdh.h>, no Windows
// types. The implementation lives in tdh_schema_compiler.cpp, whose entire
// body (including its Windows includes) is wrapped in _WIN32 so the TU is
// empty on Linux.

#include <optional>

#include "etw_layout_plan.hpp"

namespace synsight::windows10 {

// Compiles (or returns the cached) EventLayoutPlan for `key` via
// TdhGetManifestEventInformation / TdhGetEventInformation. Plans are compiled
// lazily on first sight of a key and cached (the only caller is the collector
// thread). A TDH failure returns nullopt: the transport forwards nothing for
// that event — never a silent decode-guess.
std::optional<EventLayoutPlan> compile_event_layout_plan(
    const EventLayoutPlanKey& key);

}  // namespace synsight::windows10
