// SPDX-License-Identifier: Apache-2.0
#pragma once

// The `check` probe (task 2.2, design.md Decision 6; the stream truth is
// windows-v2 design.md Decision 5): elevation level, IP Helper availability
// and the snapshot/stream truth for this host, reported by the CLI's `check`
// command. The probe logic needs Win32 APIs (OpenProcessToken +
// TokenElevation, the IP Helper entry points), so it lives here, in
// src/windows10/, and src/cli.cpp calls it under a platform split (slice 4)
// — mirroring the existing Linux probe (probe_host()).
//
// The header is platform-free — no Windows header — and the definition lives
// in windows10_probe.cpp, compiled only under the CMake WIN32 variable.

namespace synsight::windows10 {

// The mapping from the measured token state to the stream-support answer
// (windows-v2 design.md Decision 5): the stream is supported only when the
// token query succeeded AND the ambient token is elevated. An unelevated
// token is unsupported, and a failed query (elevation unknown) must never
// claim support.
constexpr bool stream_supported_from_elevation(bool token_query_ok,
                                               bool elevated) noexcept {
  return token_query_ok && elevated;
}

// The probe's answers. snapshot_supported is fixed by scope (the snapshot
// backend exists, ADR-0018); stream_supported is measured from the ambient
// token's elevation (windows-v2 design.md Decision 5). The elevation and
// availability fields are the measured half; iphlp_available is a diagnostic
// detail on the 1809+ floor, where the extended-table entry points always
// exist.
struct Windows10Probe {
  // OpenProcessToken + GetTokenInformation(TokenElevation) succeeded.
  bool token_query_ok{false};
  // The ambient token is elevated (TokenElevation); meaningful only when
  // token_query_ok.
  bool elevated{false};
  // The IP Helper extended-table entry points resolve (task 2.2). The check
  // is privilege-independent on purpose: a live sizing call would conflate
  // "API exists" with "caller may enumerate" (ERROR_ACCESS_DENIED is also a
  // well-formed answer); the live truth is task 4.3.
  bool iphlp_available{false};
  // Snapshot: supported (the backend enumerates the full connection set at
  // both elevation levels — the unelevated-vs-elevated difference is
  // attribution only; ADR-0020, SPEC §6.2).
  bool snapshot_supported{true};
  // Stream: supported when the ambient token is elevated (and the token
  // query succeeded) — measured via stream_supported_from_elevation, not a
  // compile-time constant (windows-v2 design.md Decision 5). Unelevated or
  // unknown elevation reports unsupported with reason InsufficientPrivileges,
  // the same code start_stream() returns.
  bool stream_supported{false};
};

// Runs the probe; never throws (every API here is a plain Win32 call).
Windows10Probe probe_windows10() noexcept;

}  // namespace synsight::windows10
