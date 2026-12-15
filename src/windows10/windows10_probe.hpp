// SPDX-License-Identifier: Apache-2.0
#pragma once

// The `check` probe (task 2.2, design.md Decision 6): elevation level, IP
// Helper availability and the snapshot/stream truth for this host, reported
// by the CLI's `check` command. The probe logic needs Win32 APIs
// (OpenProcessToken + TokenElevation, the IP Helper entry points), so it
// lives here, in src/windows10/, and src/cli.cpp calls it under a platform
// split (slice 4) — mirroring the existing Linux probe (probe_host()).
//
// The header is platform-free — no Windows header — and the definition lives
// in windows10_probe.cpp, compiled only under the CMake WIN32 variable
// (design.md Decision 7).

namespace synsight::windows10 {

// The probe's answers. The support truth fields are fixed by scope, not
// measured: the snapshot backend exists (ADR-0018), the stream does not until
// windows-v2 (Decision 6). The elevation and availability fields are the
// measured half; iphlp_available is a diagnostic detail on the 1809+ floor,
// where the extended-table entry points always exist.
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
  // Stream: unsupported — the agreed stream-absence convention, the same
  // InsufficientPrivileges start_stream() reports (Decision 6).
  bool stream_supported{false};
};

// Runs the probe; never throws (every API here is a plain Win32 call).
Windows10Probe probe_windows10() noexcept;

}  // namespace synsight::windows10
