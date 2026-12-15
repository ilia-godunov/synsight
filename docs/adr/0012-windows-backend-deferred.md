# ADR-0012 — Windows backend deferred; no build targets

- **Status:** superseded by 0018
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0007 (Linux first)

## Context

ADR-0007 establishes Linux as the implementation target and the platform seam as the
mechanism that keeps a future port cheap. This ADR records the operational half of
that decision, because "Windows is deferred" is the kind of statement that erodes:
a stub appears "so the abstraction is used", a CI job appears "so it does not rot",
and within two changes there is unverifiable code carrying the authority of a
supported platform.

The owner's reasoning is worth preserving verbatim in spirit: end-to-end tests on
Linux may reveal that the architecture itself needs to change, and a Windows
implementation written now would be rewritten then.

## Decision

- **No Windows code of any kind in v1.0**: no `_WIN32` branches, no
  `#ifdef`-guarded stub backend, no MSVC or mingw toolchain in CMake, no Windows CI.
- **The seam is exercised by the test double instead.** A fake `PlatformBackend`
  provides the second implementation that justifies the abstraction (ADR-0007), so
  a wrong seam fails quickly without a second real platform.
- **The Windows contract is documented, not implemented**: the capability differences
  (IP Helper API versus netlink, ETW versus eBPF, `PROCESS_QUERY_LIMITED_INFORMATION`
  versus `/proc`), the privilege matrix, and the two-field namespace identity are
  recorded in the specs and ADRs so that a future backend has something to satisfy.
- **Reopening this** requires a machine that can run the tests. The trigger is stated
  now so the decision does not depend on remembering why it was made: a Windows
  environment with the ability to run privileged end-to-end tests.

## Consequences

- Nothing in the repository claims a capability that has not been run. This is the
  property the project is built to demonstrate.
- The abstraction is under real pressure from the fake backend, which is a stronger
  test of its shape than a hand-written Windows stub would be.
- A future port starts from a verified architecture and a written contract rather
  than from a guess.
- Rejected alternatives: **compile-only stubs** (compile success is not behaviour, and
  the stub inevitably encodes assumptions that the real API contradicts); **mingw
  cross-compilation in CI** (proves the build, proves nothing about semantics);
  **dropping the abstraction and adding it later** (guarantees that the core absorbs
  Linux assumptions, and removes the ability to test the core without privileges —
  SS-15 depends on this seam).
