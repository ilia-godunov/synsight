# ADR-0007 — Linux is the implementation target; Windows is an abstraction

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0010 (Windows backend deferred), `SPEC.md` SS-14

## Context

The source documents describe a cross-platform library for Windows 10/11 and Linux
equally. The project has one host, and it runs Ubuntu 24.04.

Windows support cannot be verified here: no Windows machine is available to the
project (the owner's work laptop is under a corporate policy that already blocked a
related authentication setup), and no Windows CI is planned while the repository is
local. Writing a Windows backend that nobody can run produces exactly the failure
mode this project is meant to avoid: plausible-looking code with no evidence behind
it, accepted because it compiles.

There is a second, more interesting reason. The Linux implementation is where the
architecture will be tested for the first time, and end-to-end tests are expected to
change it — the snapshot/stream merge, the netns identity, the UDP flow model. Any
Windows backend written before those lessons arrive would be rewritten afterwards.
The sequence is forced, not preferred: learn on Linux, then port.

## Decision

- **Linux is the only implementation target in v1.0 and in the PoC.** No `_WIN32`
  branches, no MSVC or mingw toolchain in CMake, no Windows CI, no `#ifdef`-guarded
  stub that pretends to be a backend.
- **The platform-independent core is written, from the start, against an abstract
  `PlatformBackend`**: snapshot enumeration, event source lifecycle, process metadata
  lookup. The core has no `#include` that names a platform.
- **The abstraction is justified by a second, immediate consumer: the test double.**
  A fake backend lets the tracker, classifier, queue and synchronisation logic be
  tested without privileges and without a kernel. This is what makes SS-15 testable
  at all, and it is why the seam is not speculative generality.
- **The Windows path is kept honest in documents, not in code**: the data model,
  privilege matrix and capability differences are recorded in the specs and ADRs, so
  a future backend has a contract to implement.

## Consequences

- Every line of code in the repository is runnable on the target host. Nothing is
  "supported" on the strength of compiling.
- The seam is real: if the abstraction is wrong, the fake backend exposes it within
  the first iteration rather than after a port.
- The cost is a self-imposed constraint on the core: no platform types, no
  convenience `#include`, values normalised at the boundary. The compiler enforces it
  for headers; review enforces it for the rest.
- Rejected alternatives: **a Windows backend written blind** (unverifiable, and
  almost certainly rewritten after the Linux PoC); **no abstraction at all, Linux
  types throughout** (fastest to the first snapshot, but guarantees a rewrite and
  removes the ability to test the core without privileges); **cross-compiling to
  Windows in CI** (proves it builds, proves nothing about whether it works — the
  exact confusion the project is trying to avoid).
