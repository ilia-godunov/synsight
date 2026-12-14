# ADR-0005 — Privileges via file capabilities applied by a script

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0007 (Linux first), `docs/history/2026-12-14-zero-iteration-notes.md`

## Context

Monitoring needs `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH` and
`CAP_SYS_PTRACE` (the last two for reading other processes' `/proc` entries). On the
target host these are not available by other means: `unprivileged_bpf_disabled = 2`
and `perf_event_paranoid = 4`, so there is no unprivileged path at all, and the
`dev` user has an empty effective capability set.

The work is done by unattended agent runs. A password prompt is not an answer for
them: `sudo` on this host requires a password, and a run that blocks on one either
hangs or fails after exercising a full implementation pass. The host also doubles as
the Hermes gateway, so it is a live system: a wide privilege grant there is a real
security cost, not a theoretical one.

Two things must be avoided: a permanently elevated account (a `NOPASSWD` rule broad
enough to be useful is broader than this project needs), and capabilities on
installed, on-`PATH` binaries (a `CAP_SYS_PTRACE` binary reachable by any user is a
local privilege-escalation primitive).

## Decision

- **File capabilities on build-tree binaries only.** `scripts/apply-caps.sh <build-dir>`
  applies the capability set to `synsight-cli`, to the capability-gated e2e test
  binaries (the `synsight_add_privileged_e2e_test` registrations), and to the
  benchmark binary inside the build directory. The unprivileged snapshot e2e
  (`test_snapshot_e2e`) is explicitly not granted capabilities (ADR-0010): its SS-2
  assertion needs the `/proc` walk to be denied for an undumpable child. Nothing
  installed system-wide is ever touched. *(Scope wording corrected 2026-12-14,
  post-slice-4 — the original text said "the e2e test binaries" without
  distinguishing privileged from unprivileged ones, which made the blanket grant
  look compliant until commit `b51a506`.)*
- **Applied through the privileged container helper**, not `sudo`: an existing
  `docker run --rm --privileged --pid=host --net=host -v /:/host … nsenter` invocation
  that enters the host namespace without a password. It is the mechanism already
  proven on this host.
- **Re-applied on each build.** File capabilities live in extended attributes and are
  dropped when the file is rewritten. The build script ("`cmake --build` followed by
  `scripts/apply-caps.sh`") therefore re-applies them every time; a missing step shows
  up immediately as `PermissionDenied` in an e2e test rather than as a silent bypass.
- **Tests that need capabilities are tagged and excluded by default.** `ctest` with no
  arguments runs only the hermetic suite, so the normal developer and CI path needs no
  privileges at all.

## Consequences

- The normal path stays unprivileged; only the specific binaries that need kernel
  access get capabilities, for as long as they exist in the build tree.
- An agent run can install dependencies and run the full suite without a human at the
  keyboard. This is the difference between an iteration completing and an iteration
  stalling halfway.
- Anyone who copies a built binary out of the build tree loses its capabilities — by
  design. The script is the only supported way to grant them, and it names the paths
  it touches.
- Rejected alternatives: **`NOPASSWD` in sudoers for `setcap`** (permanent
  system-level widening for a project-local need, and it makes `setcap` universally
  callable); **running everything as root** (the test suite would then pass in an
  environment nobody ships, hiding privilege bugs rather than finding them); **a
  privileged broker service** (correct for production, far too much machinery for a
  PoC, and it hides the privilege boundary the library itself must document).
