# Proposal: Windows attribution spike — prove ETW can attribute connections to processes before any stream code

## Why

ADR-0018 gates the Windows event stream (`windows-v2`) on an attribution spike
before any stream code is written: the stream path is ETW (`Kernel-Network` /
`Kernel-Process`), and unlike the snapshot — where IP Helper puts the owning
PID in every table row — it is not known whether ETW network events carry a
process identity that satisfies the `process-attribution` spec (survives PID
reuse and process exit, carries path + short name, agrees with the snapshot).
This change is that spike: a research-only, no-code pass that confirms or
refutes the mechanism on live Windows hosts, so the decision to build
`windows-v2` rests on evidence rather than assumption.

## What Changes

- **A research change, not a product change.** No `src/`, `include/`, or
  public-API edits; no spec changes (`skip_specs: true`).
- **Four live ETW experiments** on Windows 10 and Windows 11, run via the human
  bridge (orchestrator gives commands, owner pastes output) — the same pattern
  as windows-v1 task 4.3 and the dual-stack check. The experiments are specified
  in `reference/etw-poc-review.md` (owner-authored) and enumerated as tasks.
- **At most a throwaway diagnostic ETW consumer** (~150–200 lines) to capture
  the events during the experiments. It is PoC tooling, not product code, and is
  not merged into the library.
- **A findings record** — the per-experiment results and the decision-matrix
  outcome (`reference/etw-poc-review.md` §6), which becomes the input to the
  `windows-v2` proposal or the scope decision returned to the owner.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None — this change produces no requirement changes. It is a research gate whose
only output is a findings record.

## Impact

- Code: none. APIs: none. Dependencies: none.
- New `openspec/changes/windows-attribution-spike/` (proposal, design, tasks,
  reference, findings).
- The spike's conclusion determines whether `windows-v2` (the ETW stream
  backend) proceeds, is re-scoped, or is stopped.

## Decisions

- **Elevated execution is acceptable for the stream (owner, 2026-12-16).**
  Running the CLI under Administrator is accepted; no unprivileged-client +
  privileged-service split is required for a first Windows stream. This is
  consistent with the existing privilege model — the Linux stream already
  requires privileges (SPEC §7); the library remains a passive consumer of the
  ambient token and never self-elevates (ADR-0018/0020). The reference doc's
  "client + LocalSystem service" alternative is therefore **not** a required
  architecture for `windows-v2` v1.

## Open Questions

- **Acceptance thresholds.** The reference doc's Pass criteria (`>= 99%` owner
  PID in experiment 2, `>= 99.5%` temporal join in experiment 3) are proposed
  placeholders, not owner-confirmed values (the project's NFR targets are open
  by design — SS-17, SPEC §8). They are recorded as-is for the experiments and
  confirmed at the findings review.
