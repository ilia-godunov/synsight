# ADR-0016 — Kernel-boundary loss: counted when reported, reconciled when not

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0006 (loss invariant), ADR-0004 (stop contract),
  `openspec/changes/poc-v1/specs/core-engine/spec.md` (Backpressure
  visibility), `openspec/changes/poc-v1/design.md` (Decisions 3 and 11)

## Context

ADR-0006's acceptance gates include the loss invariant: "loss counters
(`dropped_os_buffer`, `dropped_internal_queue`) are monotonic and accurate —
a dropped event is always counted, and no event is counted twice." The
poc-v1 reviewer gate found the first half not literally true at the kernel
boundary, and the bench measured it.

The mechanism. The kernel materialises a `PERF_RECORD_LOST` record only on
the next successful write to the perf ring. When a burst ends, its final
dropped samples have no next write, so no record is ever produced for them.
The 6.8 `perf_event_mmap_page` has no `lost` field (the BTF dump of the
pinned kernel shows `__reserved` bytes where later kernels grew it — see
`src/linux/lost_counter.hpp`), so there is no cumulative counter to subtract
a total from: the unreported tail is simply outside what any counter can
see.

The measurement (NFR baseline, committed under `docs/economics/`): generated
113245, delivered 28465, `dropped_os_buffer` 84777 → residual 3
(0.00265 %), `balanced: false`. The loss is not silent — the bench's
reconciliation invariant (ADR-0006 bullet 5: generated reconciles with
delivered + dropped) exposes the residual, the protocol JSON records
`residual_note`, and the bench exit code gates on explainability — but the
wording "a dropped event is always counted" overpromises.

The same review pass recorded a second boundary fact (its finding A4), the
user-space analogue of the tail: `BpfStreamSource::next()` drains `pending_`
and returns false once `closed_` is set, without a final
`perf_buffer__consume`, so events already written into the kernel ring at
stop are neither delivered nor counted. No clause is violated — the seam's
"closed and drained" predicate and ADR-0004's collector-exited predicate
hold — but a consumer that stops mid-drain loses those events exactly the
way the tail loses its final samples, and a reconciliation that ran to such
a stop would show them as the same kind of residual. The bench's own
reconcile step waits for delivery to drain before reporting, so the measured
residual of 3 is the LOST tail, not the stop-time drain.

## Decision

- ADR-0006's loss invariant is amended in its second bullet, and only there.
  The corrected invariant is: the counters (`dropped_os_buffer`,
  `dropped_internal_queue`) are monotonic and accurate — every dropped event
  the system observes (a `PERF_RECORD_LOST` delta at the kernel buffer, or a
  discard in the library queue) is counted exactly once, and no event is
  counted twice. A dropped event the kernel never reports — the final
  dropped samples of a burst, and only those — is not counted by a counter;
  it is exposed instead by the bench's reconciliation invariant as a
  residual (`balanced: false`), recorded in the protocol (`residual_note`),
  and the bench exit code gates on explainability. Loss is never silent.
- The stop-time kernel-ring drain is recorded with the tail: events written
  into the kernel ring at stop are neither delivered nor counted. The
  collector-exited predicate of ADR-0004 still holds, because the seam
  reports "closed and drained" after `pending_` empties — that predicate
  names the user-space queue, not the kernel ring. A residual traceable to
  the drain is the same machine-visible imbalance as the tail.
- Everything else in ADR-0006 stands unchanged: the baseline-not-gates
  decision, the other four invariants, the measurement protocol, and the
  committed artefacts. This record supersedes ADR-0006 for the loss
  invariant only; the ADR rule names no partial-status form, so ADR-0006's
  status line carries the standard pointer and this sentence is the scoping
  statement that keeps it honest.

## Consequences

- The invariant now states what the system can deliver: observed loss is
  counted exactly once, never twice; unobservable loss is exposed by
  reconciliation, never silent. The behaviour layer (`core-engine` spec,
  Backpressure visibility) and the implementation structure (`design.md`
  Decisions 3 and 11) carry the same corrected truth, each in its own layer
  (ADR-0011).
- ADR-0006's fifth invariant (reconciliation) is now load-bearing for the
  boundary tail, not only for the generator's correctness: `balanced: false`
  is the machine-visible signal that a residual exists, and an unexplained
  residual fails the bench.
- A consumer that stops mid-drain loses the events still in the kernel ring
  without counting them; no counter can report a drop the kernel never
  materialised. That is a recorded boundary fact, not a contract violation.
- Rejected alternatives: **editing ADR-0006's body** (forbidden — an ADR is
  never rewritten to mean something new; only its status line changes);
  **a successor that restates all of ADR-0006** (duplicates unchanged facts
  across two homes, ADR-0011); **recording the correction only in the README
  corrections table** (that table corrects non-ADR source documents; it
  would leave ADR-0006 wrong on disk in the decision layer); **wording the
  spec as though the tail were counted** (untrue on the 6.8 target, and no
  counter can see what the kernel never reports).
