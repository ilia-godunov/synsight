# ADR-0006 — NFRs are a measurement protocol, not acceptance gates

- **Status:** superseded by 0016
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0003 (clock model), `SPEC.md` SS-17

## Context

§9.1 of the architecture document lists six targets: 10 000 events/s sustained
without loss, 50 000/s bursts with under 1 % loss, p95 < 15 ms and p99 < 50 ms
delivery latency, under 1.5 % of one core at 1 000 events/s, RSS under 32 MB, and a
snapshot under 80 ms.

They were produced on paper, before any code existed. Three facts make them unsafe as
gates:

1. **The measurement host is a shared VPS.** The Hermes gateway, its SQLite state and
   this build all run on the same virtual CPUs and the same virtual disk. A latency
   or CPU number measured here partly measures the neighbour, and a target that
   fails for environmental reasons teaches the team to ignore red builds — the
   single most expensive habit to lose.
2. **The numbers have no measurement definition.** "Latency" from what instant to
   what instant? "Events/s" filtered by what? Without a definition each measurement
   invents its own, and then two green runs are not comparable.
3. **A gate set before the first measurement becomes the specification of the
   implementation rather than of the requirement.** The team optimises to the number
   instead of to the behaviour, and the number was a guess.

Setting no number at all is equally wrong: without a protocol, "it feels fine" is the
only acceptance criterion, and regressions go unnoticed.

## Decision

- **Functional invariants are the acceptance gates for the PoC:**
  - no unbounded growth of RSS under sustained load;
  - loss counters (`dropped_os_buffer`, `dropped_internal_queue`) are monotonic and
    accurate — a dropped event is always counted, and no event is counted twice;
  - `take_snapshot()` always terminates and always yields a coherent record set;
  - no duplicate and no missed transitions across initial synchronisation;
  - the load generator's own record count reconciles with delivered + dropped.
  These are properties, not numbers: they hold or they do not, independent of the
  host's mood.
- **The six metrics are measured and recorded as a baseline**, with the measurement
  protocol written down at the same time: the instant each metric starts and stops,
  the filters in force, the load generator used, the host state (was the gateway
  running), and the sample size. A baseline without its protocol is not a baseline.
- **Target values are set after the first measurement round**, from the measured
  baseline plus a stated margin, and then become gates for later changes.
- **Measurement artefacts are committed**, not left in a temporary directory: the
  raw generator output and the summarising report live under `docs/economics/` (or a
  sibling `docs/measurements/` path) so a later reader can recompute a conclusion.

## Consequences

- The PoC can be accepted on properties that actually matter, without pretending to
  know the throughput of hardware that has not been measured.
- One extra round trip: measure, agree numbers, then gate. Cheaper than discovering
  after implementation that the gate was wrong.
- The baseline is honest about its environment, so a later reader can tell whether a
  regression is in the code or in the host.
- Rejected alternatives: **adopting the six numbers as gates immediately** (arbitrary
  numbers, unmet for environmental reasons, producing red builds nobody trusts);
  **no NFR work at all in the PoC** (the architecture's riskiest claim — that eBPF
  keeps up — would go untested, and the whole point of the PoC is to test it);
  **a dedicated benchmark host** (correct eventually, out of scope for a PoC that
  runs on one VPS).
