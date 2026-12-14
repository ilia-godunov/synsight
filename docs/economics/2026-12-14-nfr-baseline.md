# NFR baseline — SynSight PoC

Measured by `synsight-bench measure` on `Linux 6.8.0-155-generic x86_64`; the full
measurement protocol (start/stop instants, filters, generator, host state,
sample size) is in [`2026-12-14-nfr-baseline-protocol.json`](2026-12-14-nfr-baseline-protocol.json).

Load: 3000 outbound TCP connects + 1000 UDP datagrams over 10 s (sustained window), then a 2 s unpaced burst. Attach: Ok. Metric windows span the load plus the delivery drain; the exact
start/stop instant of each metric window is in the protocol.

| Metric | Value |
|---|---:|
| Sustained delivered events/s | 990.205 |
| Burst loss % | 82.1148 |
| Delivery latency (p50 / p95 / p99 / max) | 886281 / 2023756 / 23988631 / 55355973 ns |
| CPU, % of one core (sustained window) | 20.2818 |
| RSS (idle / max) | 5332 / 18432 KiB |
| Snapshot duration (min / median / max, 6 samples) | 19 / 28 / 38 ms |

Reconciliation (ADR-0006): generated 113245 == delivered 28465 + dropped 84777, residual 3 — the kernel LOST-record boundary tail under burst overflow
(perf_output_begin materialises a PERF_RECORD_LOST only on the next
successful write; the final dropped samples of the burst go unreported —
see src/linux/lost_counter.hpp).

No target values are asserted (SS-17): this round establishes the baseline and
the measurement protocol; targets become gates only after the first
measurement round (ADR-0006).
