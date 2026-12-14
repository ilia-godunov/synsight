# ADR-0002 — Apache-2.0 for user space, GPL-2.0-only for BPF programs

- **Status:** accepted
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** `NOTICE`, `LICENSE`, ADR-0013 (CO-RE and BTF)

## Context

The project is a learning exercise and is intended to be published publicly, but it
must not create obligations for anyone who links the static library into their own
product. At the same time, part of it runs inside the Linux kernel.

Three constraints collide:

1. **Static linking.** `libsynsight.a` is linked into the consumer's binary. A
   copyleft licence on library code would force the consumer's whole binary under the
   same terms, which defeats the point of publishing a reusable library.
2. **Kernel licensing.** BPF programs that call GPL-only helpers must declare a GPL
   licence string in their `license` section, or the verifier refuses to load them.
   The project needs `bpf_get_current_task_btf` for an exact process start time,
   which is GPL-only on this kernel (verified: the helper is present and marked
   GPL-only by `bpftool feature probe`).
3. **Dependencies.** `libbpf` is dual-licensed LGPL-2.1 / BSD-2-Clause; `libelf` is
   LGPL-3.0. Static linking of `libelf` into a proprietary binary would drag in
   LGPL-3.0 relinking obligations.

There is also a patent question: a public runtime-introspection library touches
networking and kernel-interaction techniques, and a permissive licence without an
express patent grant leaves downstream users guessing.

## Decision

- **User space** (library, CLI, tests, benchmarks, build scripts) — **Apache-2.0**.
  Permissive, explicit patent grant, clear contribution terms, no obligations on
  static linkers.
- **BPF programs** under `bpf/` — **GPL-2.0-only**. They are compiled into a kernel
  object embedded in the library and are never linked into user-space code, so the
  static-linking question does not arise for them. `GPL-2.0-only` rather than
  `GPL-2.0-or-later` because a kernel-facing file should not silently relicense
  itself under a future GPL version.
- **`libelf` and `zlib` stay dynamic** system dependencies; `libbpf` is taken under
  BSD-2-Clause.
- Every source file carries an SPDX identifier: `Apache-2.0` by default,
  `GPL-2.0-only` inside `bpf/`. `AGENTS.md` states the rule so a generated file
  cannot arrive without one.

## Consequences

- A consumer can link `libsynsight.a` into a closed product. The BPF object embedded
  in it stays GPL-2.0-only, which is the normal and accepted arrangement for eBPF:
  the kernel's own licensing boundary is what forces it, not the project's choice.
- Shipping becomes slightly more complex: two licence files, two SPDX identifiers,
  and a `NOTICE` explaining the split. This is documented once and cited from the
  README, rather than rediscovered by each consumer.
- Rejected alternatives: **MIT** (simplest, but no patent grant and no explicit
  contribution terms — the wrong trade for a published systems library); **all
  Apache-2.0** (would require abandoning `bpf_get_current_task_btf` and recovering
  the process start time another way, weakening PID-reuse protection — see
  ADR-0003); **GPL-2.0 for everything** (kills library adoption and contradicts the
  goal of publishing a reusable component).
- If the owner later wants a single licence for simplicity, the cost is bounded and
  known: it is the exact process-start-time guarantee that must be given up.
