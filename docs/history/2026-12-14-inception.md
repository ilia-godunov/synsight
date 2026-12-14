# Inception — how SynSight was specified (2026-12-14)

This is the record of the conversation that produced `SPEC.md`, kept because the
reasoning behind a requirement is not recoverable from the requirement. Quotations
are in the language they were originally spoken; everything else is in English.

## 1. Input documents

The project started from two documents supplied by the owner:

1. `synsight_architecture_review.md` v2.0 (428 lines) — scope, data model, platform
   mechanisms, internal architecture, privilege model, public API, licensing,
   NFR targets and a PoC plan.
2. `synsight_cli_proposal.md` (164 lines) — the diagnostic CLI: commands, flags,
   output formats, exit codes, manual test scenarios.

Both were treated as design input, not as specification. Several statements in them
turned out to be wrong rather than merely underspecified; those corrections are
tracked in `docs/adr/README.md` so that a later reader knows which document is
authoritative for which claim.

The owner's framing, translated from the Russian brief:

> Objective: a cross-platform C++20 static library `libsynsight` and a console utility
> `synsight-cli` for monitoring process network connections (a snapshot of the current
> state plus real-time notifications). Meta-goal: to exercise controlled agent-driven
> development on a systems task of moderate difficulty.

That meta-goal shaped the process more than the product did: every decision had to
leave a written trace, because the audience is partly the future reader of this
repository.

## 2. The questions that changed the design

Sixteen questions were put to the owner before any file was written. Most were
process questions; five changed the architecture.

**Snapshot and notification privilege split.** The snapshot uses `SOCK_DIAG` and
`/proc`, the stream uses eBPF. The owner asked whether eBPF is involved in
discovery at all. It is not, and making that explicit turned a side remark into
ADR-0010: the two scenarios must not share the privilege requirement, or the
graceful degradation promised in §6.2 of the source document disappears.

**"Without drivers" as a requirement.** The owner recalled that discovery was planned
"без драйверов". This is true of both paths, but for different reasons: the snapshot
touches no kernel-resident code beyond standard interfaces, and eBPF is not a driver —
it is loaded by the host process and requires no built or signed module. The
distinction is now stated in `SPEC.md` §2, because a reader will otherwise assume the
notification path needs one.

**Does notification require building against the target kernel?** No — with CO-RE and
BTF it does not. The answer is recorded as ADR-0013, together with the honest
boundary: a kernel without BTF is out of scope and is reported as `BtfNotAvailable`.
The owner's question also exposed that the source document described tracepoint fields
(`start_boottime`, `netns_cookie`, `cgroup_id`) which that tracepoint does not carry
on this kernel; they come from helpers inside the program.

**The clock.** The owner asked, reasonably, whether cross-platform reporting should
influence the choice. It does not change the internal scale — BOOTTIME is used
everywhere, with a wall-clock anchor derived at the edge — and the reasoning is in
ADR-0003. The same answer had to correct two source-document claims: `/proc/[pid]/stat`
`start_time` is in 10 ms ticks, not nanoseconds, and `bpf_ktime_get_ns` is MONOTONIC,
not BOOTTIME.

**`stop()` from a callback.** The owner asked whether a synchronous contract is
possible at all, and what a client should do that wants a real completion. The answer
is both: an asynchronous primitive, with a synchronous helper built on top and the
deadlock case excluded by returning `InvalidContext` (ADR-0004).

## 3. Decisions that were process, not product

- **Zero iteration before any code.** The owner asked for a preparation iteration —
  directory layout, `openspec init`, sub-agent declarations, `SPEC.md`, scripts —
  reviewed before implementation starts. This is the iteration that produced this
  repository state.
- **Windows by abstraction only.** The owner's reasoning, which the ADR preserves:
  end-to-end tests on Linux may reveal that the architecture itself must change, and
  a Windows backend written now would be rewritten afterwards.
- **NFR as protocol, not gate.** The owner asked for the details before accepting;
  the result is ADR-0006 — functional invariants gate the PoC, and the six numbers are
  a baseline whose targets are set after the first measurement.
- **ADRs as a first-class artifact.** The owner asked for the motivation of accepted
  decisions to be captured "in the form of an ADR" rather than left in the chat.
  ADR-0001 exists because of that question.
- **Two implementer lanes.** Initially the coder was to run on the strong lane. The
  owner proposed moving it to the cheap lane and giving critical parts to the
  architect. Both extremes were rejected, and the compromise — lane chosen by the
  paths in the task file, `bpf/` and `src/linux/` and `src/core/` on the strong lane —
  is recorded in `AGENTS.md`.

## 4. Environment facts established during inception

Measured, not assumed:

- Ubuntu 24.04.5, kernel 6.8.0-155, BTF present (6.1 MB), `CONFIG_DEBUG_INFO_BTF=y`.
- BPF program types `tracepoint`, `kprobe`, `tracing` available; helpers
  `bpf_ktime_get_boot_ns`, `bpf_get_current_task_btf`, `bpf_get_current_cgroup_id`
  available; kernel not in lockdown; AppArmor `unconfined`.
- `unprivileged_bpf_disabled = 2`, `perf_event_paranoid = 4` — no unprivileged BPF
  path exists, so capabilities are mandatory for the stream (ADR-0005).
- `CLK_TCK = 100` (hence the 10 ms normalisation in ADR-0003).
- Toolchain absent at inception: cmake, ninja, clang, libbpf-dev, libelf-dev,
  zlib1g-dev, libcap-dev, pkg-config. Present: gcc 13.3, bpftool 7.4.0, openspec
  1.12.0, Claude Code 2.1.322 on the DeepSeek endpoint.

## 5. What was deliberately not decided

- Target values for the six NFR metrics — open by design (SS-17).
- Container network namespace collection — excluded from the PoC, fields reserved in
  the data model.
- Any Windows behaviour.
- The shape of the first OpenSpec change — that is the next review, separate from this
  iteration by the owner's explicit request.
