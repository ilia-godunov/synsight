# History — how this project got here

This directory holds the record of how SynSight was set up and how it is run:
the inception conversation, the zero-iteration notes, session handoffs, and the
process lessons. It is a timeline with links, not a second specification — the
authoritative documents are `SPEC.md`, the openspec specs, and the ADRs.

## The files

| File | What it is |
| --- | --- |
| [`2026-12-14-inception.md`](2026-12-14-inception.md) | The conversation that produced `SPEC.md`: the questions, the corrected source-document claims, the process-vs-product decisions. |
| [`2026-12-14-zero-iteration-notes.md`](2026-12-14-zero-iteration-notes.md) | The zero-iteration scaffold: locked decisions, the ADR list, what was left uncommitted at the pause. |
| [`2026-12-14-session-handoff.md`](2026-12-14-session-handoff.md) | First handoff (model switch), with the task list and environment facts. |
| [`2026-12-14-session-handoff-2.md`](2026-12-14-session-handoff-2.md) | Second handoff (poc-v1 state at close: slices 1–4 done, 5 next). |
| [`2026-12-15-session-handoff.md`](2026-12-15-session-handoff.md) | Third handoff (poc-v1 done end-to-end; Windows backend planning). |
| [`2026-12-16-session-handoff.md`](2026-12-16-session-handoff.md) | Fourth handoff (windows-v1 closed; live verification of the Windows snapshot backend). |
| [`2026-12-17-session-handoff.md`](2026-12-17-session-handoff.md) | windows-v2 ready to build, implementer-flash experiment pending. |
| [`2026-12-17-session-handoff-2.md`](2026-12-17-session-handoff-2.md) | windows-v2 mid-4.3, TDH-plan rewrite pending. |
| [`2026-12-21-session-handoff.md`](2026-12-21-session-handoff.md) | windows-v2 closed, `v0.3.0` published, archive gate queued. |
| [`2026-12-21-session-handoff-2.md`](2026-12-21-session-handoff-2.md) | windows-v2 + spike archived, CI green. |
| [`2026-12-21-variant-b-rejected.md`](2026-12-21-variant-b-rejected.md) | Variant B rejected (owner decision) — the Windows stream stays on Variant A. |
| [`lessons-learned.md`](lessons-learned.md) | Process problems observed during the build, each with what it cost and where it stands. |

## The timeline

All dates 2026-12-14 through 2026-12-21. Commits are the durable trace; this is
the readable shape.

1. **Inception** — two input documents ([`synsight_architecture_review.md`](../source/synsight_architecture_review.md),
   [`synsight_cli_proposal.md`](../source/synsight_cli_proposal.md)), sixteen
   questions, the split between snapshot
   (unprivileged) and stream (eBPF), the clock and stop-contract decisions.
   Produced `SPEC.md` SS-1..SS-18, ADRs 0001–0013, the economics forecast
   (`a1b1725`).
2. **Zero iteration** — directory layout, `openspec init`, sub-agent
   declarations, `CMakeLists.txt`, `scripts/`, `.claude/agents/`; the
   six-role table with lanes; pre-push secret check (`bb59aae`..`53fc88d`).
3. **C++ standard vendoring** — the MIT `cpp-coding-standards` skill vendored
   with `PROVENANCE.md` overrides and root `.clang-tidy`; ADR-0014 (`93f47cf`,
   `35b67f4`).
4. **`poc-v1` change** — the first implementation change (`1766ae1`):
   - Slice 1: BPF pipeline, pinned `vmlinux.h`, API headers (`f3e25c0`)
   - Slice 2: core engine — tracker, queue, dispatcher, sync, UDP timer (`fbc99f5`)
   - Slice 3: Linux snapshot backend — `SOCK_DIAG` + `/proc` (`8db25af`)
   - Observability iteration: diagnostics sink + bounded ring, ADR-0015, SS-19 (`05d53a2`)
   - Slice 4: Linux stream backend — BPF programs, libbpf consumer, graded attach (`2f8c1e1`)
   - Slice 5: CLI — `check`/`snapshot`/`monitor`/`sync`, JSONL contract (`4d22717`)
   - Slice 6: ADR-0006 invariant suite, tagged e2e, bench + NFR baseline (`4dfd659`)
5. **Reviewer gate** — one read-only pass over the full diff: no spec/ADR/design
   violation; three accepted gaps; findings A1–A4 recorded. A2/A4 became
   ADR-0016 (`0b5a50e`); A3 was a comment fix (`eae7113`).
6. **Test fixes** — two timing-flakes in the invariant suite and a residual
   dispatcher race, fixed and proved under load (`c83e317`).
7. **Release gate** — install rules, version 0.1.0, `scripts/build-release.sh`;
   SS-16 link-wording fix and the GPL-2.0 licence text added (`04e979a`,
   `cbaf12e`).
8. **Archive and docs** — `poc-v1` archived (8 specs promoted to
   `openspec/specs/`, `f1c0135`); `docs/process.md` and `docs/history/README.md`
   written (`d4443e2`); `docs/building.md` (`59735c9`).
9. **`openspec` made optional** — a fresh clone builds and runs the CLI without
   it; `verify.sh` skips spec validation when absent (`008c014`).
10. **v0.1.0 release** — GitHub pre-release with `synsight-cli`, `libsynsight.a`
    and a tarball (`v0.1.0` tag); repo made public; README Install section.
11. **Post-archive fixes** — `check` distinguishes `unreadable` tracepoints from
    `absent` (`a284efb`); the vendored `cpp-coding-standards` skill removed
    (ADR-0017 supersedes ADR-0014 — it never actually loaded, audited from the
    transcripts) and `.clang-tidy` wired into `verify.sh` so the naming rules
    are enforced by the gate, not just described in prose.
12. **Releases v0.1.1 / v0.1.2** — pre-releases: the tracepoint-check fix and
    clang-tidy gate (v0.1.1), then `exe=` full path in human output (v0.1.2).
13. **Docs surface** — `docs/quickstart.md` (download + discovery + monitoring
    walkthrough), Hermes named in README, economics/history/process made
    clickable from the front page, the status badge → "initial testing passed".
14. **Economics reconciled** — `docs/economics/usage_forecast.md` +
    `usage_actuals.md` (renamed from dated names); actuals taken from the
    DeepSeek Platform portal ($18.52 across Dec 14–15), which superseded the
    ~8×-inflated local `modelUsage` estimate.
15. **GitHub Actions CI** (`.github/workflows/ci.yml`, `7469c58`) — push and
    pull_request to `main` run `scripts/verify.sh` on `ubuntu-24.04`: build +
    clang-tidy naming gate + bpf smoke + hermetic ctest + openspec. The
    capability-gated e2e suite is excluded by design (ADR-0005 — runners can't
    grant file capabilities). First run green in ~1m48s. No trigger
    duplication: `push` is scoped to `branches:[main]`, `pull_request` is the
    separate PR gate.
16. **Role-boundary guardrails** (`182712f`, `c7c3727`) — the 2026-12-15 retro
    locked two mechanisms after the owner repeatedly caught the orchestrator
    re-violating the role contract: the **pre-launch split** (orchestrator
    states run lead / roles-with-lanes / who commits / who pushes before a run
    spends tokens) and the **two-hands commit hook** (`.githooks/pre-commit`
    refuses a commit that mixes orchestrator artifacts with role-owned files;
    `openspec/changes/` is the role side so a checkpoint can stage code with
    its `tasks.md` ticks). Also: `AGENTS.md` now states the run lead makes the
    checkpoint commit, not the orchestrator; and the ignored `write()` in
    `bpf_stream.cpp` close is fixed.
17. **Windows support reopened — `windows-v1`** (`cf4d30e`, `d4d58fe`) — ADR-0012
    deferred all Windows code until a Windows environment could run privileged
    e2e; the owner's NAT-isolated machines met that trigger. ADR-0018 reopens
    Windows for the snapshot backend (IP Helper), ADR-0019 corrects the clock
    source (QueryInterruptTime, not QPC). The change is snapshot-first; the ETW
    stream is deferred to `windows-v2`, gated on an attribution spike.
18. **windows-v1 slices** — slice 1 IP Helper OWNER_PID table decoders
    (`75e3614`); slices 2+3 the Windows snapshot backend + clock platform split
    + MSVC build + Windows CI (`db104ab`); slice 4 the CLI (check/snapshot on
    Windows, monitor/sync refuse exit 3, CI smoke, docs) (`d0080fe`). En route:
    the MSVC toolchain (`msvc-dev-cmd` + Ninja), include-order and
    `mincore.lib` link fixes (`a3b2476`, `9b5da18`, `1370f11`), and the
    smoke-step YAML colon + `$LASTEXITCODE` fixes (`4dcf209`, `c66d044`).
19. **Live verification (task 4.3)** — the human-bridge step: the owner ran
    `check`/`snapshot` at both elevation levels on real Windows machines.
    Found and fixed a real defect (`6106a4f`: `image_path()` assumed a
    NULL-sizing contract `QueryFullProcessImageNameW` does not have). The live
    output then falsified the "unelevated = own-process subset" prediction the
    docs carried (`87033c7`).
20. **Behaviour-truth reconciliation** — ADR-0020 (`3cab443`) supersedes
    ADR-0018's privilege-model wording: the OWNER_PID tables return the full
    set at both elevation levels, the difference is attribution only. The delta
    snapshot spec + proposal corrected (`bca36eb`), the stale
    `docs/building.md` §7 + `src/windows10/` comments aligned (`cc6ba56`), and
    tasks 2.1–2.3 ticked with the slice-3/live-4.3 evidence.
21. **Dual-stack settled** (`1d21d2b`) — a dedicated live test (dual-mode
    listener on `[::]` + IPv4 client) showed the established connection appears
    in its native family only and the `0.0.0.0`/`::` listen pair is legitimate:
    no cross-table dedup rule needed, the code stayed as it was.
22. **Release v0.2.0** (`6c61390`, `51667bc`) — Windows pre-release with
    `synsight-cli.exe` + `synsight.lib` built under MSVC Release; the Windows CI
    job gained a Release configure/build and uploads both artifacts. Tag
    `v0.2.0` published; Linux release unchanged (v0.1.2 remains the Linux
    binary).
23. **windows-v1 archive** (`87b6c31`, `19f3613`, `dd6fd35`) — the reviewer
    gate passed (four doc-level findings, none blocking; dispositioned in
    `lessons-learned.md`); the `§6.2` cross-reference fixed to `§7`; the change
    archived with the snapshot (+2) and cli (+1) Windows requirements promoted
    to `openspec/specs/`. Two stale decision-number comments fixed post-archive
    (`1918b96`).
24. **windows-attribution-spike** (`68735b8`) — the gate for `windows-v2`,
    formalised as a research change (`skip_specs`): four live ETW experiments
    (privilege floor, payload-PID, temporal join, snapshot/ETW convergence) with
    the owner's PoC review preserved verbatim as `reference/etw-poc-review.md`.
    Elevated execution accepted as the stream posture (owner, 2026-12-16).
25. **Source documents preserved** (`072d34e`) — the two input documents that
    started the project (`synsight_architecture_review.md` v2.0,
    `synsight_cli_proposal.md`) were recovered from the session history and
    committed verbatim under `docs/source/` as frozen design input, closing the
    "customer document lived only in the cache" gap.
26. **Attribution spike experiments → GO** (`d70bf10`..`3d6770e`) — four live
    ETW experiments on Win10 22H2: privilege floor (unelevated fails, minimum
    is Administrator), payload PID present and correct, PID on every lifecycle
    phase, temporal join (100% Start+Stop pairs, no loss, `ProcessSequenceNumber`
    found), and bit-identical `(PID, CreateTime)` snapshot/ETW convergence. The
    findings record returned outcome 1 — **windows-v2 GO**.
27. **Implementer lane experiment** (`3904dd2`, `1750723`) — implementer moved
    pro→flash as a pending owner experiment.
28. **windows-v2 opened** (`02d9e9f`, `6025837`) — proposal, delta specs and
    `design.md` for the ETW event-stream backend; five-slice `tasks.md`.
29. **windows-v2 slices 1–3** (`127b91c`, `17f4872`, `ca602f2`) — ETW payload
    decoders + QPC clock conversion; connection state machine + process cache +
    attribution (the close-never-dropped fallback became normative in
    `tcp-events`); ETW consumer + backend stream + housekeeping. MSVC
    `SystemProcessInformation` seed fix (`1748d11`).
30. **slice 4 phase 1** (`372ca6b`, `80358f2`) — un-refuse `monitor`/`sync` on
    Windows, docs; the `runas` best-effort smoke warns-and-skips instead of
    throwing.
31. **TDH-plan rewrite — Decisions 3/4** (`5b6f06f`..`eb69fb8`) — the
    live-captured opcode map, the Kernel-Network reference manifest and the TDH
    schema dump falsified the fixed-offset decoders: `ProcessSequenceNumber` is
    version-dependent (key falls back to `(PID, CreateTime)`) and `ImageName` is
    typed per event. Decoders rebuilt on TDH plans. `implementer-lite` removed
    (`fd0ad1a`); `Reconnect` (16) pinned as a real SYN-retransmit, not loopback.
32. **Variant A — Decision 2 rewritten** (`6932153`, `6a5d962`) — the stream is
    established-outbound: `12/28`→Established, `13/29`→Close, attempt tier
    removed. Owner-confirmed via live re-verify plus socket-outlives-process
    evidence; 4.3/4.4 ticked (`a9d08e8`, `8b5156e`, `3d7ca95`).
33. **Release v0.3.0** (`d92f2d9`, `bf413b3`) — version bump, Windows stream
    live-verified, pre-release published.
34. **Decision 6 containment measurement** (`b0f047e`) — live-bridge run on the
    owner's Win10 22H2: 400/400 events attributed, 100% containment-join, zero
    false attribution; the provisional `W = 15 s` retained.
35. **Archive gate + archival ×2** (`eb6c9fa`, `6fe6569`, `b4c930c`, `34afe0c`) —
    reviewer findings dispositioned; SS-14 no longer Linux-only; windows-v2
    archived (cli + tcp-events requirements promoted to `openspec/specs/`) and
    the spike archived (`skip_specs`, 5 unticked tasks as the honest signal).
36. **Post-archive CI fix + handoff** (`6be25fa`, `51ab46e`, `7d1ebc3`) — the
    secrets allowlist matches `reference/` by path component (archiving had moved
    the manifest); the attempt phase qualified Linux-only in `tcp-events`.
37. **Variant B rejected** (`2251e3c`) — owner decision: disproportionate work
    for an unclear benefit. The Windows stream stays on Variant A; the attempt
    phase remains Linux-only.

## Where the live documents are

- **Decisions** → `docs/adr/` (with its own [`README.md`](../adr/README.md) index)
- **Process contract** → `AGENTS.md`, and the map in [`../process.md`](../process.md)
- **Agent settings and limits** → `docs/agents/settings.md`, `docs/agents/learned-limits.md`
- **Cost forecast and measured actuals** → `docs/economics/`
- **Specification** → `SPEC.md`, `openspec/specs/`, `openspec/changes/`
