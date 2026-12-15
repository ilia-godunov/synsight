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
| [`lessons-learned.md`](lessons-learned.md) | Process problems observed during the build, each with what it cost and where it stands. |

## The timeline

All dates 2026-12-14. Commits are the durable trace; this is the readable shape.

1. **Inception** — two input documents (`synsight_architecture_review.md`,
   `synsight_cli_proposal.md`), sixteen questions, the split between snapshot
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

## Where the live documents are

- **Decisions** → `docs/adr/` (with its own [`README.md`](../adr/README.md) index)
- **Process contract** → `AGENTS.md`, and the map in [`../process.md`](../process.md)
- **Agent settings and limits** → `docs/agents/settings.md`, `docs/agents/learned-limits.md`
- **Cost forecast and measured actuals** → `docs/economics/`
- **Specification** → `SPEC.md`, `openspec/specs/`, `openspec/changes/`
