# Session handoff — 2026-12-14 (state at 11:30 UTC)

Written because the orchestrator model was switched from Flash to Pro and a new
session was started. This file is the state that the new session must not lose.
Read it first, then `AGENTS.md`, then `docs/history/2026-12-14-zero-iteration-notes.md`.

## Where the project stands

Repository: `/home/dev/workspace/synsight`, branch `main`, remote
`git@github.com:ilia-godunov/synsight.git`, clean tree, HEAD `53fc88d`.

Commits:
- `a1b1725` — SPEC.md, 13 ADRs + index, inception record, economics forecast
- `ab0cb2f` — agent settings and limits (docs/agents/)
- `bb59aae` — zero-iteration scaffold (CMake, scripts, .claude/agents, openspec init)
- `c88e5c0` — architect owns ADRs; six-role table with lanes
- `53fc88d` — pre-push secret check

Zero iteration is COMPLETE and awaiting the owner's review. The next planned step,
approved in principle but not started: open the OpenSpec change `poc-v1`
(proposal → capability specs for snapshot, tcp-events, udp-flows, process-attribution,
address-classification, core-engine, cli → design → tasks), then its review by the
owner before implementation.

## In flight at handoff

- RESOLVED after the handoff was written: the skill-vendoring run hit its turn cap
  with 10 permission denials but landed SKILL.md, PROVENANCE.md, the symlink and
  .clang-tidy; the orchestrator removed a stray `.probe`, added the AGENTS.md section
  and the NOTICE paragraph, installed clang-tidy 18, ran verify.sh (green) and
  committed `93f47cf`. Nothing is in flight now.
- (historical) `claude -p` run `proc_0d60865af856` (background, started 11:25 UTC) — vendoring the
  C++ coding-standards skill. Brief: `/home/dev/.hermes/cache/scratch/cpp-skill-brief-v2.txt`,
  result to `/home/dev/.hermes/cache/scratch/cpp-skill.json`. On success it creates
  `.claude/skills/cpp-coding-standards/SKILL.md` (byte-identical copy of
  `/home/dev/.hermes/cache/scratch/ecc-cpp-coding-standards.md`, sha256 70919980c635f66d…),
  `PROVENANCE.md`, a symlink `.hermes/skills/cpp-coding-standards`, `.clang-tidy`,
  a "C++ style" section in AGENTS.md (may be blocked by the guard), a paragraph in
  NOTICE. Verify the diff, then commit.
- After it lands: an `architect` run for ADR-0014 (C++ coding standard vendoring:
  source MIT, what it governs, the overrides — naming PascalCase/snake_case,
  ErrorCode at the boundary instead of exceptions, .hpp + #pragma once, bpf/ is C).
  ADR-0014 is the next free number — NOT 0020 (early slip).

## Task list (Hermes todo)

- `zero-iter` — completed (scaffold committed, awaiting owner review).
- `ci-workflow` — deferred: GitHub Actions CI (build + ctest + openspec validate)
  when convenient; remote now exists, so it can be done any time.
- `fuzzing` — deferred by owner ("пока запиши только в todo"): SYNSIGHT_FUZZ CMake
  option (-fsanitize=fuzzer,address), fuzz-smoke target, four fuzzers (CIDR
  classifier, /proc parsers incl. comm with parens/spaces, JSONL serializer,
  ring-buffer decoder), smoke only in verify.sh; open question: sanitizer build
  config now or with the first parser.

## Decisions locked today (do not re-litigate)

See docs/history/2026-12-14-zero-iteration-notes.md for the full list (15 items) and
docs/adr/ for reasoning. The ones that surfaced after that file was written:
- architect owns ADRs (has Edit/Write scoped to docs/adr/ and design.md); reviewer
  stays read-only; ADRs are immutable — successor + "superseded by", never rewrite.
- secrets: pre-push hook installed (core.hooksPath=.githooks), allowlist narrowed to
  the scanner and its self-test only.
- C++ style: vendor the MIT `cpp-coding-standards` skill (affaan-m/ECC, commit
  4ad5756); overrides in PROVENANCE.md.
- owner approved the poc-v1 change contents in principle (see "Where the project stands").

## Facts about the environment worth keeping

- Orchestrator session was on deepseek-flash; Hermes default remains
  deepseek-v4-pro in ~/.hermes/config.yaml (cron and subagents follow the config).
- A failed cron run on 2026-12-14 hit HTTP 400 "content[].thinking ... must be passed
  back" at ~62k context; long single-run sessions are risky, keep runs short. Details
  in docs/agents/learned-limits.md.
- One-shot cron jobs cannot be resumed after their time passes; recreate.
- File capabilities are lost on relink; apply-caps.sh after every build.
- sudo needs a password; unattended runs use the privileged docker nsenter helper.

## Open questions for the owner

1. Owner review of the zero iteration (nothing blocked on it, but it was promised).
2. Approve launching the poc-v1 change (proposal + specs + design + tasks).
3. Fuzzing: ADR now or with the first parser.
