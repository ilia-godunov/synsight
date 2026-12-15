# Economics forecast — SynSight PoC (2026-12-14)

A forecast of token spend and calendar time for the agreed scope, with every
assumption written down, so that later actuals can be compared against it rather than
against a memory of what we expected.

Prices are DeepSeek list prices as published on 2026-12-14, USD per 1M tokens,
**off-peak** (peak is exactly 2×; peak hours are Mon–Fri 01:00–04:00 and 06:00–10:00
UTC).

| Lane | input, cache miss | input, cache hit | output |
| --- | --- | --- | --- |
| `deepseek-flash` | 0.15 | 0.003 | 0.60 |
| `deepseek-v4-pro` | 0.66 | 0.022 | 1.98 |

## 1. Measured baseline

The forecast starts from measurements on this machine, not from intuition.

**Claude Code, project `longeared`, 2026-11-12 … 2026-11-20** (all transcripts in
`~/.claude/projects/-home-dev-workspace-longeared/`):

- 223 assistant API calls, all on the `deepseek-v4-pro` lane.
- 1,053,153 cache-miss input tokens, 6,503,680 cache-read input tokens,
  188,512 output tokens.
- Effective cache-hit share of input: **86 %** — the figure a long agent session
  converges to, because the system prompt and the conversation prefix are re-read on
  every call.

**Hermes session `20261214_085515_d51bccda`** (this project's inception conversation,
model `deepseek-flash`): four model rows in `session_model_usage`, total
**$0.065** — the cost of roughly ninety minutes of design discussion.

Two derived unit costs, used throughout this document:

- one implementation call: ~40 k input context at 95 % cache hit, ~1 k output →
  **$0.124** on pro, **$0.030** on flash at 30 calls per run;
- one review pass (15 calls, 50 k context): **$0.058**.

## 2. Assumptions

Marked as assumptions because none of them is measured for *this* project:

1. **Context per call.** 30–55 k tokens. Long C++/BPF files push it up; short
   mechanical edits keep it down. The baseline's 34 k average supports the low end.
2. **Cache-hit share.** 95 % on the pro lane (higher than the baseline's 86 %, because
   the baseline includes cold starts across nine days; a single scoped run has one
   cold start).
3. **Output per call.** 700–1,400 tokens. Implementation runs write code; review runs
   write findings.
4. **Number of runs per capability.** 1 run for trivial work, 2 for a normal
   implement-review cycle, 4 when a defect forces a redo.
5. **Two implementer lanes** (see `AGENTS.md`): roughly half of implementation calls
   land on the flash lane (build system, CLI plumbing, test scaffolding), which is
   about 6× cheaper per call at these mixes.
6. **Orchestration.** 10–26 Hermes sessions across the PoC, $0.05–0.12 each.
7. **No rate-limit stalls, no retries of failed runs.** A failed run that is repeated
   doubles its line.
8. **All heavy runs off-peak.** Peak doubles every number below.

## 3. Forecast

Six capability slices, in the agreed PoC order (build+check, snapshot, tcp-events,
udp-flows, initial-sync, cli). Container/namespace work, the seventh slice, is out of
the PoC and excluded.

| Scenario | Implementation | Orchestration | **Total** |
| --- | --- | --- | --- |
| Low — first attempt works, 1 run/capability, few reviews | $0.52 | $0.50 | **$1.02** |
| Expected — 2 runs/capability, 1 review each, some rework | $1.96 | $1.28 | **$3.24** |
| High — 4 runs/capability, 2 reviews each, heavy rework | $7.13 | $3.12 | **$10.25** |

Per capability in the expected scenario: build+check $0.17, snapshot $0.35,
tcp-events $0.35, udp-flows $0.35, initial-sync $0.38, cli $0.18.

The spread between low and high is **10×**, and it is driven almost entirely by the
number of runs, not by token prices. That is the useful conclusion: the lever is
"get it right per run", not "negotiate the rate".

## 4. Calendar time

Wall-clock per capability in the expected scenario: one implementation run 15–45 min,
one review pass 5–15 min, plus the owner's reading time at each control point. The six
slices therefore land at **1.5–3 days of elapsed time**, of which the model is working
for perhaps 4–6 hours. The rest is review, waiting for off-peak windows, and rework.

## 5. What this forecast is not

- It does not include the zero iteration (this one): approximately one Hermes session
  plus document writing, well under a dollar, and one failed cron run (~$0.06).
- It does not include the e2e measurement rounds; those are mostly machine time, but
  the analysis sessions that follow them are not free — budget one session per round.
- It does not include native-Claude pricing. If any part ever runs on first-party
  Anthropic models, the multiplier is large and dominated by cache-read price
  ($0.20/M for Sonnet-class versus $0.003/M here), so re-derive rather than scale.

## 6. How the forecast is reconciled

At the end of the PoC, actuals are pulled from two sources and compared per slice:

- **Hermes** — `session_model_usage` in `~/.hermes/state.db` (per-session, per-model
  tokens and `estimated_cost_usd`). Reliable per lane; it is the sum of the columns.
- **Claude Code** — the transcripts under `~/.claude/projects/<sanitized-cwd>/`,
  aggregating `message.usage` per call and splitting peak/off-peak by timestamp.
  These are **upper bounds**, because DeepSeek's Anthropic-format endpoint zeroes the
  cache fields in `usage`: pricing them at the miss rate overstates cost several-fold.
  The honest comparison uses the provider's usage export, where the cache-hit split is
  real.

The reconciliation report is written to this directory as
`usage_actuals.md`, with a table of forecast versus actual per slice and one
sentence per slice explaining the difference. A forecast that is never reconciled is
decoration.
