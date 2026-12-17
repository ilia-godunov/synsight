# How the agents are configured, and what limits apply

Everything here was read from the live configuration on 2026-12-14, not from memory.
Values change; when they do, correct this file in the same change that changes them,
because a stale settings document is worse than none — it teaches the wrong model of
how the project runs.

The purpose of this record is educational: it explains which knobs exist, what they
are set to, and why, so a reader can reproduce the setup or predict how a run will
behave.

## 1. Model lanes

Claude Code is pointed at a non-Anthropic endpoint; the model ids in its settings are
DeepSeek names, and the Claude Code "tier" names are remapped onto them.

From `~/.claude/settings.json`:

| Setting | Value | Effect |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL` | `https://api.deepseek.com/anthropic` | Anthropic-format endpoint |
| `ANTHROPIC_MODEL` | `deepseek-v4-pro` | default model for a session |
| `ANTHROPIC_DEFAULT_OPUS_MODEL` | `deepseek-v4-pro` | `model: opus` in an agent file resolves here |
| `ANTHROPIC_DEFAULT_SONNET_MODEL` | `deepseek-v4-pro` | as above for `sonnet` |
| `ANTHROPIC_DEFAULT_HAIKU_MODEL` | `deepseek-flash` | `model: haiku` resolves here |
| `CLAUDE_CODE_SUBAGENT_MODEL` | `deepseek-flash` | default for sub-agents that do not specify a model |

The consequence for this repository: an agent file says `model: opus` or
`model: haiku`, never a provider model id. The mapping lives in one place, so the
lanes can be re-pointed without touching `.claude/agents/`.

Hermes, the orchestrator, is separate: `model.default = deepseek-v4-pro`,
`provider = deepseek`, `base_url = https://api.deepseek.com/anthropic`.

## 2. Context and effort limits

| Setting | Value | Why it matters |
| --- | --- | --- |
| `CLAUDE_CODE_MAX_CONTEXT_TOKENS` | `1000000` | the model advertises a 1M window; the client is told to use it |
| `CLAUDE_CODE_AUTO_COMPACT_WINDOW` | `786432` | compaction starts below the full window (≈75 %), leaving headroom for the compaction call itself |
| `CLAUDE_CODE_EFFORT_LEVEL` | `max` | thinking budget per call; the largest lever on quality and cost |

Hermes side, from `~/.hermes/config.yaml`:

| Setting | Value | Effect |
| --- | --- | --- |
| `agent.max_turns` | `150` | hard ceiling on tool-loop turns in one Hermes session |
| `agent.reasoning_effort` | `medium` | default thinking effort |
| `agent.reasoning_overrides` | `deepseek-flash: high` | the cheap lane thinks harder, because it is cheap and needs the help |
| `compression.threshold` | `0.5` | compact at 50 % of context |
| `compression.target_ratio` | `0.2` | compact down to 20 % |
| `compression.protect_last_n` | `20` | most recent messages never compacted |
| `compression.protect_first_n` | `3` | the opening task statement survives |
| `delegation.max_iterations` | `250` | ceiling for a sub-agent's own loop |

The `protect_first_n` / `protect_last_n` pair is the part worth understanding: the
first messages hold the assignment, the last hold the live state, and compaction
rewrites everything between them.

## 3. Retry and loop guardrails

From `tool_loop_guardrails` in the Hermes config:

| Guard | Warns after | Hard-stops after |
| --- | --- | --- |
| exact same failure | 2 | 5 |
| same tool failing | 3 | 8 |
| no progress on an idempotent action | 2 | 5 |

`warnings_enabled: true`, `hard_stop_enabled: false`,
`non_interactive_hard_stop_enabled: true`. Read together: an interactive session gets
warnings and is allowed to keep going (a human is watching); an unattended run —
a cron job or a delegated agent — is stopped, because nobody is there to notice a
loop.

## 4. Scheduled jobs

Cron jobs run on the main agent model unless a job pins one; `pinned` is only used
when the owner asks for it, because a pinned job silently stops following a model
change made later.

| Setting | This project's practice |
| --- | --- |
| model | unset on all jobs — follows `model.default` |
| schedule | one-shot offsets (`in 28m`) for off-peak resumes, not wall-clock guesses |
| deliver | `origin` — the chat where the job was created |
| workdir | the repository, so the job's file tools are anchored there |
| prompt | fully self-contained: a cron run has no conversation history |

A one-shot job whose scheduled time has passed cannot be resumed; it is recreated.
That is why the resume notes on disk matter more than the job does — the job is a
trigger, the file is the state.

## 5. Privileges and environment limits

Measured on this host, relevant to every run:

| Fact | Value | Consequence |
| --- | --- | --- |
| `unprivileged_bpf_disabled` | `2` | no unprivileged eBPF, ever |
| `perf_event_paranoid` | `4` | no unprivileged perf events |
| kernel lockdown | `[none]` | BPF not blocked by policy |
| AppArmor profile of the shell | `unconfined` | no LSM interference with tracing |
| `CLK_TCK` | `100` | 10 ms process-start granularity (ADR-0003) |
| `dev` effective capabilities | none | `scripts/apply-caps.sh` is mandatory for e2e tests |
| sudo | password required | unattended runs use the privileged docker helper (ADR-0005) |

## 6. Cost-control settings

| Lever | Where | Set to |
| --- | --- | --- |
| peak / off-peak pricing | provider | heavy runs scheduled off-peak (2× cheaper) |
| implementer lane | `.claude/agents/implementer.md` | flash (owner experiment 2026-12-17; owns all role-side code + glue since the `implementer-lite` role was removed 2026-12-17) |
| sub-agent default | `CLAUDE_CODE_SUBAGENT_MODEL` | flash |
| review depth | reviewer agent | pro, read-only, one pass per change |

The reasoning behind the lane split, including the alternatives that were rejected, is
in `AGENTS.md` and in the zero-iteration notes.

## 7. What is deliberately unconstrained

- **No `--max-budget-usd` or `--max-turns` on Claude Code runs.** A budget cap that
  trips mid-refactor leaves a half-applied change, which costs more to recover than
  the cap saves. The control is the size of the task and the review gate, not a
  cutoff. Reconsider if a run ever overshoots the forecast by an order of magnitude.
- **No per-turn approval prompts in unattended runs** — an approval requirement in a
  cron job turns into a stall, not a safety check. Safety lives in the tool guard
  (destructive-command refusal) and in the fact that jobs only write inside the
  repository.
- **No automatic commits from delegated runs.** The run reports; the orchestrator
  reads the diff and commits. The one exception is an OpenSpec task-file run, where
  the run lead ticks tasks and makes checkpoint commits with evidence.
