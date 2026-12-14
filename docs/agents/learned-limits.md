# Limits we have learned the hard way

`settings.md` records what the knobs are set to. This file records the limits that
are not written in any settings file — the ones that only show up when work goes on
long enough. Each entry is dated, has the evidence that produced it, and states the
workaround actually adopted. It is a log of lessons, not of intentions.

## 1. DeepSeek thinking mode rejects a rebuilt context (2026-12-14)

**Symptom.** A scheduled Hermes run failed on its 16th model call with
`HTTP 400: The content[].thinking in the thinking mode must be passed back to the API`.
It had been running 5.5 minutes; the previous 15 calls were fine.

**Cause.** In thinking mode the provider requires the assistant's `thinking` blocks to
be replayed with the history. The call right before the failure persisted a large tool
result to a spillover file and rebuilt the message list; in that rebuild a `thinking`
block did not survive. The error is classified as non-retryable, so the agent stopped.

**Evidence.** Context size at the failing call: 61,912 input tokens. The failure is
reproducible only at that size, not on short sessions.

**Consequence for planning.** Do not schedule a single self-contained run that is
expected to grow past roughly 50–60 k tokens of context. Split the work so each run
ends well below it, and let the repository carry state between runs.

**What we do instead.** Documents were written as a sequence of short steps rather than
one long pass; the next stage was scheduled as its own job, reading its state from
`docs/history/`.

## 2. File capabilities vanish on relink (2026-12-14)

**Symptom.** Not yet hit in this repository, but guaranteed by how the filesystem
works: `setcap` writes an extended attribute, and rewriting the binary drops it.

**Consequence.** Every build invalidates the capabilities of `synsight-cli` and the
e2e binaries. The rule is that the build script is followed by
`scripts/apply-caps.sh`; an e2e test failing with permission denied after a rebuild
means the script was skipped, not that the code is wrong.

## 3. Sudo is not available to unattended runs (2026-12-14)

**Symptom.** `sudo -n true` fails with "a password is required".

**Consequence.** Any instruction in a brief that says `sudo apt-get …` will stall or
fail inside a cron job. Dependency installation goes through the privileged docker
helper (ADR-0005), and a brief that prescribes `sudo` on this host is a defect in the
brief.

## 4. Destructive commands are refused outright in background runs (2026-12-14)

**Symptom.** Two tool calls in the failed run were refused: one flagged as "delete in
root path", one as "recursive delete". Both were attempts to clean a scratch directory
under `/tmp`.

**Cause.** Background runs have nobody to approve a risky command, so the guard
refuses rather than prompts.

**Consequence.** Recipes written for unattended runs must not contain `rm -rf` at all.
Use a fresh scratch directory per run, or `mktemp -d`, and leave the cleanup to the
system's own pruning.

## 5. A one-shot cron job cannot be resumed after its time passes (2026-12-14)

**Symptom.** `cron resume` on a failed one-shot whose scheduled instant was in the
past returns "will never fire"; `update` refuses the same, pointing at `resume`.

**Consequence.** A failed one-shot is recreated, not resumed. Which is why the state of
a paused iteration belongs on disk (`docs/history/…`) and not in the job definition —
the job is a trigger; the file is the state.

## 6. Hermes needs a window per tool-result size (unmeasured, watch)

Large tool results are persisted to spillover files and replaced by a reference. This
keeps context small, but it is also the operation that preceded failure #1 above.
Until this is better understood, a run that produces many large results (full
directory listings, long diffs) is treated as riskier than an equivalent run with
smaller outputs, and is given more, shorter steps.
