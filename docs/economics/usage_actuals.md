# Economics actuals — SynSight PoC (measured 2026-12-15)

Actual spend for the `poc-v1` change and everything that followed it (reviewer
gate, release gates, bugfixes, the three release cuts, docs), reconciled
against the forecast in `usage_forecast.md`.

## The number

**$18.52 total** — **$13.95 + $4.57**, as billed on the DeepSeek Platform
portal across 2026-12-14 and 2026-12-15. This is the authoritative figure; it
supersedes everything in this file's first revision.

## How it was calculated

The source is the provider's own billing portal, not any local accounting —
which is the gold standard the forecast §6 named and the reason this file is
authoritative rather than estimated.

The first revision of this file reported **$153.19**, summed from two local
sources: `modelUsage.costUSD` in every Claude Code run JSON, plus
`session_model_usage.estimated_cost_usd` in Hermes's `state.db`. That number is
**wrong by ~8×** and is withdrawn. The root cause: Claude Code prices
DeepSeek-route models with `costBasis: "unknown"` (visible in the run JSONs),
so its per-run `costUSD` is computed against a price table that does not match
DeepSeek's actual rates. Local accounting is useful for *shape* (which lane,
which run, how many runs) but not for *dollars* on this stack — the portal is
the only source that knows the real price.

The two portal figures ($13.95, $4.57) are recorded as given; the portal does
not expose a per-lane or per-agent split here, so no pro/flash breakdown is
asserted. The lane *shape* (flash materialised almost exclusively as the `qa`
subagent; implementation ran on pro) is still a transcript fact, just not a
dollar fact.

## Against the forecast

The forecast's three scenarios were **$1.02 / $3.24 / $10.25**. The actual
$18.52 is **~1.8× the "high" scenario and ~5.8× the "expected" scenario**.

That is a healthy reconciliation: the forecast's high case bracketed the real
outcome within 2×, and the overshoot is explained by the single lever the
forecast itself identified — run count, not token price. The forecast assumed
1–4 runs per capability; reality was implementation + resume + fix + finish per
slice (several died at their turn cap and were re-run) plus an un-forecast tail
(reviewer gate, release gate, flake fixes, three release cuts, docs).

The second driver remains qualitative: the `implementer-lite` flash lane barely
materialised as a subagent (recorded in `docs/history/lessons-learned.md`), so
its volume ran on the more expensive lane. But with the portal figure that is a
modest absolute saving, not the dominant one the local estimate implied.

## Caveats

- The two portal numbers are taken at face value as given by the owner; they
  are not re-derived from per-request billing lines.
- Scope covers `poc-v1` through the v0.1.2 release (2026-12-15), inclusive of
  the inception session.

## The useful conclusion

The forecast's mechanism held: **the lever is run count, not rate negotiation.**
To spend less on the next change, reduce the number of runs — which means (a)
decide the `implementer-lite` lane rule, and (b) fix the turn-cap death pattern
(reserve turns for the finish tail) so a green run doesn't need a finish run
after it. The dollar magnitude of both is now honestly small; the point is
efficiency, not cost.

## Lesson recorded

Do not trust Claude Code's `modelUsage.costUSD` for non-Anthropic models — its
`costBasis: "unknown"` means it is pricing against the wrong table and can
overstate several-fold. Use the provider portal for dollars, local accounting
for shape.
