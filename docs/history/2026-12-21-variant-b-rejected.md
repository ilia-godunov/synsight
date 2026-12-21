# Variant B rejected — 2026-12-21

Decision by the owner: **Variant B is rejected, not deferred.** Variant B is
the hybrid stream that adds the `Microsoft-Windows-TCPIP` provider under
`EVENT_FILTER_TYPE_EVENT_ID` to recover a true SYN_SENT phase and attributable
failed attempts on Windows.

Reasoning (owner's words): disproportionate work for an unclear benefit —
«большие работы за непонятный профит».

Consequence: the Windows stream stays on **Variant A** (`Kernel-Network` only).
The attempt phase remains Linux-only; on Windows there is no SYN_SENT phase and
failed attempts are not attributable (EventId 17 carries only `Proto` +
`FailureCode`, no PID and no addresses). This is already the recorded truth in
the authoritative documents, so **no product doc changes**:

- `openspec/specs/tcp-events/spec.md` — "The attempt phase is Linux-only"
  (windows-v2 design.md Decision 2, Variant A).
- archived `openspec/changes/archive/2026-12-21-windows-v2/design.md`
  Decision 2 — Variant B is the rejected alternative, with the recovered
  SYN_SENT + failed-attempt capability and the second-provider cost on record.

If ever revisited (the owner declined a new ADR for the stream framing — the
"Non-goals" line stands): it needs EventId/keyword verification on Win10+11 via
`TdhEnumerateManifestProviderEvents`, the TDH schema cache, and
`EVENT_FILTER_TYPE_EVENT_ID` (never `~0` keywords).
