# Source documents

The two documents that started the project, supplied by the owner on
2026-12-14 and preserved verbatim. They are **design input, not
specification**: several statements in them turned out to be wrong rather than
merely underspecified, and those corrections are tracked in
`docs/adr/README.md` ("Corrections to the source documents") so a later reader
knows which document is authoritative for which claim.

| File | Version | Role |
| --- | --- | --- |
| `synsight_architecture_review.md` | 2.0 (428 lines) | scope, data model, platform mechanisms, internal architecture, privilege model, public API, NFR targets, PoC plan |
| `synsight_cli_proposal.md` | — (164 lines) | the diagnostic CLI: commands, flags, output formats, exit codes, manual test scenarios |

The discussion that turned them into `SPEC.md` is recorded in
`docs/history/2026-12-14-inception.md` (sixteen questions, the split between
snapshot and stream, the corrections).

These files are frozen input: they are not edited, and they are not the source
of truth for behaviour — `SPEC.md` → `openspec/specs/` → `docs/adr/` is
(ADR-0011).
