# ADR-0014 — C++ style: vendored Core Guidelines skill, repository decisions win

- **Status:** superseded by 0017
- **Date:** 2026-12-14
- **Deciders:** Ilia Godunov (owner), Hermes (orchestrator)
- **Related:** ADR-0004 (stop/error contract), ADR-0002 (licensing)

## Context

C++ code in this repository needs a style standard, and there is no reason to
write one from scratch: the C++ Core Guidelines already exist, and
[affaan-m/ECC](https://github.com/affaan-m/ECC) maintains a MIT-licensed digest
of them. The digest is vendored, unmodified, as the `cpp-coding-standards` skill
at `.claude/skills/cpp-coding-standards/SKILL.md` — byte-identical to the
upstream `ecc-cpp-coding-standards.md` at commit
`4ad5756899e4b6b7202d5a4ae4ed4e0f83218762` (fetched 2026-12-14), SHA-256
`70919980c635f66db649b7eb1e426fb2098754ed6c9db22f1a7eee0935227d35`.

The vendoring is recorded around it:

- `PROVENANCE.md` next to the skill records the source URL, the commit, the
  licence (MIT), the copyright (c) 2026 Affaan Mustafa, and the overrides below.
- `NOTICE` lists the skill as a third-party component.
- `AGENTS.md` carries a "C++ style" section that points at the skill and names
  the overrides.

Two mechanisms make the standard operative rather than advisory: `.clang-tidy`
at the repository root enforces the naming conventions mechanically, and the
symlink `.hermes/skills/cpp-coding-standards` points at the vendored skill so
that both Hermes and Claude Code load the same file. `bpf/` is C and out of
scope.

## Decision

- **C++ code follows the vendored skill.** It is the single written standard for
  C++ in this repository, and both agents load it through the symlink.
- **Where the skill conflicts with this repository's own decisions, the
  repository wins.** The overrides, recorded in `PROVENANCE.md` and named in
  `AGENTS.md`:

  1. **Naming.** PascalCase types (`Monitor`, `MonitorConfig`,
     `ProcessInstanceId`, `ErrorCode`) and snake_case methods and members. The
     skill's NL.10 suggests `underscore_style` for types; the approved public
     API wins, and new code follows it.
  2. **Errors.** `ErrorCode` at the API boundary, and a user callback's
     exception never escapes (ADR-0004, SS-8). The skill is exception-first
     (E.*); exceptions inside implementation code remain allowed.
  3. **Headers.** `.hpp`, not `.h`, and `#pragma once`, not include guards
     (overrides the skill's SF.1 and SF.8).
  4. **Scope.** The skill does NOT govern `bpf/`, which is C.

## Consequences

- MIT attribution for the skill lives in `NOTICE` and `PROVENANCE.md`; the
  vendored file itself is untouched.
- An upstream update is a re-fetch plus a SHA update in `PROVENANCE.md`,
  followed by a diff review against the overrides. That process stays small and
  mechanical precisely because the file is never edited in place.
- `.clang-tidy` enforces the naming mechanically: PascalCase
  classes/structs/enums, snake_case functions/variables/members, and a trailing
  underscore on private members.
- Both agents load the same skill through the symlink, so the standard is one
  source of truth.
- Rejected alternatives: **writing our own standard from scratch** (more
  maintenance, no upstream review); **vendoring but modifying the skill in
  place** (breaks byte-identical provenance and turns every upstream update
  into a manual merge); **following the skill's exception-first style at the
  boundary** (contradicts ADR-0004 and SS-8); **following the skill's
  `underscore_style` type naming** (contradicts the approved public API).
