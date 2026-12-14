# Provenance — cpp-coding-standards skill

- **Source URL:** https://github.com/affaan-m/ECC (`ecc-cpp-coding-standards.md`)
- **Commit:** `4ad5756899e4b6b7202d5a4ae4ed4e0f83218762`
- **Fetched:** 2026-12-14
- **Licence:** MIT
- **Copyright:** (c) 2026 Affaan Mustafa
- **Vendored file:** `.claude/skills/cpp-coding-standards/SKILL.md` — unmodified,
  byte-identical to the source.
- **SHA-256:** `70919980c635f66db649b7eb1e426fb2098754ed6c9db22f1a7eee0935227d35`

## Overrides

Where this skill conflicts with this repository's own decisions, the repository
wins. This skill does NOT govern the following:

1. **Naming.** The skill's NL.10 suggests `underscore_style` for types. The public
   API from the design is PascalCase types (`Monitor`, `MonitorConfig`,
   `ProcessInstanceId`, `ErrorCode`) and snake_case methods/members. The existing
   API wins; new code follows it.

2. **Errors.** The skill is exception-first (E.*). Our public contract returns
   `ErrorCode` at the boundary and never lets a user callback's exception escape
   (ADR-0004, SS-8). Exceptions inside implementation code are allowed.

3. **Headers.** `.hpp` not `.h`, and `#pragma once` not include guards
   (overrides SF.1 and SF.8).

4. **Scope.** This skill does NOT apply to `bpf/` — that is C.
