#!/bin/sh
# scripts/install-hooks.sh — point this repository's git at .githooks/.
#
# Sets core.hooksPath to .githooks (repo-local, never global) so the
# pre-push secret check runs on every push. Idempotent: running it again
# prints that nothing needed doing.

set -eu

ME=$(basename "$0")
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

CURRENT=$(git config --local --get core.hooksPath 2>/dev/null || true)

if [ "$CURRENT" = ".githooks" ]; then
    printf '%s: core.hooksPath is already .githooks; nothing to do\n' "$ME"
    exit 0
fi

git config --local core.hooksPath .githooks
if [ -n "$CURRENT" ]; then
    printf '%s: core.hooksPath: %s -> .githooks\n' "$ME" "$CURRENT"
else
    printf '%s: core.hooksPath: (unset) -> .githooks\n' "$ME"
fi

if [ ! -x .githooks/pre-push ]; then
    printf '%s: warning: .githooks/pre-push is not executable; git will refuse to run it\n' "$ME" >&2
fi
if [ ! -x .githooks/pre-commit ]; then
    printf '%s: warning: .githooks/pre-commit is not executable; git will refuse to run it\n' "$ME" >&2
fi
