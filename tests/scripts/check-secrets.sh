#!/bin/sh
# tests/scripts/check-secrets.sh — self-test for scripts/check-secrets.sh.
#
# Builds a throwaway git repository under a fresh `mktemp -d` and asserts
# the scanner's contract there:
#   (a) a committed fake AWS key is detected (exit 1),
#   (b) a clean tree passes (exit 0),
#   (c) a fake AWS key under docs/ is detected (exit 1) — this is the
#       blind spot a docs/ allowlist entry creates: a stale key pasted
#       into documentation goes unreported,
#   (d) a docs/ markdown with a SHA-256-like 64-char hex digest and a
#       base64-looking line passes (exit 0) — docs/ is scanned now, and
#       this pins the no-false-positive side of the narrowed allowlist,
# plus the --range, --staged and usage-error (exit 2) behaviour.
#
# The real repository is never modified: the scanner is invoked by path
# and operates on the temporary repository only.
#
# Run as: sh tests/scripts/check-secrets.sh

set -eu

SELF=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SELF/../.." && pwd)
SCANNER="$ROOT/scripts/check-secrets.sh"

[ -f "$SCANNER" ] || {
    printf 'check-secrets self-test: FAIL: %s not found\n' "$SCANNER" >&2
    exit 1
}

TMP=$(mktemp -d) || {
    printf 'check-secrets self-test: FAIL: mktemp -d failed\n' >&2
    exit 1
}
trap 'rm -rf "$TMP"' 0 1 2 15

fail() {
    printf 'check-secrets self-test: FAIL: %s\n' "$*" >&2
    exit 1
}

cd "$TMP"
git init -q 2> "$TMP/git-init.log"
git config user.name "check-secrets self-test"
git config user.email "self-test@example.invalid"

# (b) a clean tree must pass, in every mode that has nothing to scan
printf 'hello world\n' > clean.txt
git add clean.txt
git commit -q -m "clean commit"
if ! sh "$SCANNER"; then
    fail "clean repository flagged by the full-tree scan (expected exit 0)"
fi
if ! sh "$SCANNER" --staged; then
    fail "clean repository flagged by --staged (expected exit 0)"
fi
if ! sh "$SCANNER" --range HEAD~0..HEAD; then
    fail "empty range flagged (expected exit 0)"
fi

# (d) docs/ content that only looks like secrets must not trip the
# entropy rule: a SHA-256-like hex digest (entropy tops out at 4.0
# bits/char, below the 4.5 threshold) and a base64-looking blob of
# English prose (measured ~4.2 bits/char) both pass. With the allowlist
# narrowed to the scanner files only, docs/ is actually scanned here.
mkdir -p docs
{
    printf '# Example notes\n'
    printf '\n'
    printf 'SHA-256 digest of the empty string: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n'
    printf '\n'
    printf 'Base64 example: aGVsbG8gd29ybGQgdGhpcyBpcyBhbiBleGFtcGxl\n'
} > docs/notes.md
git add docs/notes.md
git commit -q -m "docs with example hash and base64"
if ! sh "$SCANNER"; then
    fail "clean docs/ markdown with example hash and base64 flagged (expected exit 0)"
fi

# (c) a fake AWS key committed under docs/ must be detected. docs/ was
# prefix-excluded from the allowlist before, so this exact assertion
# caught the blind spot: the scan exited 0 and the key went unreported.
printf 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n' > docs/leak.md
git add docs/leak.md
git commit -q -m "leak under docs"
if sh "$SCANNER"; then
    fail "AKIA key under docs/ not detected by the full-tree scan (expected exit 1)"
fi

# (a) a committed fake AWS access key must be detected
printf 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n' > leak.txt
git add leak.txt
git commit -q -m "leak commit"
if sh "$SCANNER"; then
    fail "committed AKIA key not detected by the full-tree scan (expected exit 1)"
fi
if sh "$SCANNER" --range HEAD~1..HEAD; then
    fail "--range HEAD~1..HEAD did not detect the AKIA key (expected exit 1)"
fi

# a staged assignment must be detected by --staged
printf 'password = supers3cretvalue\n' > staged.txt
git add staged.txt
if sh "$SCANNER" --staged; then
    fail "--staged did not detect a staged password= assignment (expected exit 1)"
fi

# unstage the supers3cretvalue file first: it is still staged and would
# mask the exit-0 expectation below
git reset -q
# the C++ null-pointer initialisation must not trip the assignment rule:
# windows10_probe.cpp:19 (`HANDLE token = nullptr;`) is the line that
# blocked the windows-v1 push, and the trailing semicolon is part of the
# extracted value — `nullptr;?` covers both forms
printf 'HANDLE token = nullptr;\npassword = nullptr;\n' > nullinit.txt
git add nullinit.txt
if ! sh "$SCANNER" --staged; then
    fail "--staged flagged a nullptr assignment (expected exit 0)"
fi

# usage errors must exit 2
if sh "$SCANNER" --bogus >/dev/null 2>&1; then rc=0; else rc=$?; fi
[ "$rc" -eq 2 ] || fail "unknown option: expected exit 2, got $rc"
if sh "$SCANNER" --range notarange >/dev/null 2>&1; then rc=0; else rc=$?; fi
[ "$rc" -eq 2 ] || fail "malformed --range: expected exit 2, got $rc"

printf 'check-secrets self-test: PASS\n'
