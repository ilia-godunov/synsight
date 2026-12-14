#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The only definition of "green" for this repository (AGENTS.md).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BUILD_DIR="${1:-$ROOT/build}"

fail() {
  printf '\nverify.sh: FAILED at step "%s"\n' "$1" >&2
  exit 1
}

printf '==> configure (%s)\n' "$BUILD_DIR"
cmake -S . -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Debug || fail configure

printf '==> build\n'
cmake --build "$BUILD_DIR" || fail build

printf '==> test\n'
ctest --test-dir "$BUILD_DIR" --output-on-failure || fail test

printf '==> openspec validate\n'
# --all: deterministic non-interactive form; exit 0 when no changes/specs exist yet.
openspec validate --all || fail openspec-validate

printf '\nverify.sh: green\n'
