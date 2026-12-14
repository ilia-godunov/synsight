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
# Pin the capability-tagged suite OFF (task 6.2, ADR-0005): green is the
# hermetic suite — `ctest` with no arguments runs only tests that need no
# privileges, whatever state a tagged run left in the cache.
cmake -S . -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DSYNSIGHT_PRIVILEGED_TESTS=OFF || fail configure

printf '==> build\n'
cmake --build "$BUILD_DIR" || fail build

printf '==> bpf smoke compile (-target bpf)\n'
# Standalone smoke build of bpf/*.c, independent of the CMake pipeline, so the
# BPF compile runs as part of green (poc-v1 task 1.2, ADR-0013). The pinned
# vmlinux.h is pulled in by the sources and compiled here too.
bpf_clang="$(command -v clang-18 || command -v clang || true)"
[[ -n "$bpf_clang" ]] || fail bpf-clang
bpf_smoke="$BUILD_DIR/bpf-smoke"
rm -rf "$bpf_smoke"
mkdir -p "$bpf_smoke"
shopt -s nullglob
bpf_sources=(bpf/*.c)
[[ ${#bpf_sources[@]} -gt 0 ]] || fail bpf-sources
for src in "${bpf_sources[@]}"; do
  "$bpf_clang" -target bpf -g -O2 -D__TARGET_ARCH_x86 -I"$ROOT/bpf" \
    -c "$src" -o "$bpf_smoke/$(basename "$src" .c).o" || fail bpf-smoke
done

printf '==> test\n'
ctest --test-dir "$BUILD_DIR" --output-on-failure || fail test

printf '==> openspec validate\n'
if command -v openspec >/dev/null 2>&1; then
  # --all: deterministic non-interactive form; exit 0 when no changes/specs exist yet.
  openspec validate --all || fail openspec-validate
else
  printf 'openspec not installed — skipping spec validation (build + tests are the core gate)\n'
fi

printf '\nverify.sh: green\n'
