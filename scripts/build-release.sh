#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Release build recipe for SynSight (poc-v1 packaging).
#
# Configures and builds a separate Release tree (default: <repo>/build-rel)
# producing the self-contained user-space artefacts: libsynsight.a (with the
# embedded BPF objects) and synsight-cli. Install with:
#   cmake --install build-rel --prefix <prefix>
# The install surface is defined in CMakeLists.txt. Capabilities are never
# applied to installed binaries (ADR-0005); only build-tree binaries are
# touched by scripts/apply-caps.sh. scripts/verify.sh remains the Debug
# hermetic definition of green.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${1:-$ROOT/build-rel}"

cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DSYNSIGHT_PRIVILEGED_TESTS=OFF
cmake --build "$BUILD_DIR" --target synsight synsight-cli
