#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the capability-tagged test suite (poc-v1 task 6.2, ADR-0005).
#
# The tagged suite needs the capability set, so it is excluded from the
# default ctest run: `ctest --test-dir build` with no arguments runs only the
# hermetic suite, which needs no privileges (ADR-0005, task 6.1). This script
# is the supported way to run the tagged suite:
#
#   1. configures <build-dir> with SYNSIGHT_PRIVILEGED_TESTS=ON (the
#      capability-gated e2e tests register enabled, tagged `privileged`);
#   2. builds;
#   3. runs scripts/apply-caps.sh <build-dir> — the capability set is
#      re-applied after every build, because file capabilities are dropped
#      when the file is rewritten (ADR-0005);
#   4. runs `ctest -L privileged` — the tagged suite.
#
# A missing apply-caps step is a loud failure, not a skip: the tagged tests
# assert a real attach, so they fail with PermissionDenied rather than pass
# silently (ADR-0005). scripts/verify.sh pins the option back OFF, so the
# next green run is hermetic again whatever state this script left.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BUILD_DIR="${1:-$ROOT/build}"

printf '==> configure with SYNSIGHT_PRIVILEGED_TESTS=ON (%s)\n' "$BUILD_DIR"
cmake -S . -B "$BUILD_DIR" -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DSYNSIGHT_PRIVILEGED_TESTS=ON

printf '==> build\n'
cmake --build "$BUILD_DIR"

printf '==> apply capabilities\n'
scripts/apply-caps.sh "$BUILD_DIR"

printf '==> tagged suite (ctest -L privileged)\n'
ctest --test-dir "$BUILD_DIR" -L privileged --output-on-failure

printf '\nrun-tagged-tests.sh: green\n'
