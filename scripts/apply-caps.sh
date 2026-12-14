#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apply file capabilities to privileged build-tree binaries (ADR-0005).
#
# Grants CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN, CAP_DAC_READ_SEARCH and
# CAP_SYS_PTRACE to synsight-cli and to e2e/bench binaries inside the given
# build directory, through the privileged container helper (no sudo password).
# Only paths inside the build directory are ever touched.
#
# Capabilities are granted per binary, not per directory: an e2e test that
# exercises the unprivileged path must NOT receive them (ADR-0010 — the
# snapshot works without privileges; ADR-0005 — caps only for binaries that
# need kernel access). See UNPRIVILEGED_E2E below.
set -euo pipefail

CAPS="cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace"
ME="$(basename "$0")"

# e2e binaries that must stay unprivileged even though they live under e2e/.
# The snapshot e2e is the no-capabilities path (ADR-0010): its SS-2 assertion
# (tests/e2e/test_snapshot_e2e.cpp, test_unreadable_path_still_yields_record)
# depends on the /proc walk being DENIED for an undumpable child. With
# cap_sys_ptrace + cap_dac_read_search the walker reads the child's fd
# directory, the ProcessExited mark is absent and the test fails at the
# completeness CHECK. Keep this list in sync with the unprivileged
# synsight_add_e2e_test registrations in CMakeLists.txt.
UNPRIVILEGED_E2E=(test_snapshot_e2e)

is_unprivileged_e2e() {
  local base="$(basename "$1")" name
  for name in "${UNPRIVILEGED_E2E[@]}"; do
    [[ "$base" == "$name" ]] && return 0
  done
  return 1
}

if [[ $# -ne 1 ]]; then
  printf 'usage: %s <build-dir>\n' "$ME" >&2
  printf 'Applies %s to synsight-cli and e2e/bench binaries inside <build-dir>.\n' "$CAPS" >&2
  exit 1
fi

if [[ ! -d "$1" ]]; then
  printf '%s: not a directory: %s\n' "$ME" "$1" >&2
  exit 1
fi

BUILD_DIR="$(cd "$1" && pwd)"

targets=()
add_target() {
  local f="$1" rp
  [[ -f "$f" && -x "$f" ]] || return 0
  rp="$(realpath -m "$f")"
  case "$rp" in
    "$BUILD_DIR"/*) targets+=("$rp") ;;
    *)
      printf '%s: refusing path outside build dir: %s\n' "$ME" "$f" >&2
      exit 1
      ;;
  esac
}

add_target "$BUILD_DIR/synsight-cli"

# e2e and bench binaries: executable files under e2e/ or bench/ subdirectories,
# minus the ones that exercise the unprivileged path.
while IFS= read -r f; do
  if is_unprivileged_e2e "$f"; then
    printf '%s: skipping (unprivileged path, ADR-0010): %s\n' "$ME" "$f"
    continue
  fi
  add_target "$f"
done < <(find "$BUILD_DIR" -type f -perm -u+x \
          \( -path '*/e2e/*' -o -path '*/bench/*' \) 2>/dev/null)

if [[ ${#targets[@]} -eq 0 ]]; then
  printf '%s: no candidate binaries under %s\n' "$ME" "$BUILD_DIR" >&2
  exit 0
fi

for t in "${targets[@]}"; do
  printf 'setcap %s %s\n' "$CAPS" "$t"
  docker run --rm --privileged --pid=host --net=host -v /:/host \
    --entrypoint nsenter caddy:2.9.1 -t 1 -n -- \
    chroot /host sh -c "/usr/sbin/setcap $CAPS+ep '$t'" \
    || { printf '%s: setcap failed for %s\n' "$ME" "$t" >&2; exit 1; }
done

printf '\n==> getcap after apply\n'
for t in "${targets[@]}"; do
  getcap "$t" || printf '(no capabilities on %s)\n' "$t"
done
