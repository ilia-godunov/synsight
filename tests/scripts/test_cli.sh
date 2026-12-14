#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Hermetic CLI tests (poc-v1 slice 5, tasks 5.1/5.2/5.5): run without
# capabilities, in the default ctest suite. The script also passes when the
# binary carries the capability set (after scripts/apply-caps.sh build):
# the stream verdict from `check --json` decides which monitor/sync
# expectations apply, so this suite never attaches BPF from the default run.
set -euo pipefail

cli="${1:?usage: test_cli.sh <path-to-synsight-cli>}"
[[ -x "$cli" ]] || { echo "test_cli.sh: not executable: $cli" >&2; exit 1; }
command -v jq >/dev/null || { echo "test_cli.sh: jq required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "test_cli.sh: python3 required" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() { echo "test_cli.sh: FAIL: $1" >&2; exit 1; }

# Run a command, assert its exit code, capture stdout/stderr into $tmp/out,
# $tmp/err.
expect_exit() {
  local expected="$1"
  shift
  set +e
  "$@" >"$tmp/out" 2>"$tmp/err"
  local actual=$?
  set -e
  [[ $actual -eq "$expected" ]] ||
    fail "expected exit $expected, got $actual: $* (stderr: $(head -c 200 "$tmp/err"))"
}

expect_stdout_contains() {
  grep -q "$1" "$tmp/out" || fail "stdout missing '$1': $*"
}

expect_stderr_contains() {
  grep -q "$1" "$tmp/err" || fail "stderr missing '$1': $*"
}

jsonl_ok() { jq -e . "$1" >/dev/null || fail "invalid JSONL in $1"; }

# --- version / help / usage errors (exit 2) ----------------------------------

expect_exit 0 "$cli" --version
expect_stdout_contains 'synsight-cli'

expect_exit 0 "$cli" --help
expect_stdout_contains 'exit codes'

expect_exit 2 "$cli"
expect_stderr_contains 'usage'

expect_exit 2 "$cli" bogus
expect_stderr_contains 'unknown command'

expect_exit 2 "$cli" snapshot --bogus
expect_exit 2 "$cli" snapshot --no-trace
expect_exit 2 "$cli" snapshot --duration 1
expect_exit 2 "$cli" monitor --duration abc
expect_exit 2 "$cli" monitor --duration 0
expect_exit 2 "$cli" monitor --trace-file

# --- check (task 5.1): read-only report, exit 0, data on stdout --------------

expect_exit 0 "$cli" check
expect_stdout_contains 'snapshot: supported'
grep -Eq '^stream: (available|unavailable)' "$tmp/out" ||
  fail "check: no stream verdict on stdout"
[[ ! -s "$tmp/err" ]] || fail "check: stderr must stay empty (data is stdout)"

expect_exit 0 "$cli" check --json
jsonl_ok "$tmp/out"
jq -s -e 'length == 2' "$tmp/out" >/dev/null ||
  fail "check --json: expected exactly 2 records"
jq -s -e '.[0].type == "check" and .[0].subsystem == "snapshot"
          and .[0].supported == true' "$tmp/out" >/dev/null ||
  fail "check --json: snapshot record shape"
jq -s -e '.[1].type == "check" and .[1].subsystem == "stream"
          and (.[1].probes | has("btf") and has("cap_bpf") and has("cap_perfmon")
               and has("cap_net_admin") and has("cap_dac_read_search")
               and has("cap_sys_ptrace") and has("unprivileged_bpf_disabled")
               and has("perf_event_paranoid") and has("tracepoints"))' \
  "$tmp/out" >/dev/null ||
  fail "check --json: stream probe record shape"
stream_supported="$(jq -s -r '.[1].supported' "$tmp/out")"
[[ "$stream_supported" == "true" || "$stream_supported" == "false" ]] ||
  fail "check --json: supported must be boolean"
if [[ "$stream_supported" == "false" ]]; then
  jq -s -e '.[1].reason == "InsufficientPrivileges"
            or .[1].reason == "BtfNotAvailable"
            or .[1].reason == "TracepointsUnavailable"' "$tmp/out" >/dev/null ||
    fail "check --json: unsupported stream must name a reason"
fi

# check starts no session: no bpf() syscall is ever made (read-only probes).
# Skipped when strace cannot run (e.g. sandboxed ptrace); the evidence run
# executes it separately.
if command -v strace >/dev/null; then
  set +e
  strace -f -e trace=bpf -o "$tmp/strace.log" "$cli" check >/dev/null 2>&1
  strace_rc=$?
  set -e
  if [[ $strace_rc -eq 0 ]]; then
    if grep -q 'bpf(' "$tmp/strace.log"; then
      fail "check made a bpf() syscall — no session must start"
    fi
  else
    echo "test_cli.sh: note: strace unavailable (rc=$strace_rc); bpf() assertion skipped"
  fi
fi

# --- snapshot (task 5.2) -----------------------------------------------------

expect_exit 0 "$cli" snapshot
grep -Eq '^snapshot: [0-9]+ connections?$' "$tmp/out" ||
  fail "snapshot: missing summary line"

# Hold a loopback TCP connection open (hermetic: no external network), then
# require the JSONL record for it with the full ConnectionInfo field shape.
# The ready handshake is a fifo: the script blocks on the observable (the
# generator's line), never sleeps-and-hopes.
mkfifo "$tmp/ready"
python3 - "$tmp/ready" <<'PY' &
import socket, sys, time
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(1)
client = socket.socket()
client.connect(("127.0.0.1", listener.getsockname()[1]))
server, _ = listener.accept()
with open(sys.argv[1], "w") as ready:
    ready.write(str(listener.getsockname()[1]))
time.sleep(30)
PY
load_pid=$!
port="$(timeout 15 head -n 1 "$tmp/ready")"

expect_exit 0 "$cli" snapshot --json
kill "$load_pid" 2>/dev/null || true
wait "$load_pid" 2>/dev/null || true
jsonl_ok "$tmp/out"
jq -s -e 'length > 0' "$tmp/out" >/dev/null ||
  fail "snapshot --json: no records"
jq -s -e 'all(.[];
    .type == "snapshot"
    and (.local.address.family == "Ipv4" or .local.address.family == "Ipv6")
    and (.local.address.bytes | type == "array" and length == 16
         and all(type == "number"))
    and (.local.port | type == "number")
    and (.remote | has("address") and has("port"))
    and (.protocol == "Tcp" or .protocol == "Udp")
    and (.tcp_state | type == "string")
    and (.process | has("instance") and has("exe_path") and has("short_name"))
    and (.process.instance | has("pid") and has("start_time_ns"))
    and has("netns_inode") and has("netns_cookie") and has("is_container")
    and has("cgroup_id") and has("is_external") and has("completeness"))' \
  "$tmp/out" >/dev/null ||
  fail "snapshot --json: record does not match the ConnectionInfo fields"
jq -s --argjson port "$port" --argjson pid "$load_pid" -e '
  any(.[]; .protocol == "Tcp" and .tcp_state == "Established"
           and .process.instance.pid == $pid
           and (.local.port == $port or .remote.port == $port)
           and .completeness == 0)' "$tmp/out" >/dev/null ||
  fail "snapshot --json: the held connection is missing or its fields do not match"

# --- monitor/sync without privileges (exit 3, task 5.5) ----------------------

if [[ "$stream_supported" == "false" ]]; then
  expect_exit 3 "$cli" monitor --duration 1
  expect_stderr_contains 'InsufficientPrivileges\|BtfNotAvailable'
  [[ ! -s "$tmp/out" ]] || fail "monitor refused: stdout must stay empty"
  expect_exit 3 "$cli" sync --window 1
  expect_stderr_contains 'InsufficientPrivileges\|BtfNotAvailable'
else
  echo "test_cli.sh: note: binary carries the capability set; the monitor/sync" \
    "exit-3 cases are skipped here — they run against the unprivileged" \
    "build (scripts/verify.sh's default state), where start is refused"
fi

# --- operational failure (exit 1): trace-file I/O error ----------------------

expect_exit 1 "$cli" monitor --duration 1 --trace-file /nonexistent-dir/x.jsonl
expect_stderr_contains 'trace file'

echo "test_cli.sh: green"
