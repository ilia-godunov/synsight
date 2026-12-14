#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Capability-gated CLI tests (ADR-0005; poc-v1 slice 5, tasks 5.3/5.4/5.5):
# monitor under load, sync agreement on a quiet host, and the Decision 12
# JSONL trace dump. Run after `scripts/apply-caps.sh build`; registered in
# ctest as DISABLED (excluded from the default run, like the privileged e2e
# tests) and executed explicitly for the evidence runs.
set -euo pipefail

cli="${1:?usage: test_cli_privileged.sh <path-to-synsight-cli>}"
[[ -x "$cli" ]] || { echo "test_cli_privileged.sh: not executable: $cli" >&2; exit 1; }
command -v jq >/dev/null || { echo "test_cli_privileged.sh: jq required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "test_cli_privileged.sh: python3 required" >&2; exit 1; }

getcap "$cli" 2>/dev/null | grep -q cap_bpf || {
  echo "test_cli_privileged.sh: $cli has no cap_bpf — run scripts/apply-caps.sh build first (ADR-0005)" >&2
  exit 1
}

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fail() { echo "test_cli_privileged.sh: FAIL: $1" >&2; exit 1; }

# --- monitor under load emits events and exits 0 (task 5.3) ------------------

# Hermetic loopback load (no external network): the generator holds a
# listener and opens+closes short connections for ~3 seconds. The ready
# handshake is a fifo: the script blocks on the observable, never
# sleeps-and-hopes.
mkfifo "$tmp/ready"
python3 - "$tmp/ready" <<'PY' &
import socket, sys, time
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(4)
with open(sys.argv[1], "w") as ready:
    ready.write(str(listener.getsockname()[1]))
deadline = time.time() + 3.0
while time.time() < deadline:
    client = socket.socket()
    client.connect(("127.0.0.1", listener.getsockname()[1]))
    server, _ = listener.accept()
    client.close()
    server.close()
    time.sleep(0.08)
PY
load_pid=$!
port="$(timeout 15 head -n 1 "$tmp/ready")"

set +e
"$cli" monitor --duration 4 --json --no-trace >"$tmp/monitor.jsonl" 2>"$tmp/monitor.err"
rc=$?
set -e
kill "$load_pid" 2>/dev/null || true
wait "$load_pid" 2>/dev/null || true
[[ $rc -eq 0 ]] || fail "monitor exited $rc: $(cat "$tmp/monitor.err")"
jq -e . "$tmp/monitor.jsonl" >/dev/null || fail "monitor: invalid JSONL"
jq -s -e '.[0].type == "header" and (.[0].mono_ns > 0) and (.[0].wall_ns > 0)
          and .[0].product == "synsight-cli" and (.[0].os != "")
          and (.[0].arch != "")' "$tmp/monitor.jsonl" >/dev/null ||
  fail "monitor: header record (clock anchor + product/version/os/arch)"
jq -s -e '[.[] | select(.type == "event")] | length > 0' "$tmp/monitor.jsonl" >/dev/null ||
  fail "monitor: no events emitted under load"
jq -s --argjson port "$port" -e '
  any(.[]; .type == "event" and .kind == "TcpEstablished"
           and .connection.protocol == "Tcp"
           and (.connection.local.port == $port
                or .connection.remote.port == $port)
           and (.ts_ns | type == "number")
           and (.wall_ts_ns | type == "number"))' "$tmp/monitor.jsonl" >/dev/null ||
  fail "monitor: no established event for the load connection (ts_ns/wall_ts_ns)"
jq -s -e 'any(.[]; .type == "stats" and has("dropped_os_buffer")
          and has("callback_exceptions") and has("anchor"))' \
  "$tmp/monitor.jsonl" >/dev/null || fail "monitor: no stats record"

# --- the JSONL trace dump (Decision 12, task 5.5) ----------------------------

set +e
"$cli" monitor --duration 2 --json --trace-file "$tmp/trace.jsonl" \
  >/dev/null 2>"$tmp/trace.err"
rc=$?
set -e
[[ $rc -eq 0 ]] || fail "monitor (trace) exited $rc: $(cat "$tmp/trace.err")"
jq -e . "$tmp/trace.jsonl" >/dev/null || fail "trace dump: invalid JSONL"
jq -s -e '.[0].type == "header" and .[0].product == "synsight-cli"
          and (.[0].version != "") and .[0].os == "Linux"
          and (.[0].kernel != "") and (.[0].arch != "")
          and (.[0].mono_ns > 0) and (.[0].wall_ns > 0)' \
  "$tmp/trace.jsonl" >/dev/null ||
  fail "trace dump: header record with anchor + product/version/os/arch"
jq -s -e 'any(.[]; .type == "trace" and .module_id == "linux"
          and .function_id == "attach")' "$tmp/trace.jsonl" >/dev/null ||
  fail "trace dump: linux/attach record missing"
jq -s -e 'any(.[]; .type == "trace" and .module_id == "core"
          and .function_id == "Monitor::start")' "$tmp/trace.jsonl" >/dev/null ||
  fail "trace dump: Monitor::start record missing"
python3 "$root/scripts/trace-humanize.py" "$tmp/trace.jsonl" \
  >"$tmp/humanized.jsonl" || fail "trace-humanize.py rejected the dump"
jq -s -e '.[0].type == "header"' "$tmp/humanized.jsonl" >/dev/null ||
  fail "humanize: header record preserved"
jq -s -e 'any(.[]; .type == "trace" and (.wall_ts | type == "string"))' \
  "$tmp/humanized.jsonl" >/dev/null ||
  fail "humanize: trace records carry the derived wall_ts"

# --no-trace skips the dump entirely: no file is created.
"$cli" monitor --duration 1 --json --no-trace --trace-file "$tmp/notrace.jsonl" \
  >/dev/null 2>&1
[[ ! -e "$tmp/notrace.jsonl" ]] || fail "--no-trace must skip the trace dump"

# --- sync agreement report (task 5.4) ----------------------------------------

set +e
"$cli" sync --window 3 --json --no-trace >"$tmp/sync.jsonl" 2>"$tmp/sync.err"
rc=$?
set -e
[[ $rc -eq 0 ]] || fail "sync exited $rc: $(cat "$tmp/sync.err")"
jq -e . "$tmp/sync.jsonl" >/dev/null || fail "sync: invalid JSONL"
jq -s -e 'any(.[]; .type == "sync_report" and .agreement == true)' \
  "$tmp/sync.jsonl" >/dev/null || fail "sync: agreement report"
jq -s -e 'all(.[] | select(.type == "event");
    .sync_check.suppression == "consistent"
    and (.sync_check.identity == "agree"
         or .sync_check.identity == "disagree"
         or .sync_check.identity == "absent"))' "$tmp/sync.jsonl" >/dev/null ||
  fail "sync: event records missing the per-record agreement verdicts"
jq -s -e 'any(.[]; .type == "stats")' "$tmp/sync.jsonl" >/dev/null ||
  fail "sync: no stats record"

echo "test_cli_privileged.sh: green"
