# Quickstart — see it work in three scenarios

Get `synsight-cli` onto a live Ubuntu 24.04 (amd64) machine (Scenarios 1–2) or
Windows 10 1809+ x64 (Scenario 3) and watch its two core moves: discover
connections (no privileges) and stream connection events (needs capabilities).
Build/toolchain detail lives in [`building.md`](building.md).

## Get the binary

**Download the pre-built release** — Ubuntu 24.04 amd64 only; not static, it
needs `libbpf1` at runtime:

```sh
sudo apt install libbpf1
curl -sL -o synsight-cli https://github.com/ilia-godunov/synsight/releases/download/v0.1.2/synsight-cli
chmod +x synsight-cli
./synsight-cli --version
```

(The release is a pre-release, so the `releases/latest/download/…` shortcut
does not resolve; pin the exact tag as above. Bump the `v0.1.2` when a newer
release exists.)

**Build from source** — see [`docs/building.md`](docs/building.md) for the toolchain and build steps.

## Scenario 1 — discovery (`snapshot`), no privileges needed

```sh
./synsight-cli snapshot
```

The first line is the row count, then one line per connection. A good line
has `pid=` and `short=` filled — the CLI resolved which process owns the
socket; an empty list means no traffic right now (open a browser tab or start
a download).

Capability nuance, stated honestly: without capabilities the CLI cannot
resolve sockets owned by other users' (or root's) processes, so those rows
show `pid=0 completeness=process_exited` — still reported, just not attributed
(SS-2; not a bug). To see every process fully:

```sh
sudo setcap cap_dac_read_search,cap_sys_ptrace+ep ./synsight-cli
./synsight-cli snapshot
```

Machine-readable variant, one JSON object per line:

```sh
./synsight-cli snapshot --json | jq .
```

## Scenario 2 — monitoring (`monitor`), needs capabilities

The event stream attaches eBPF programs, which stock Ubuntu forbids
unprivileged (`unprivileged_bpf_disabled = 2`); grant the full set (it
includes the two from scenario 1):

```sh
sudo setcap cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace+ep ./synsight-cli
```

`check` reads back what the CLI could do right now: the `tracepoints:` line
must report `present` for all three, and the last line `stream: available`:

```sh
./synsight-cli check
```

Start the stream in one terminal, then generate traffic from a second:

```sh
./synsight-cli monitor --duration 30
```

```sh
curl -s -o /dev/null https://example.com
```

In the first terminal you should see the curl connection as a timestamped
`tcp attempt` → `tcp established` → `tcp close` chain, each carrying your
process's `pid=`/`short=`; events go to stdout, the trace dump to stderr.

`--duration` takes bare seconds (`--duration 30` — a suffix like `30s` is
rejected); `sync` takes `--window N` the same way, e.g. `./synsight-cli sync --window 10`.

## Scenario 3 — Windows (snapshot + elevated stream)

Windows 10 version 1809+ x64 only. Download the pre-release binary — the
release is a pre-release, so the `latest` shortcut does not resolve; pin the
exact tag:

```powershell
Invoke-WebRequest -Uri https://github.com/ilia-godunov/synsight/releases/download/v0.3.0/synsight-cli.exe -OutFile synsight-cli.exe
.\synsight-cli.exe --version
```

In a normal (unelevated) PowerShell, `check` and `snapshot` need no admin:

```powershell
.\synsight-cli.exe check
.\synsight-cli.exe snapshot --json
```

`check` reports `snapshot` supported and `stream` supported only when the
process is elevated — unelevated, the stream record carries
`InsufficientPrivileges`. `snapshot --json` returns the full connection table
at either elevation; unelevated, attribution is partial (`exe_path` is empty
for protected or other-session processes, and `completeness` marks the row).

The live stream needs an elevated (Administrator) PowerShell:

```powershell
.\synsight-cli.exe monitor --duration 30
```

Generate traffic in a second terminal (a browser tab or `curl.exe https://example.com`).
The stream emits `tcp established` → `tcp close` and `udp flow` records,
carrying `pid=`/`short=`. There is no attempt phase on Windows — Variant A
opens the lifecycle at the post-handshake established event (`windows-v2`
design.md Decision 2).

Machine data goes to stdout, diagnostics to stderr; exit 0 is success and
exit 3 is the unelevated stream refusal (`monitor` / `sync` print a stderr
diagnostic (`InsufficientPrivileges` — the event stream is unavailable without an elevated (Administrator) token) naming the elevation requirement). `--duration` takes bare seconds as on
Linux, and `sync` takes `--window N` the same way. Windows elevation grants
the whole process an Administrator token — there is no Linux-style per-binary
capability set.

## What is NOT a failure

- `monitor` refused with `InsufficientPrivileges` (exit 3) — forgot the setcap, or the filesystem drops file capabilities (xattr-less/`nosuid` mounts).
- `stream: unavailable (…)` in `check` before the setcap — the verdict describes the process as it runs right now.
- A short or empty `snapshot` — no active connections; add traffic and re-run.
- Few events in a short window — raise `--duration`, generate more traffic.
