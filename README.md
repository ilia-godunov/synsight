# SynSight

![status: beta (v0.3.0)](https://img.shields.io/badge/status-beta%20(v0.3.0)-yellow)
![CI](https://github.com/ilia-godunov/synsight/actions/workflows/ci.yml/badge.svg)

`libsynsight` is a C++20 static library that reports the network connections and
flows owned by processes, as a point-in-time snapshot and as a live event stream.
`synsight-cli` is a diagnostic front end used to exercise and measure it.

Linux is the full implementation target: snapshot plus the live event stream.
Windows 10 1809+ / Server 2019+ (build 17763) carries the point-in-time snapshot backend via the
IP Helper API plus the `windows-v2` ETW event stream for elevated processes:
`check` and `snapshot` work at either elevation, an elevated `monitor` or
`sync` runs the stream, and an unelevated `monitor` / `sync` exits 3 with a
stderr diagnostic (`InsufficientPrivileges` — the event stream is unavailable
without an elevated (Administrator) token) naming the elevation requirement
(`windows-v2` design.md Decision 5). The stream is live-verified
(windows-v2 tasks 4.3/4.4). There is no attempt phase on Windows — Variant A
opens the lifecycle at the post-handshake established event, so the stream
reports established and close only, a strict subset of Linux (`windows-v2`
design.md Decision 2). See
[`docs/adr/0018-windows10-backend.md`](docs/adr/0018-windows10-backend.md) and
[`docs/building.md`](docs/building.md) §7.

Status: in progress. The agreed scope, requirements and non-goals are in
[`SPEC.md`](SPEC.md); the capability specifications live in `openspec/` and are
the source of truth for implementation.

## Why the repository looks like this

This is a teaching project for agent-driven development: **Hermes** orchestrates
and verifies, while the code is written by **Claude Code** under **OpenSpec**,
and the human-visible rules, decision records and history are first-class
artifacts rather than chat residue. How the two agents split the work is in
[`docs/process.md`](docs/process.md).

The project's meta-goal is to study and demonstrate agent-driven development
itself: the product (the library, the CLI, the tests) and the process that
produced it (the specs, ADRs, task files and run history) are equally part of
the deliverable, so a reader can reconstruct not just what was built but how a
sequence of scoped agent runs built it.

- [`SPEC.md`](SPEC.md) — the product agreement with the project owner.
- [`openspec/specs/`](openspec/specs/) — capability specs (the behavioural source of truth).
- [`openspec/changes/`](openspec/changes/) — change proposals and their task files.
- [`docs/adr/`](docs/adr/README.md) — decisions that outlive a single change.
- [`docs/economics/`](docs/economics/usage_forecast.md) — the token and time forecast, and its corrections.
- [`docs/history/`](docs/history/README.md) — how the project was set up, the timeline, and the process lessons.
- [`docs/process.md`](docs/process.md) — how Hermes and Claude Code split the work.
- [`AGENTS.md`](AGENTS.md) — the contract every agent session reads first.

Discovery and notification have different privilege models by design: the snapshot
works without elevated rights, the event stream needs kernel capabilities. Neither
needs a kernel module or a driver — the snapshot uses standard kernel interfaces, and
the stream uses eBPF, which exists so that no kernel module has to be built or signed.

## Install

The fastest way to try it is the pre-built release — **Ubuntu 24.04 amd64 only**
(built against that glibc/libbpf; it is not a static binary):

```sh
sudo apt install libbpf1
# download synsight-cli from https://github.com/ilia-godunov/synsight/releases
./synsight-cli --version
```

Windows: the release page also carries the Windows binaries (`synsight-cli.exe`, `synsight.lib`); download them and follow `docs/quickstart.md` Scenario 3.

`check` and `snapshot` run unprivileged; `monitor`/`sync` need the capability
set applied locally (see `docs/building.md` §5). For any other distro or glibc,
build from source below.

**Hands-on:** a three-scenario walkthrough (discovery, monitoring, Windows) is in
[`docs/quickstart.md`](docs/quickstart.md).

## Build

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Privileged end-to-end tests need Linux capabilities on the built binaries:

```sh
scripts/apply-caps.sh build
```

Full instructions for a clean Ubuntu machine — toolchain packages, the two
privilege tiers, the CLI commands, and the capability-gated suite — are in
[`docs/building.md`](docs/building.md).

## License

User-space code is Apache-2.0. BPF programs under `bpf/` are GPL-2.0-only, because
they use GPL-only kernel helpers. See `NOTICE` and
`docs/adr/0002-licensing.md`.
