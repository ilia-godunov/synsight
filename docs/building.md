# Building and testing SynSight

How to build `libsynsight` + `synsight-cli` and run the test suites from a
clean checkout. Sections 1–6 cover the Linux (Ubuntu 24.04) path — the full
implementation target, snapshot + live event stream — with the tested
reference Ubuntu 24.04 on kernel `6.8.0-155-generic`, amd64. Section 7 covers
the Windows 10 (1809+) path (MSVC; snapshot plus the elevated event stream;
ADR-0018).

On Linux, two privilege tiers exist by design (ADR-0005, ADR-0010):

- **Unprivileged** — build, the whole hermetic test suite, and the CLI's
  `check` / `snapshot` commands. No root, no capabilities.
- **Capability-gated** — the event stream: `monitor`, `sync`, and the
  `privileged` e2e tests. These load and attach eBPF programs, which stock
  Ubuntu forbids unprivileged (`unprivileged_bpf_disabled = 2`).

Everything through the capability-gated tier is optional for building and
trying the project; it is only needed to exercise the live stream.

## 1. Install the toolchain (Ubuntu/Linux)

```sh
sudo apt update
sudo apt install -y \
  build-essential cmake ninja-build clang-18 clang-tidy-18 \
  libbpf-dev libelf-dev zlib1g-dev libcap-dev libcap2-bin \
  pkg-config linux-tools-common linux-tools-generic
```

What each provides (the build fails with a clear error if one is missing):

| Package | Provides |
| --- | --- |
| `build-essential` | GCC 13 / `g++` (C++20) |
| `cmake` (≥ 3.20), `ninja-build` | the build system |
| `clang-18` | `-target bpf` compile of `bpf/*.c` (BPF object pipeline, ADR-0013) |
| `clang-tidy-18` | the naming gate `scripts/verify.sh` runs (`readability-identifier-naming` over `src/` + `include/`, ADR-0014/0017) |
| `libbpf-dev` | `bpf/libbpf.h` + `libbpf.so` (stream consumer) |
| `libelf-dev`, `zlib1g-dev` | libbpf's own link deps |
| `libcap-dev`, `libcap2-bin` | `getcap` / `setcap` for the privileged tier |
| `linux-tools-common` + `linux-tools-generic` | `bpftool` (`gen skeleton`); `-generic` pulls the version-matching binary |
| `pkg-config` | dependency discovery |

The BPF programs need a kernel with **BTF** (`CONFIG_DEBUG_INFO_BTF=y`); every
stock Ubuntu kernel ships it. `synsight-cli check` reports whether the host can
support the stream.

`openspec` is **optional**: it is not needed to build, run tests, or run the
CLI. `scripts/verify.sh` runs its spec-validation step only when `openspec` is
installed, and skips it (with a notice) otherwise. Install it only if you want
the spec-validation step and the spec workflow:

```sh
npm install -g @fission-ai/openspec
```

## 2. Clone and build (unprivileged, Linux)

```sh
git clone git@github.com:ilia-godunov/synsight.git
cd synsight
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

This produces `build/libsynsight.a` (with the embedded BPF objects), the
`build/synsight-cli` executable, the BPF skeletons under `build/bpf/`, and all
the test binaries. No privileges needed.

## 3. Test (Linux)

The hermetic suite (fake platform backend, no privileges, no kernel):

```sh
ctest --test-dir build --output-on-failure
```

Or the repository's definition of "green" — build + BPF smoke compile + tests,
plus spec validation when `openspec` is installed:

```sh
scripts/verify.sh
```

The capability-gated e2e tests are `DISABLED` in the default configuration, so
`ctest` with no arguments and `verify.sh` both run only the hermetic suite.

## 4. Try the CLI (unprivileged, Linux)

```sh
./build/synsight-cli --version
./build/synsight-cli check          # per-subsystem support, no session started
./build/synsight-cli snapshot       # point-in-time view, human-readable
./build/synsight-cli snapshot --json
```

`check` and `snapshot` need no capabilities. Machine data goes to stdout,
diagnostics to stderr; exit codes are 0 (success), 1 (operational failure),
2 (usage), 3 (unsupported host/privileges).

## 5. The privileged tier (stream, Linux)

The stream needs the capability set
`cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace` on the
build-tree binaries (ADR-0005). Grant it with `sudo setcap` directly:

```sh
sudo setcap cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace+ep \
  build/synsight-cli build/e2e/test_stream_e2e build/bench/synsight-bench
getcap build/synsight-cli   # confirms the set
```

> The repository's `scripts/apply-caps.sh` wraps the same `setcap` in a
> docker/`nsenter` helper that is specific to the development host (its `sudo`
> needs a password). On a machine where you have `sudo`, run `setcap` directly
> with the set above — it is the identical operation on the identical binaries.
> Capabilities are **dropped on relink**, so re-apply after every rebuild.

Then:

```sh
./build/synsight-cli check                        # now reports the stream as supported
./build/synsight-cli monitor --duration 5         # stream events to stdout, exit 0
./build/synsight-cli sync --window 5              # start_sync + agreement report
```

And the capability-tagged e2e suite:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DSYNSIGHT_PRIVILEGED_TESTS=ON
cmake --build build
sudo setcap cap_bpf,cap_perfmon,cap_net_admin,cap_dac_read_search,cap_sys_ptrace+ep \
  build/synsight-cli build/e2e/test_stream_e2e build/bench/synsight-bench
ctest --test-dir build -L privileged --output-on-failure
```

`scripts/run-tagged-tests.sh` performs those last four steps, but its
`apply-caps.sh` step uses the host-specific docker helper — on a fresh machine,
run the four commands above instead.

## 6. Release build and install (Linux, optional)

```sh
scripts/build-release.sh                 # Release build of lib + CLI in build-rel/
cmake --install build-rel --prefix "$HOME/synsight-install"
"$HOME/synsight-install/bin/synsight-cli" --version
```

The install ships the 8 public headers, `libsynsight.a`, `synsight-cli`, and
`LICENSE` / `NOTICE` / `COPYING.GPL-2.0`. A consumer links
`-lsynsight -lbpf -pthread`.

## 7. Building on Windows (MSVC)

Windows 10 version 1809+ / Server 2019+ (build 17763) is supported for the
point-in-time **snapshot** backend via the IP Helper API (ADR-0018) and, since
`windows-v2`, the live ETW event stream — gated on elevation (design.md
Decision 5). An elevated process runs the stream in `monitor` / `sync`; an
unelevated one exits 3 with a stderr diagnostic naming the stream absence
before a session starts; `check` reports the stream truth per elevation.

### Prerequisites

- Visual Studio Build Tools (or Visual Studio) with the **MSVC C++ build
  tools** workload and a Windows 10 SDK. The 1809 / build 17763 floor is the
  support boundary (ADR-0018); the `windows-latest` CI runner supplies a
  current SDK.
- CMake ≥ 3.20 and Ninja on `PATH`.
- A Visual Studio Developer Command Prompt/PowerShell, or the CI job's
  `ilammy/msvc-dev-cmd@v1` action, so the MSVC compiler and SDK environment
  are loaded. The toolchain is MSVC + Ninja; clang-cl and mingw are not
  supported (ADR-0018).
- No libbpf, clang, bpftool or Linux headers are needed: the Linux backend
  and BPF pipeline are gated out under the CMake `WIN32` variable, and the
  Windows library links the Windows system libraries `iphlpapi`, `mincore`,
  `advapi32`, `tdh` and `powrprof` (`advapi32` for the ETW session/consumer
  APIs, `tdh` for the TDH schema compiler (`windows-v2` Decision 3), `powrprof`
  for the resume re-anchor notification; `windows-v2` task 3.4).

### Configure, build and test

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DSYNSIGHT_PRIVILEGED_TESTS=OFF
cmake --build build
ctest --test-dir build --output-on-failure
```

This produces `build\synsight.lib`, `build\synsight-cli.exe` and the test
binaries. The hermetic suite — the platform-independent core tests, the pure
IP Helper parser tests, the pure ETW decoder/clock/state-machine/cache tests
and the platform-independent CLI formatter and probe-mapping tests — needs no
privileges. `SYNSIGHT_PRIVILEGED_TESTS=OFF` matches `scripts/verify.sh` and
the CI job.

The `.github/workflows/ci.yml` `windows` job runs exactly those three commands
on `windows-latest` with MSVC + Ninja and then runs elevation-adaptive CLI
smoke steps. `check --json` asserts the snapshot record and the stream
record's consistency (`supported` true with no `reason`, or false with
`InsufficientPrivileges`); `snapshot --json` checks the JSONL shape.
`monitor --duration 1` and `sync --window 1` run the stream when the measured
stream record says supported (the hosted runner is elevated) — asserting exit
0 and the start note — and otherwise assert the unelevated refusal (exit 3,
stderr naming the stream, stdout empty). When the runner is elevated, a
best-effort `runas /trustlevel:0x20000` step probes `check --json` under the
restricted token. `runas` cannot de-elevate UAC on GitHub-hosted runners (the
child token stays elevated), so the step skips with a warning naming that
limitation. The unelevated refusal assertions — `check --json` stream
`supported=false` with `reason=InsufficientPrivileges`, and `monitor
--duration 1` exiting 3 with empty stdout and stderr naming the stream — run
only if the probe reports a genuinely unelevated token; the unelevated exit-3
behaviour is verified live in task 4.3, not CI. A failed or unmeasurable runas
probe is a warning, not a gate.
When green, the job proves that the platform-free core, the pure IP Helper/ETW
parsers and the CLI compile under MSVC, that the platform-independent
hermetic tests pass, and that the CLI's Windows command contract holds at the
runner's elevation. It does **not** prove live Win32 API behaviour — IP Helper table contents,
token elevation, `OpenProcess` + `QueryFullProcessImageNameW` attribution and
the exact unelevated table-class behaviour were verified in windows-v1 task
4.3; live ETW event content is verified in windows-v2 tasks 4.3/4.4 on the
owner's real Windows machines.

### What works on Windows

```powershell
.\build\synsight-cli.exe check
.\build\synsight-cli.exe check --json
.\build\synsight-cli.exe snapshot
.\build\synsight-cli.exe snapshot --json
```

- `check` reports `snapshot` supported, and `stream` supported when the
  process holds an elevated (Administrator) token and unsupported with reason
  `InsufficientPrivileges` otherwise (the reason now means "the stream needs
  an elevated token" — windows-v2 design.md Decision 5). The human output
  also reports the measured elevation and IP Helper availability. Exit code 0;
  stderr stays empty.
- `snapshot` emits the current connection set in the same human and JSONL
  shapes as Linux. The OWNER_PID table classes return the full connection
  table at both elevation levels (ADR-0020); the unelevated-vs-elevated
  difference is attribution only — unelevated foreign-process rows carry
  `completeness:1` (`AccessDenied`) with an empty path, and TIME_WAIT rows
  carry pid 0 with `completeness:2` (`ProcessExited`). Enrichment failures
  mark the record incomplete (`completeness`) instead of dropping it (SS-2;
  ADR-0020 keeps this unchanged from ADR-0018). UDP rows are bound endpoints
  with a zero remote endpoint, because the IP Helper OWNER_PID UDP tables
  carry no remote address.
- `monitor` and `sync` run the ETW event stream when the process is
  elevated, reporting events in the same shapes as Linux. An unelevated
  process exits 3 with a stderr diagnostic naming the stream absence and the
  elevation requirement (`InsufficientPrivileges`; `start_stream()` stops any
  partial session before returning, so no session is left running). The
  shared monitor/sync path opens `--trace-file` before calling `start()`, as
  on Linux, so an unelevated `--trace-file` run creates or truncates that
  file before the refusal; without `--trace-file` nothing is written before
  the refusal. Live stream behaviour is verified live; see `windows-v2`
  tasks 4.3/4.4.

## Gotchas

The gotchas below are Linux-specific except where noted.

- **Build on a real filesystem** (ext4/xfs/btrfs). File capabilities need xattr
  support; a network mount or a `nosuid` mount silently drops them and the
  privileged tier will report `InsufficientPrivileges`.
- **`libbpf.so` at runtime.** The CLI links libbpf dynamically; `libbpf1` is
  installed as a dependency of `libbpf-dev`.
- **Kernel.** The pinned `bpf/vmlinux.h` targets kernel 6.8; CO-RE field probes
  degrade optional fields explicitly. The tested reference is Ubuntu 24.04 /
  kernel 6.8.0-155.
