# Building and testing SynSight on another Ubuntu machine

How to build `libsynsight` + `synsight-cli` and run the test suites from a
clean checkout. Written against the state of the repository at `poc-v1`
completion; the tested reference is Ubuntu 24.04 on kernel
`6.8.0-155-generic`, amd64.

Two privilege tiers exist by design (ADR-0005, ADR-0010):

- **Unprivileged** — build, the whole hermetic test suite, and the CLI's
  `check` / `snapshot` commands. No root, no capabilities.
- **Capability-gated** — the event stream: `monitor`, `sync`, and the
  `privileged` e2e tests. These load and attach eBPF programs, which stock
  Ubuntu forbids unprivileged (`unprivileged_bpf_disabled = 2`).

Everything through the capability-gated tier is optional for building and
trying the project; it is only needed to exercise the live stream.

## 1. Install the toolchain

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

## 2. Clone and build (unprivileged)

```sh
git clone git@github.com:ilia-godunov/synsight.git
cd synsight
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

This produces `build/libsynsight.a` (with the embedded BPF objects), the
`build/synsight-cli` executable, the BPF skeletons under `build/bpf/`, and all
the test binaries. No privileges needed.

## 3. Test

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

## 4. Try the CLI (unprivileged)

```sh
./build/synsight-cli --version
./build/synsight-cli check          # per-subsystem support, no session started
./build/synsight-cli snapshot       # point-in-time view, human-readable
./build/synsight-cli snapshot --json
```

`check` and `snapshot` need no capabilities. Machine data goes to stdout,
diagnostics to stderr; exit codes are 0 (success), 1 (operational failure),
2 (usage), 3 (unsupported host/privileges).

## 5. The privileged tier (stream)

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

## 6. Release build and install (optional)

```sh
scripts/build-release.sh                 # Release build of lib + CLI in build-rel/
cmake --install build-rel --prefix "$HOME/synsight-install"
"$HOME/synsight-install/bin/synsight-cli" --version
```

The install ships the 8 public headers, `libsynsight.a`, `synsight-cli`, and
`LICENSE` / `NOTICE` / `COPYING.GPL-2.0`. A consumer links
`-lsynsight -lbpf -pthread`.

## Gotchas

- **Build on a real filesystem** (ext4/xfs/btrfs). File capabilities need xattr
  support; a network mount or a `nosuid` mount silently drops them and the
  privileged tier will report `InsufficientPrivileges`.
- **`libbpf.so` at runtime.** The CLI links libbpf dynamically; `libbpf1` is
  installed as a dependency of `libbpf-dev`.
- **Kernel.** The pinned `bpf/vmlinux.h` targets kernel 6.8; CO-RE field probes
  degrade optional fields explicitly. The tested reference is Ubuntu 24.04 /
  kernel 6.8.0-155.
