# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
# Single source of truth for the SynSight version. It is projected into the
# build as the SYNSIGHT_VERSION compile definition below and returned by
# synsight::version(); no other file hard-codes the version string.
project(synsight VERSION 0.3.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

# GNU install directory variables (CMAKE_INSTALL_INCLUDEDIR/LIBDIR/BINDIR/
# DOCDIR), used by the INSTALL_INTERFACE include path and the install rules.
include(GNUInstallDirs)

# Static library — platform-independent engine, the platform backend behind
# the platform seam (ADR-0007), plus (Linux) the embedded BPF skeleton (BPF
# object pipeline below, design.md Decision 7 / ADR-0013).
add_library(synsight STATIC
  src/core/address_classifier.cpp
  src/core/bounded_event_queue.cpp
  src/core/diagnostics_ring.cpp
  src/core/dispatcher.cpp
  src/core/monitor.cpp
  src/core/monitor_config.cpp
  src/core/monitor_impl.cpp
  src/core/platform_backend.cpp
  src/core/placeholder.cpp
  src/core/sync_merge.cpp
  src/core/tracker.cpp
  src/core/udp_expiry_timer.cpp
  # Platform-free Windows IP Helper table decoder (design.md Decision 7):
  # compiles unconditionally on every platform and is unit-tested on Linux CI.
  src/windows10/iphlp_parse.cpp
  # Platform-free ETW layout-plan model and plan-executing payload parser plus
  # clock conversion (windows-v2 slice 1; tasks 1.1/1.3 rewritten onto the
  # TDH-schema-compiled EventLayoutPlan model, design.md Decision 3): compile
  # unconditionally on every platform and are unit-tested on Linux CI.
  src/windows10/etw_payload_parser.cpp
  src/windows10/etw_clock.cpp
  # windows-v2 slice 2: shared process identity quantisation, connection state
  # machine, process cache + temporal join, and pipeline composition (tasks
  # 2.1-2.3). Platform-free, unit-tested on Linux CI.
  src/windows10/process_identity.cpp
  src/windows10/etw_state_machine.cpp
  src/windows10/etw_process_cache.cpp
  src/windows10/etw_pipeline.cpp
  # windows-v2 slice 3 (task 3.3): the pure ETW housekeeping predicates — the
  # anchor double-read agreement check and the re-anchor decision (periodic
  # cadence + suspend-episode detection). Platform-free, unit-tested on Linux
  # CI. The ETW transport and stream source (etw_transport.cpp,
  # etw_stream_source.cpp) are Windows-only and live in the WIN32 block below.
  src/windows10/etw_housekeeping.cpp
)
if(WIN32)
  # Windows 10 backend + the Windows clock primitives (design.md Decisions
  # 5-7). The clock selection is link-time, by source list (Decision 5):
  # src/core/clock.cpp is the Linux definition and is not compiled here.
  # src/windows10/ splits pure (Linux-tested) from transport (Windows-only),
  # mirroring windows-v1: the pure ETW decoders, clock conversion, state
  # machine, cache, pipeline and housekeeping predicates compile on every
  # host; the transport TUs below — the ETW session (windows-v2 tasks
  # 3.1-3.3), the stream source, the IP Helper transport, the clock
  # primitives, the backend and the probe — are WIN32-only.
  target_sources(synsight PRIVATE
    src/windows10/clock_win32.cpp
    src/windows10/iphlp_transport.cpp
    src/windows10/etw_transport.cpp
    src/windows10/etw_stream_source.cpp
    # TDH schema compiler (design.md Decision 3): Windows-only, its body is
    # wrapped in _WIN32 so the TU is empty on non-Windows hosts.
    src/windows10/tdh_schema_compiler.cpp
    src/windows10/windows10_backend.cpp
    src/windows10/windows10_probe.cpp
  )
else()
  # Linux backend + the Linux clock definitions (design.md Decision 5:
  # link-time selection by source list, no _WIN32 in core).
  target_sources(synsight PRIVATE
    src/core/clock.cpp
    src/linux/bpf_loader.cpp
    src/linux/bpf_stream.cpp
    src/linux/linux_backend.cpp
    src/linux/netlink_diag.cpp
    src/linux/proc_walk.cpp
    src/linux/stream_attribution.cpp
    src/linux/stream_event.cpp
  )
endif()
target_include_directories(synsight PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_include_directories(synsight PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src/core
  ${CMAKE_CURRENT_SOURCE_DIR}/src/linux
  ${CMAKE_CURRENT_SOURCE_DIR}/bpf  # synsight_bpf.h: the shared wire format
)
if(WIN32)
  # platform_backend.cpp includes "windows10_backend.hpp" by bare name under
  # _WIN32 (design.md Decision 6); src/windows10 must be on the include path.
  target_include_directories(synsight PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/windows10)
endif()
if(MSVC)
  target_compile_options(synsight PRIVATE /W4)
else()
  target_compile_options(synsight PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Project the project() VERSION into the library as a string literal macro.
# The quotes are part of the definition so the preprocessor sees a string
# literal (verified by synsight-cli --version and a consumer link check).
target_compile_definitions(synsight PRIVATE
  SYNSIGHT_VERSION="${PROJECT_VERSION}"
)

# The engine runs session threads (collector, dispatcher, timer); consumers
# of the static library need the threading runtime too.
find_package(Threads REQUIRED)
target_link_libraries(synsight PUBLIC Threads::Threads)

# The Windows backend links the IP Helper API (design.md Decision 7),
# mincore (QueryInterruptTime, clock_win32.cpp), advapi32 (the ETW session
# and consumer APIs: StartTrace / EnableTraceEx2 / OpenTrace / ProcessTrace /
# ControlTrace, windows-v2 task 3.4), tdh (TdhGetManifestEventInformation /
# TdhGetEventInformation, windows-v2 Decision 3 schema compiler) and powrprof
# (PowerSettingRegisterNotification for the resume re-anchor, windows-v2
# design.md Decision 1 refinement 2): Windows system libraries, no third-party
# dependency.
# DEVIATION from the task-3.4 text ("advapi32 linked"): the resume re-anchor
# the design names — PowerSettingRegisterNotification — lives in
# PowrProf.dll, so powrprof is linked alongside advapi32.
if(WIN32)
  target_link_libraries(synsight PRIVATE iphlpapi mincore advapi32 tdh powrprof)
endif()

# Everything below is Linux-only (design.md Decision 7): libbpf, clang-18,
# bpftool and the BPF object pipeline do not exist on the MSVC Windows job.
if(NOT WIN32)
  # The Linux stream consumer (slice 4) links libbpf (BSD-2-Clause system
  # dependency per ADR-0002); static-library consumers inherit the link dep.
  find_library(SYNSIGHT_LIBBPF_LIB NAMES bpf REQUIRED)
  target_link_libraries(synsight PRIVATE ${SYNSIGHT_LIBBPF_LIB})

  # --- BPF object pipeline (design.md Decision 7; ADR-0002, ADR-0013) -------
  # bpf/*.c (GPL-2.0-only C) is compiled by clang-18 for the BPF target;
  # bpftool generates one C skeleton header per object; a generated
  # link-anchor TU includes the skeletons so the embedded object bytes and the
  # loader glue are linked into libsynsight.a. No runtime .o, no on-target
  # compiler (ADR-0013). The real BPF programs arrive with task 4.1.
  find_program(SYNSIGHT_BPF_CLANG NAMES clang-18 clang REQUIRED)
  find_program(SYNSIGHT_BPFTOOL NAMES bpftool REQUIRED)
  find_path(SYNSIGHT_LIBBPF_INCLUDE_DIR bpf/libbpf.h REQUIRED)

  file(GLOB SYNSIGHT_BPF_SOURCES CONFIGURE_DEPENDS
       "${CMAKE_CURRENT_SOURCE_DIR}/bpf/*.c")
  set(SYNSIGHT_BPF_VMLINUX_H "${CMAKE_CURRENT_SOURCE_DIR}/bpf/vmlinux.h")

  set(SYNSIGHT_BPF_OUT "${CMAKE_CURRENT_BINARY_DIR}/bpf")
  file(MAKE_DIRECTORY "${SYNSIGHT_BPF_OUT}")

  set(SYNSIGHT_BPF_SKELETONS "")
  set(SYNSIGHT_BPF_ANCHOR_INCLUDES "")
  foreach(bpf_source IN LISTS SYNSIGHT_BPF_SOURCES)
    get_filename_component(bpf_name "${bpf_source}" NAME_WE)
    set(bpf_object "${SYNSIGHT_BPF_OUT}/${bpf_name}.bpf.o")
    set(bpf_skeleton "${SYNSIGHT_BPF_OUT}/${bpf_name}.skel.h")

    add_custom_command(
      OUTPUT "${bpf_object}"
      COMMAND "${SYNSIGHT_BPF_CLANG}" -target bpf -g -O2 -D__TARGET_ARCH_x86
              -I"${CMAKE_CURRENT_SOURCE_DIR}/bpf"
              -c "${bpf_source}" -o "${bpf_object}"
      DEPENDS "${bpf_source}" "${SYNSIGHT_BPF_VMLINUX_H}"
      VERBATIM
      COMMENT "BPF: clang -target bpf ${bpf_name}"
    )

    # bpftool gen skeleton writes to stdout only, hence the shell redirect.
    # The generated C identifiers get the "_skel" suffix: a skeleton named
    # "synsight" would collide with the synsight namespace of the library it
    # links into.
    add_custom_command(
      OUTPUT "${bpf_skeleton}"
      COMMAND sh -c "\"${SYNSIGHT_BPFTOOL}\" gen skeleton \"${bpf_object}\" name \"${bpf_name}_skel\" > \"${bpf_skeleton}\""
      DEPENDS "${bpf_object}"
      VERBATIM
      COMMENT "BPF: bpftool gen skeleton ${bpf_name}"
    )

    list(APPEND SYNSIGHT_BPF_SKELETONS "${bpf_skeleton}")
    string(APPEND SYNSIGHT_BPF_ANCHOR_INCLUDES
           "#include \"${bpf_name}.skel.h\"\n")
  endforeach()

  # Link-anchor TU, generated into the build tree (GPL-2.0-only: it embeds
  # the GPL-2.0-only BPF object bytes, ADR-0002). Referencing the skeleton
  # loaders forces the bytes and loader glue into libsynsight.a; the real
  # consumer arrives with task 4.1 (src/linux/) and replaces this anchor.
  set(SYNSIGHT_BPF_ANCHOR "${SYNSIGHT_BPF_OUT}/skeleton_anchor.cpp")
  file(WRITE "${SYNSIGHT_BPF_ANCHOR}"
  [=[// SPDX-License-Identifier: GPL-2.0-only
// Generated by CMakeLists.txt (BPF object pipeline, design.md Decision 7).
// Link anchor: referencing the skeleton loaders forces the embedded BPF
// object bytes and the loader glue into libsynsight.a (ADR-0013: no runtime
// .o, no on-target compiler). The real consumer arrives with task 4.1.
]=])
  file(APPEND "${SYNSIGHT_BPF_ANCHOR}" "${SYNSIGHT_BPF_ANCHOR_INCLUDES}")
  file(APPEND "${SYNSIGHT_BPF_ANCHOR}"
  "extern \"C\" void synsight_bpf_skeleton_link_anchor() {\n")
  foreach(bpf_source IN LISTS SYNSIGHT_BPF_SOURCES)
    get_filename_component(bpf_name "${bpf_source}" NAME_WE)
    file(APPEND "${SYNSIGHT_BPF_ANCHOR}"
  "  struct ${bpf_name}_skel* ${bpf_name}_skel = ${bpf_name}_skel__open();\n"
  "  if (${bpf_name}_skel != nullptr) {\n"
  "    ${bpf_name}_skel__destroy(${bpf_name}_skel);\n"
  "  }\n")
  endforeach()
  file(APPEND "${SYNSIGHT_BPF_ANCHOR}" "}\n")

  set_source_files_properties("${SYNSIGHT_BPF_ANCHOR}" PROPERTIES
    OBJECT_DEPENDS "${SYNSIGHT_BPF_SKELETONS}")
  target_sources(synsight PRIVATE "${SYNSIGHT_BPF_ANCHOR}")
  target_include_directories(synsight PRIVATE
    "${SYNSIGHT_BPF_OUT}" "${SYNSIGHT_LIBBPF_INCLUDE_DIR}")

  # The `bpf` target builds the BPF objects and generates the skeletons; it is
  # part of the default build so the pipeline runs on every `cmake --build`.
  add_custom_target(bpf ALL DEPENDS ${SYNSIGHT_BPF_SKELETONS})
endif()

# CLI front end (poc-v1 slice 5; windows-v1 slice 4): check, snapshot,
# monitor, sync — a thin adapter over the public API (SS-12, SS-13,
# design.md Decision 10). The Windows probe split has landed (design.md
# Decision 6): under _WIN32 src/cli.cpp calls windows10::probe_windows10()
# and runs monitor/sync on an elevated token (refusing unelevated with exit
# 3), so the target builds on both hosts.
add_executable(synsight-cli src/cli.cpp)
target_link_libraries(synsight-cli PRIVATE synsight)
target_include_directories(synsight-cli PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_SOURCE_DIR}/src/windows10
)
if(MSVC)
  target_compile_options(synsight-cli PRIVATE /W4)
else()
  target_compile_options(synsight-cli PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Tests. Unit tests are hermetic and need no privileges (SS-15, ADR-0007):
# they run the core against a fake PlatformBackend, with no kernel and no
# capabilities.
enable_testing()

# Capability-tagged suite gate (task 6.2, ADR-0005). OFF (the default, pinned
# by scripts/verify.sh): the capability-gated e2e tests are registered but
# DISABLED, so `ctest` with no arguments runs only the hermetic suite and
# needs no privileges (ADR-0005, task 6.1). ON (set by
# scripts/run-tagged-tests.sh): they are registered enabled with the
# `privileged` label and run as the tagged suite via `ctest -L privileged`,
# after scripts/apply-caps.sh grants the capability set.
option(SYNSIGHT_PRIVILEGED_TESTS
  "Register capability-gated e2e tests enabled, tagged `privileged`" OFF)

# One executable per test file, registered as unit.<name>.
function(synsight_add_unit_test name)
  add_executable(${name} tests/unit/${name}.cpp)
  target_link_libraries(${name} PRIVATE synsight)
  target_include_directories(${name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/core
    ${CMAKE_CURRENT_SOURCE_DIR}/src/linux
    ${CMAKE_CURRENT_SOURCE_DIR}/src/windows10
    ${CMAKE_CURRENT_SOURCE_DIR}/bpf  # synsight_bpf.h via stream_event.hpp
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit
  )
  add_test(NAME unit.${name} COMMAND ${name})
endfunction()

# One executable per e2e test file, registered as e2e.<name>. The slice-3
# snapshot e2e is unprivileged and runs in the default suite; capability-gated
# e2e tests are tagged by LABEL here and excluded by default when they land
# with task 6.2 (ADR-0005). The binaries live under <build>/e2e/ so
# scripts/apply-caps.sh's path patterns name them (ADR-0005, task 1.3).
function(synsight_add_e2e_test name)
  add_executable(${name} tests/e2e/${name}.cpp)
  target_link_libraries(${name} PRIVATE synsight)
  target_include_directories(${name} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src/core
    ${CMAKE_CURRENT_SOURCE_DIR}/src/linux
    ${CMAKE_CURRENT_SOURCE_DIR}/bpf  # synsight_bpf.h via stream_event.hpp
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit
  )
  set_target_properties(${name} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/e2e")
  add_test(NAME e2e.${name} COMMAND ${name})
  set_tests_properties(e2e.${name} PROPERTIES LABELS e2e)
endfunction()

# Capability-gated e2e test (ADR-0005): the binary gets the capability set
# from scripts/apply-caps.sh. Tagged `privileged` (task 6.2): disabled in the
# default configuration, so `ctest` with no arguments runs only the hermetic
# suite; enabled and selected by `ctest -L privileged` when
# SYNSIGHT_PRIVILEGED_TESTS is ON (scripts/run-tagged-tests.sh).
function(synsight_add_privileged_e2e_test name)
  synsight_add_e2e_test(${name})
  if(SYNSIGHT_PRIVILEGED_TESTS)
    set_tests_properties(e2e.${name} PROPERTIES LABELS "e2e;privileged")
  else()
    set_tests_properties(e2e.${name} PROPERTIES DISABLED TRUE LABELS "e2e;privileged")
  endif()
endfunction()

synsight_add_unit_test(placeholder_test)
synsight_add_unit_test(test_bounded_event_queue)
if(NOT WIN32)
  # <unistd.h>: the diagnostics pid assertion calls ::getpid().
  synsight_add_unit_test(test_diagnostics)
endif()
synsight_add_unit_test(test_tracker)
synsight_add_unit_test(test_address_classifier)
synsight_add_unit_test(test_dispatcher)
synsight_add_unit_test(test_udp_expiry_timer)
synsight_add_unit_test(test_monitor_lifecycle)
synsight_add_unit_test(test_initial_sync)
synsight_add_unit_test(test_monitor_slow_callback)
synsight_add_unit_test(test_clock_anchor)
synsight_add_unit_test(test_udp_idle_timeout)
if(NOT WIN32)
  # <linux/inet_diag.h>: SOCK_DIAG fixture constants.
  synsight_add_unit_test(test_netlink_diag_parser)
endif()
synsight_add_unit_test(test_iphlp_parse_tcp)
synsight_add_unit_test(test_iphlp_parse_udp)
synsight_add_unit_test(test_iphlp_parse_helpers)
# windows-v2 slice 1: platform-free ETW decoders and clock conversion (tasks
# 1.1-1.3); no platform headers, so they run on both hosts.
synsight_add_unit_test(test_etw_parse)
synsight_add_unit_test(test_etw_clock)
synsight_add_unit_test(test_etw_process_parse)
# windows-v2 slice 2: platform-free connection state machine, process cache
# and attribution pipeline (tasks 2.1-2.3); no platform headers, both hosts.
synsight_add_unit_test(test_etw_state_machine)
synsight_add_unit_test(test_etw_process_cache)
synsight_add_unit_test(test_etw_attribution)
# windows-v2 slice 3: platform-free ETW housekeeping predicates — anchor
# double-read agreement and re-anchor decision (task 3.3); no platform
# headers, both hosts.
synsight_add_unit_test(test_etw_housekeeping)
# windows-v1 slice 4: platform-independent CLI address formatter (design.md
# Decision 6); no POSIX headers, so it runs on both hosts.
synsight_add_unit_test(test_cli_format_address)
# windows-v2 task 4.1: pure elevation → stream-support mapping (design.md
# Decision 5) and the CLI stream refusal wording; no POSIX headers, both hosts.
synsight_add_unit_test(test_windows10_probe)
if(NOT WIN32)
  # <sys/stat.h>, <unistd.h>: fixture /proc tree with symlinks and ::getpid().
  synsight_add_unit_test(test_proc_walk)
  # <arpa/inet.h>, <sys/socket.h>: opens real POSIX sockets and walks /proc.
  synsight_add_unit_test(test_snapshot_independent_of_session)
endif()
# Header-only helpers with no platform dependency, despite living under
# src/linux/: kept registered on both hosts for parity.
synsight_add_unit_test(test_lost_counter)
synsight_add_unit_test(test_bpf_grade)
if(NOT WIN32)
  # <sys/stat.h>, <unistd.h>: fixture /proc tree for stream attribution.
  synsight_add_unit_test(test_stream_attribution)
  # <netinet/tcp.h>: TCP state constants (plus <unistd.h>).
  synsight_add_unit_test(test_stream_event_decode)
endif()
synsight_add_unit_test(test_partial_capability_session)
if(NOT WIN32)
  # <sys/resource.h>: getrusage(RUSAGE_SELF) for the RSS invariant.
  synsight_add_unit_test(test_nfr_invariants)
endif()
if(NOT WIN32)
  # <poll.h>, <unistd.h>: POSIX sockets + real SOCK_DIAG /proc snapshot.
  synsight_add_e2e_test(test_snapshot_e2e)
  # <sys/wait.h>, <unistd.h>: privileged BPF stream e2e (Linux-only).
  synsight_add_privileged_e2e_test(test_stream_e2e)
endif()

# CLI test scripts (poc-v1 slice 5). The hermetic one runs in the default
# suite without capabilities; the privileged one needs the capability set
# (ADR-0005) and joins the capability-tagged suite (task 6.2): disabled in
# the default configuration, enabled with the `privileged` label when
# SYNSIGHT_PRIVILEGED_TESTS is ON.
# Linux-only: the test scripts are bash with jq/python3 and assert the Linux
# probe/snapshot surfaces; the Windows CLI smoke steps live in the windows CI
# job (.github/workflows/ci.yml).
if(NOT WIN32)
  add_test(NAME cli.hermetic
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/test_cli.sh
            $<TARGET_FILE:synsight-cli>)
  add_test(NAME cli.privileged
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/scripts/test_cli_privileged.sh
            $<TARGET_FILE:synsight-cli>)
  if(SYNSIGHT_PRIVILEGED_TESTS)
    set_tests_properties(cli.privileged PROPERTIES LABELS "e2e;privileged")
  else()
    set_tests_properties(cli.privileged PROPERTIES DISABLED TRUE LABELS "e2e;privileged")
  endif()
endif()

# Bench: the load generator and the NFR measurement harness (poc-v1 tasks
# 7.1/7.2, design.md Decision 11, ADR-0006). One binary, two modes:
#   synsight-bench generate  — synthetic outbound load, reconciled against
#                              delivered + dropped (ADR-0006's invariant);
#   synsight-bench measure   — the six NFR metrics over defined windows, with
#                              the protocol written beside the numbers
#                              (SS-17: no target values asserted).
# The binary lives under <build>/bench/ so scripts/apply-caps.sh names it
# (ADR-0005, task 1.3) — the stream needs the capability set.
# Linux-only: bench/synsight_bench.cpp includes <arpa/inet.h>, <netinet/in.h>,
# <sys/resource.h>, <sys/socket.h>, <sys/utsname.h> and <unistd.h>.
if(NOT WIN32)
  add_executable(synsight-bench bench/synsight_bench.cpp)
  target_link_libraries(synsight-bench PRIVATE synsight)
  target_compile_options(synsight-bench PRIVATE -Wall -Wextra -Wpedantic)
  set_target_properties(synsight-bench PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bench")
endif()

# --- Installation (poc-v1 packaging) ----------------------------------------
# User-space install surface only (SS-16, ADR-0002):
#   * public headers from include/synsight/ (the complete public API; no
#     platform headers, no generated BPF skeleton headers),
#   * libsynsight.a (the static library with the embedded BPF objects),
#   * synsight-cli,
#   * LICENSE and NOTICE in the doc dir (NOTICE explains the two-license split,
#     ADR-0002 Consequences).
# Never installed: tests, benchmarks, bpf/ sources or generated bpf/*.skel.h
# headers. No install rule grants capabilities or setuid bits: capabilities
# are applied only to build-tree binaries by scripts/apply-caps.sh (ADR-0005).
#
# Release build recipe (kept out of the README by design):
#   scripts/build-release.sh          # Release configure + build in build-rel/
#   cmake --install build-rel --prefix <prefix>
# scripts/verify.sh remains the Debug hermetic definition of green.

set(SYNSIGHT_PUBLIC_HEADERS
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/connection.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/diagnostics.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/error_code.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/monitor.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/monitor_config.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/network_event.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/synsight.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/include/synsight/version.hpp"
)

install(FILES ${SYNSIGHT_PUBLIC_HEADERS}
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/synsight")

install(TARGETS synsight
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")

install(TARGETS synsight-cli
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")

install(FILES
  "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE"
  "${CMAKE_CURRENT_SOURCE_DIR}/NOTICE"
  "${CMAKE_CURRENT_SOURCE_DIR}/COPYING.GPL-2.0"
  DESTINATION "${CMAKE_INSTALL_DOCDIR}")
