# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
# Single source of truth for the SynSight version. It is projected into the
# build as the SYNSIGHT_VERSION compile definition below and returned by
# synsight::version(); no other file hard-codes the version string.
project(synsight VERSION 0.1.2 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

# GNU install directory variables (CMAKE_INSTALL_INCLUDEDIR/LIBDIR/BINDIR/
# DOCDIR), used by the INSTALL_INTERFACE include path and the install rules.
include(GNUInstallDirs)

# Static library — platform-independent engine, the Linux backend behind the
# platform seam (ADR-0007), plus the embedded BPF skeleton (BPF object pipeline
# below, design.md Decision 7 / ADR-0013).
add_library(synsight STATIC
  src/core/address_classifier.cpp
  src/core/bounded_event_queue.cpp
  src/core/clock.cpp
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
  src/linux/bpf_loader.cpp
  src/linux/bpf_stream.cpp
  src/linux/linux_backend.cpp
  src/linux/netlink_diag.cpp
  src/linux/proc_walk.cpp
  src/linux/stream_attribution.cpp
  src/linux/stream_event.cpp
  # Platform-free Windows IP Helper table decoder (design.md Decision 7):
  # compiles unconditionally on every platform and is unit-tested on Linux CI.
  src/windows10/iphlp_parse.cpp
)
target_include_directories(synsight PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_include_directories(synsight PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/src/core
  ${CMAKE_CURRENT_SOURCE_DIR}/src/linux
  ${CMAKE_CURRENT_SOURCE_DIR}/bpf  # synsight_bpf.h: the shared wire format
)
target_compile_options(synsight PRIVATE -Wall -Wextra -Wpedantic)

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

# The Linux stream consumer (slice 4) links libbpf (BSD-2-Clause system
# dependency per ADR-0002); static-library consumers inherit the link dep.
find_library(SYNSIGHT_LIBBPF_LIB NAMES bpf REQUIRED)
target_link_libraries(synsight PRIVATE ${SYNSIGHT_LIBBPF_LIB})

# --- BPF object pipeline (design.md Decision 7; ADR-0002, ADR-0013) ---------
# bpf/*.c (GPL-2.0-only C) is compiled by clang-18 for the BPF target; bpftool
# generates one C skeleton header per object; a generated link-anchor TU
# includes the skeletons so the embedded object bytes and the loader glue are
# linked into libsynsight.a. No runtime .o, no on-target compiler (ADR-0013).
# The real BPF programs arrive with task 4.1.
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

# Link-anchor TU, generated into the build tree (GPL-2.0-only: it embeds the
# GPL-2.0-only BPF object bytes, ADR-0002). Referencing the skeleton loaders
# forces the bytes and loader glue into libsynsight.a; the real consumer
# arrives with task 4.1 (src/linux/) and replaces this anchor.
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

# CLI front end (poc-v1 slice 5): check, snapshot, monitor, sync — a thin
# adapter over the public API (SS-12, SS-13, design.md Decision 10).
add_executable(synsight-cli src/cli.cpp)
target_link_libraries(synsight-cli PRIVATE synsight)
target_compile_options(synsight-cli PRIVATE -Wall -Wextra -Wpedantic)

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
synsight_add_unit_test(test_diagnostics)
synsight_add_unit_test(test_tracker)
synsight_add_unit_test(test_address_classifier)
synsight_add_unit_test(test_dispatcher)
synsight_add_unit_test(test_udp_expiry_timer)
synsight_add_unit_test(test_monitor_lifecycle)
synsight_add_unit_test(test_initial_sync)
synsight_add_unit_test(test_monitor_slow_callback)
synsight_add_unit_test(test_clock_anchor)
synsight_add_unit_test(test_udp_idle_timeout)
synsight_add_unit_test(test_netlink_diag_parser)
synsight_add_unit_test(test_iphlp_parse_tcp)
synsight_add_unit_test(test_iphlp_parse_udp)
synsight_add_unit_test(test_iphlp_parse_helpers)
synsight_add_unit_test(test_proc_walk)
synsight_add_unit_test(test_snapshot_independent_of_session)
synsight_add_unit_test(test_lost_counter)
synsight_add_unit_test(test_bpf_grade)
synsight_add_unit_test(test_stream_attribution)
synsight_add_unit_test(test_stream_event_decode)
synsight_add_unit_test(test_partial_capability_session)
synsight_add_unit_test(test_nfr_invariants)
synsight_add_e2e_test(test_snapshot_e2e)
synsight_add_privileged_e2e_test(test_stream_e2e)

# CLI test scripts (poc-v1 slice 5). The hermetic one runs in the default
# suite without capabilities; the privileged one needs the capability set
# (ADR-0005) and joins the capability-tagged suite (task 6.2): disabled in
# the default configuration, enabled with the `privileged` label when
# SYNSIGHT_PRIVILEGED_TESTS is ON.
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

# Bench: the load generator and the NFR measurement harness (poc-v1 tasks
# 7.1/7.2, design.md Decision 11, ADR-0006). One binary, two modes:
#   synsight-bench generate  — synthetic outbound load, reconciled against
#                              delivered + dropped (ADR-0006's invariant);
#   synsight-bench measure   — the six NFR metrics over defined windows, with
#                              the protocol written beside the numbers
#                              (SS-17: no target values asserted).
# The binary lives under <build>/bench/ so scripts/apply-caps.sh names it
# (ADR-0005, task 1.3) — the stream needs the capability set.
add_executable(synsight-bench bench/synsight_bench.cpp)
target_link_libraries(synsight-bench PRIVATE synsight)
target_compile_options(synsight-bench PRIVATE -Wall -Wextra -Wpedantic)
set_target_properties(synsight-bench PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/bench")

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
