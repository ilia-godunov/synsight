# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
project(synsight LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

# Static library — platform-independent engine (single placeholder source for the
# zero-iteration scaffold).
add_library(synsight STATIC
  src/core/placeholder.cpp
)
target_include_directories(synsight PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_options(synsight PRIVATE -Wall -Wextra -Wpedantic)

# CLI front end (placeholder).
add_executable(synsight-cli src/cli.cpp)
target_link_libraries(synsight-cli PRIVATE synsight)

# Tests. Unit tests are hermetic and need no privileges.
enable_testing()
add_executable(placeholder_test tests/unit/placeholder_test.cpp)
target_link_libraries(placeholder_test PRIVATE synsight)
add_test(NAME unit.placeholder COMMAND placeholder_test)
