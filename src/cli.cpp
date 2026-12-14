// SPDX-License-Identifier: Apache-2.0
#include "synsight/version.hpp"

#include <cstdio>

int main() {
  std::printf("synsight-cli %s\n", synsight::version());
  return 0;
}
