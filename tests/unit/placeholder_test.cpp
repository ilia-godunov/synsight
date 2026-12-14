// SPDX-License-Identifier: Apache-2.0
#include "synsight/version.hpp"

#include <cstring>

int main() {
  const char* v = synsight::version();
  return (v != nullptr && std::strlen(v) > 0) ? 0 : 1;
}
