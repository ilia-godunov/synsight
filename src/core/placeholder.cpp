// SPDX-License-Identifier: Apache-2.0
#include "synsight/version.hpp"

#ifndef SYNSIGHT_VERSION
#error "SYNSIGHT_VERSION must be provided by the build (CMakeLists.txt)"
#endif

namespace synsight {

const char* version() noexcept {
  return SYNSIGHT_VERSION;
}

}  // namespace synsight
