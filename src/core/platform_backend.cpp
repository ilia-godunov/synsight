// SPDX-License-Identifier: Apache-2.0
#include "platform_backend.hpp"

#include <mutex>

#include "linux_backend.hpp"

namespace synsight::detail {

namespace {

BackendFactory& factory_slot() {
  static BackendFactory factory;
  return factory;
}

std::mutex& factory_mutex() {
  static std::mutex mutex;
  return mutex;
}

}  // namespace

void set_backend_factory(BackendFactory factory) {
  std::lock_guard<std::mutex> lock(factory_mutex());
  factory_slot() = std::move(factory);
}

std::unique_ptr<PlatformBackend> make_backend() {
  BackendFactory factory;
  {
    std::lock_guard<std::mutex> lock(factory_mutex());
    factory = factory_slot();
  }
  if (factory) {
    return factory();
  }
  // The Linux snapshot backend (SOCK_DIAG + /proc, ADR-0010) is the default
  // (task 3.4). Its start_stream still reports InsufficientPrivileges until
  // the BPF stream lands with slice 4 (SPEC §7: no unprivileged stream path
  // on this host).
  return std::make_unique<linux::LinuxBackend>();
}

}  // namespace synsight::detail
