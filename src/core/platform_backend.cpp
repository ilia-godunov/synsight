// SPDX-License-Identifier: Apache-2.0
#include "platform_backend.hpp"

#include <mutex>

#ifdef _WIN32
#include "windows10_backend.hpp"
#else
#include "linux_backend.hpp"
#endif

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
  // The platform default (design.md Decision 6): the Windows IP Helper
  // snapshot backend under _WIN32, the Linux SOCK_DIAG + /proc backend
  // otherwise (ADR-0010). The stream surface differs per platform: on
  // Windows the ETW stream requires an elevated token (windows-v2 design.md
  // Decision 5) — an unelevated start_stream reports InsufficientPrivileges
  // with the hollow session stopped; on Linux the BPF stream is
  // capability-gated (SPEC §7: no unprivileged stream path on this host).
#ifdef _WIN32
  return std::make_unique<windows10::Windows10Backend>();
#else
  return std::make_unique<linux::LinuxBackend>();
#endif
}

}  // namespace synsight::detail
