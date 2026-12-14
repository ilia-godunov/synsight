// SPDX-License-Identifier: Apache-2.0
#include "platform_backend.hpp"

#include <mutex>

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

// Stand-in backend until src/linux/ lands (slice 3/4). This host has no
// unprivileged stream path (SPEC §7), so start_stream reporting
// InsufficientPrivileges is accurate; take_snapshot returning an empty set is
// a placeholder — the SOCK_DIAG + /proc walk replaces it with task 3.4.
class UnprivilegedStubBackend final : public PlatformBackend {
 public:
  ErrorCode take_snapshot(Snapshot& snapshot) override {
    snapshot.clear();
    return ErrorCode::Ok;
  }

  ErrorCode start_stream(std::unique_ptr<StreamSource>& out) override {
    out.reset();
    return ErrorCode::InsufficientPrivileges;
  }

  void stop_stream() override {}
};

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
  return std::make_unique<UnprivilegedStubBackend>();
}

}  // namespace synsight::detail
