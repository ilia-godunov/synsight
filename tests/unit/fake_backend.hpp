// SPDX-License-Identifier: Apache-2.0
#pragma once

// The fake PlatformBackend (ADR-0007): the second consumer of the seam that
// keeps it honest. It lets hermetic tests script boundary races — records
// emitted during the snapshot walk, a collector that lingers after stop, a
// scripted snapshot — deterministically, with no privileges and no kernel
// (SS-15).

#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>

#include "platform_backend.hpp"

namespace test_util {

// The record channel shared by the fake backend, its stream source and the
// test: the test (or a walk script) emits records; the collector consumes
// them through the source.
struct FakeChannel {
  mutable std::mutex mutex;
  mutable std::condition_variable cv;
  std::deque<synsight::detail::BackendRecord> records;
  bool closed{false};
  // Scripted: when set, next() keeps blocking even after close(), so a test
  // can hold the collector in flight past stop() and observe a Timeout.
  bool ignore_close{false};
  // Guarded by mutex: the collector's source is blocked inside next() with
  // nothing in flight — everything emitted so far has been consumed and
  // routed. wait_until_drained() waits on exactly this observable.
  bool waiting{false};

  void emit(synsight::detail::BackendRecord record) {
    {
      std::lock_guard<std::mutex> lock(mutex);
      records.push_back(std::move(record));
    }
    cv.notify_all();
  }

  // Blocks until the collector has consumed AND routed everything emitted so
  // far — the source is back inside next() with nothing in flight. Walk
  // scripts use this so every scripted record is staged before the walk
  // returns; waiting for a merely empty deque would let the collector still
  // hold one record in flight when the merge runs, and that record would
  // skip the suppression pass.
  void wait_until_drained() const {
    std::unique_lock<std::mutex> lock(mutex);
    cv.wait(lock, [&] { return records.empty() && waiting; });
  }

  void release_close() {
    {
      std::lock_guard<std::mutex> lock(mutex);
      ignore_close = false;
    }
    cv.notify_all();
  }

  // Reopens the channel for the next session (the equivalent of the backend
  // starting a fresh stream after stop_stream).
  void reopen() {
    {
      std::lock_guard<std::mutex> lock(mutex);
      closed = false;
    }
    cv.notify_all();
  }

  bool is_closed() const {
    std::lock_guard<std::mutex> lock(mutex);
    return closed;
  }
};

class FakeSource final : public synsight::detail::StreamSource {
 public:
  explicit FakeSource(std::shared_ptr<FakeChannel> channel) : channel_(std::move(channel)) {}

  bool next(synsight::detail::BackendRecord& out) override {
    std::unique_lock<std::mutex> lock(channel_->mutex);
    for (;;) {
      if (!channel_->records.empty()) {
        channel_->waiting = false;  // a record is now in flight
        out = std::move(channel_->records.front());
        channel_->records.pop_front();
        channel_->cv.notify_all();  // for wait_until_drained
        return true;
      }
      if (channel_->closed && !channel_->ignore_close) {
        channel_->waiting = false;
        return false;  // closed (and released) and drained
      }
      // Nothing to consume and nothing in flight: advertise idleness so a
      // drainer can return, then block until a record arrives or the stream
      // closes. Setting the flag and blocking are atomic with respect to
      // emit()/close() because both take the mutex.
      channel_->waiting = true;
      channel_->cv.notify_all();  // wake a drainer to re-check
      channel_->cv.wait(lock);
    }
  }

  void close() override {
    {
      std::lock_guard<std::mutex> lock(channel_->mutex);
      channel_->closed = true;
    }
    channel_->cv.notify_all();
  }

 private:
  std::shared_ptr<FakeChannel> channel_;
};

// State shared by every backend instance the test factory creates, so the
// test installs scripts once and the Monitor's own backend sees them.
struct FakeBackendState {
  synsight::Snapshot snapshot;
  // Script run inside take_snapshot (the walk): emits records mid-walk.
  std::function<void(class FakeBackend&)> on_walk;
  synsight::ErrorCode walk_code{synsight::ErrorCode::Ok};
  // The stream start outcome; PartialCapability scripts the degraded attach
  // (ADR-0013: the source is live, the session runs).
  synsight::ErrorCode stream_code{synsight::ErrorCode::Ok};
  std::uint64_t os_dropped{0};
};

class FakeBackend final : public synsight::detail::PlatformBackend {
 public:
  FakeBackend(std::shared_ptr<FakeChannel> channel, std::shared_ptr<FakeBackendState> state)
      : channel_(std::move(channel)), state_(std::move(state)) {}

  synsight::ErrorCode take_snapshot(synsight::Snapshot& snapshot) override {
    if (state_->on_walk) {
      state_->on_walk(*this);
    }
    snapshot = state_->snapshot;
    return state_->walk_code;
  }

  synsight::ErrorCode start_stream(
      std::unique_ptr<synsight::detail::StreamSource>& out) override {
    out = std::make_unique<FakeSource>(channel_);
    return state_->stream_code;
  }

  void stop_stream() override {
    {
      std::lock_guard<std::mutex> lock(channel_->mutex);
      channel_->closed = true;
    }
    channel_->cv.notify_all();
  }

  std::uint64_t dropped_os_buffer() const override { return state_->os_dropped; }

  std::shared_ptr<FakeChannel> channel_;
  std::shared_ptr<FakeBackendState> state_;
};

}  // namespace test_util
