// SPDX-License-Identifier: Apache-2.0
#include "bpf_stream.hpp"

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <utility>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "clock.hpp"
#include "diagnostics_trace.hpp"
#include "stream_attribution.hpp"
#include "stream_event.hpp"
#include "synsight.skel.h"

namespace synsight::linux {

namespace {

// The poll timeout doubles as the exec-cache reap cadence (Decision 6): a
// swept timeout runs the reaper, so entries of exited processes live at most
// grace + reap_interval.
constexpr int reap_interval_ms = 1000;

constexpr int perf_buffer_pages = 8;

}  // namespace

// Static members so libbpf's C callbacks can reach the private handlers.
// Both fire from perf_buffer__consume, i.e. inside next() on the collector
// thread.
void BpfStreamSource::perf_sample_callback(void* ctx, int /*cpu*/, void* data,
                                           __u32 size) {
  static_cast<BpfStreamSource*>(ctx)->on_sample(data, size);
}

void BpfStreamSource::perf_lost_callback(void* ctx, int /*cpu*/, __u64 count) {
  static_cast<BpfStreamSource*>(ctx)->on_lost(count);
}

BpfStreamSource::BpfStreamSource(
    synsight_skel* skeleton, std::unique_ptr<StreamAttributor> attributor,
    std::atomic<std::uint64_t>* dropped_total,
    const synsight::detail::DiagnosticsContext* diagnostics)
    : skeleton_(skeleton),
      attributor_(std::move(attributor)),
      dropped_total_(dropped_total),
      diagnostics_(diagnostics) {
  eventfd_ = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
  if (eventfd_ >= 0 && epoll_fd_ >= 0) {
    epoll_event wake{};
    wake.events = EPOLLIN;
    wake.data.fd = eventfd_;
    ::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, eventfd_, &wake);
  }
}

std::unique_ptr<BpfStreamSource> BpfStreamSource::create(
    synsight_skel* skeleton, std::unique_ptr<StreamAttributor> attributor,
    std::atomic<std::uint64_t>* dropped_total,
    const synsight::detail::DiagnosticsContext* diagnostics) {
  // The perf buffer must be created before the object exists (the callback
  // carries this), and on failure the skeleton is destroyed here so the
  // caller can report the start failure.
  std::unique_ptr<BpfStreamSource> source(
      new BpfStreamSource(skeleton, std::move(attributor), dropped_total, diagnostics));
  // The lost callback feeds the PERF_RECORD_LOST deltas the kernel writes
  // into the buffer (the only exposed loss counter on the support range —
  // lost_counter.hpp).
  source->lost_set_ = std::make_unique<LostCounterSet>();
  source->perf_buffer_ =
      perf_buffer__new(bpf_map__fd(skeleton->maps.events), perf_buffer_pages,
                       &BpfStreamSource::perf_sample_callback,
                       &BpfStreamSource::perf_lost_callback, source.get(), nullptr);
  if (source->perf_buffer_ == nullptr) {
    return nullptr;  // destructor destroys the skeleton
  }
  // The wait loop in next() epolls the perf buffer's own epoll fd alongside
  // the wake eventfd: without this registration the fd can never come back
  // ready and the samples sit unread in the kernel rings.
  epoll_event ready{};
  ready.events = EPOLLIN;
  ready.data.fd = perf_buffer__epoll_fd(source->perf_buffer_);
  if (::epoll_ctl(source->epoll_fd_, EPOLL_CTL_ADD, ready.data.fd, &ready) != 0) {
    return nullptr;  // destructor destroys the skeleton
  }
  return source;
}

BpfStreamSource::~BpfStreamSource() {
  // perf_buffer holds map fds: free it before the skeleton goes away.
  if (perf_buffer_ != nullptr) {
    perf_buffer__free(perf_buffer_);
  }
  if (skeleton_ != nullptr) {
    synsight_skel__destroy(skeleton_);  // detaches the links, destroys the maps
  }
  if (eventfd_ >= 0) {
    ::close(eventfd_);
  }
  if (epoll_fd_ >= 0) {
    ::close(epoll_fd_);
  }
  SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Info, "linux",
                 "BpfStreamSource::~BpfStreamSource",
                 "session torn down: BPF programs detached");
}

bool BpfStreamSource::next(synsight::detail::BackendRecord& record) {
  for (;;) {
    if (!pending_.empty()) {
      record = std::move(pending_.front());
      pending_.pop_front();
      return true;
    }
    if (closed_.load(std::memory_order_acquire)) {
      return false;  // closed and drained
    }
    epoll_event events[2];
    const int ready = ::epoll_wait(epoll_fd_, events, 2, reap_interval_ms);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    for (int i = 0; i < ready; ++i) {
      if (events[i].data.fd == perf_buffer__epoll_fd(perf_buffer_)) {
        perf_buffer__consume(perf_buffer_);  // runs the sample callback
      }
      // The eventfd wake only re-checks the closed_ flag at the loop top.
    }
    sweep_lost();
    if (ready == 0) {
      reap_exec_cache();  // idle wake: housekeeping on the grace window
    }
  }
}

void BpfStreamSource::on_sample(const void* data, std::uint32_t size) {
  if (size < sizeof(synsight_event)) {
    return;
  }
  synsight_event event{};
  std::memcpy(&event, data, sizeof(event));
  if (std::optional<synsight::detail::BackendRecord> record =
          decode_stream_event(event, *attributor_)) {
    pending_.push_back(std::move(*record));
  }
}

void BpfStreamSource::on_lost(std::uint64_t count) {
  // One PERF_RECORD_LOST record: a fresh delta from the kernel (the ring
  // buffer's lost counter is swapped to zero when the record is written).
  lost_set_->record(count);
}

void BpfStreamSource::sweep_lost() {
  const std::uint64_t delta = lost_set_->take_pending();
  if (delta != 0) {
    dropped_total_->fetch_add(delta, std::memory_order_relaxed);
    // One record per sweep with a non-zero delta, carrying the delta
    // (design.md Decision 12) — never one record per lost event.
    SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "linux",
                   "BpfStreamSource::sweep_lost",
                   std::string("dropped_os_buffer: kernel lost ") +
                       std::to_string(delta) + " events since the last read");
  }
}

void BpfStreamSource::reap_exec_cache() {
  const std::uint64_t now = synsight::detail::boottime_now_ns();
  if (now - last_reap_ns_ < static_cast<std::uint64_t>(reap_interval_ms) * 1'000'000ull) {
    return;
  }
  last_reap_ns_ = now;

  const int fd = bpf_map__fd(skeleton_->maps.exec_cache);
  synsight_process_key prev{};
  synsight_process_key key{};
  synsight_exec_entry entry{};
  const synsight_process_key* prev_ptr = nullptr;  // null: the first entry
  for (;;) {
    if (bpf_map_get_next_key(fd, prev_ptr, &key) != 0) {
      return;  // end of the map
    }
    if (bpf_map_lookup_elem(fd, &key, &entry) == 0 &&
        exec_entry_expired(entry.exited_at_ns, now, SYNSIGHT_EXEC_GRACE_NS)) {
      // Deleted: the scan resumes from the same predecessor. Hash-order
      // restart can skip earlier buckets for the rest of this pass; the next
      // reap pass starts from the first entry and collects them.
      bpf_map_delete_elem(fd, &key);
      continue;
    }
    prev = key;
    prev_ptr = &prev;
  }
}

void BpfStreamSource::close() {
  bool expected = false;
  if (!closed_.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
    return;  // idempotent
  }
  const std::uint64_t one = 1;
  if (eventfd_ >= 0) {
    const ssize_t written = ::write(eventfd_, &one, sizeof(one));  // wake a blocked next() promptly
    if (written < 0) {
      // Not fatal: next() exits on its own via the epoll timeout plus the
      // closed_ flag, so a failed wake costs shutdown latency, not a hang.
      SYNSIGHT_TRACE(diagnostics_, DiagnosticsSeverity::Warn, "linux",
                     "BpfStreamSource::close",
                     std::string("wake_eventfd_write failed: errno=") +
                         std::to_string(errno) + "; shutdown may be delayed up to " +
                         std::to_string(reap_interval_ms) + " ms");
    }
  }
}

}  // namespace synsight::linux
