// SPDX-License-Identifier: Apache-2.0
#include "diagnostics_ring.hpp"

#include <cassert>

namespace synsight::detail {

DiagnosticsRing::DiagnosticsRing(std::size_t capacity) : capacity_(capacity), records_(capacity) {
  // The monitor always passes default_diagnostics_ring_capacity; the assert
  // documents that a zero ring would be meaningless.
  assert(capacity > 0);
}

void DiagnosticsRing::append(const DiagnosticsRecord& record) {
  std::lock_guard<std::mutex> lock(mutex_);
  records_[next_] = record;
  next_ = (next_ + 1) % capacity_;
  if (count_ < capacity_) {
    ++count_;
  }
}

std::vector<DiagnosticsRecord> DiagnosticsRing::snapshot() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<DiagnosticsRecord> result;
  result.reserve(count_);
  // Oldest first: the oldest live record sits at (next_ - count_) mod
  // capacity_ when the ring has wrapped.
  const std::size_t begin = (next_ + capacity_ - count_) % capacity_;
  for (std::size_t i = 0; i < count_; ++i) {
    result.push_back(records_[(begin + i) % capacity_]);
  }
  return result;
}

}  // namespace synsight::detail
