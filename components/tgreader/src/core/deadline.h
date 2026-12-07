// Deadline + cancellation context passed to every blocking step.
#pragma once

#include <atomic>
#include <cstdint>

#include "tgreader/port.h"

namespace tgr {

class Deadline {
 public:
  Deadline(Port& port, uint64_t untilMs, const std::atomic<bool>* cancel = nullptr)
      : port_(&port), until_(untilMs), cancel_(cancel) {}
  static Deadline in(Port& port, uint32_t ms, const std::atomic<bool>* cancel = nullptr) {
    return Deadline(port, port.monotonicMs() + ms, cancel);
  }
  Port& port() const { return *port_; }
  uint64_t now() const { return port_->monotonicMs(); }
  bool expired() const { return now() >= until_; }
  bool cancelled() const { return cancel_ && cancel_->load(std::memory_order_relaxed); }
  uint32_t remainingMs() const {
    uint64_t n = now();
    return n >= until_ ? 0 : static_cast<uint32_t>(until_ - n > 0xffffffffu ? 0xffffffffu : until_ - n);
  }
  uint64_t until() const { return until_; }
  // Earlier of this deadline and now+ms (keeps the cancellation flag).
  Deadline capped(uint32_t ms) const {
    uint64_t t = now() + ms;
    return Deadline(*port_, t < until_ ? t : until_, cancel_);
  }
  const std::atomic<bool>* cancelFlag() const { return cancel_; }

 private:
  Port* port_;
  uint64_t until_;
  const std::atomic<bool>* cancel_;
};

}  // namespace tgr
