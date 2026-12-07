// Internal structures of the facade: pages, cursors, operations, event queue.
#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <vector>

#include "core/memory.h"
#include "tgreader/client.h"
#include "tgreader/types.h"

namespace tgr {

// ---------------------------------------------------------------- cursors

struct Cursor::State {
  PageKind kind = PageKind::Dialogs;
  uint32_t generation = 0;
  // dialogs
  int32_t folder = 0;
  int32_t offsetDate = 0;
  int32_t offsetId = 0;
  PeerKey offsetPeer;
  std::shared_ptr<const std::vector<PeerKey>> pinned;  // pinned already shown (<= 100)
  std::shared_ptr<const std::vector<PeerKey>> lastPage;  // for de-duplication at the seam
  // history
  PeerKey peer;
  int32_t historyOffsetId = 0;
};

// ---------------------------------------------------------------- pages

class PageImpl;

class PageTracker {
 public:
  static constexpr size_t kMaxLive = 2;
  bool reserve() {
    std::lock_guard<std::mutex> g(mu_);
    if (live_.size() + reserved_ >= kMaxLive) return false;
    ++reserved_;
    return true;
  }
  void unreserve() {
    std::lock_guard<std::mutex> g(mu_);
    if (reserved_) --reserved_;
  }
  uint32_t attach(PageImpl* p) {
    std::lock_guard<std::mutex> g(mu_);
    if (reserved_) --reserved_;
    live_.push_back(p);
    return nextHandle_++;
  }
  void release(PageImpl* p) {
    std::lock_guard<std::mutex> g(mu_);
    live_.erase(std::remove(live_.begin(), live_.end(), p), live_.end());
  }
  std::vector<uint32_t> invalidateAll();
  size_t liveCount() {
    std::lock_guard<std::mutex> g(mu_);
    return live_.size();
  }

 private:
  std::mutex mu_;
  std::vector<PageImpl*> live_;
  size_t reserved_ = 0;
  uint32_t nextHandle_ = 1;
};

class PageImpl {
 public:
  PageImpl(PageKind kind, std::shared_ptr<PageTracker> tracker)
      : kind(kind), tracker_(std::move(tracker)), arena(8 * 1024) {}
  ~PageImpl() {
    if (attached_) tracker_->release(this);
  }
  void attach() {
    handle = tracker_->attach(this);
    attached_ = true;
  }
  Str str(std::string_view s) {
    Str r;
    if (s.empty()) return r;
    r.data = arena.copyStr(s.data(), s.size());
    r.size = r.data ? uint32_t(s.size()) : 0;
    return r;
  }
  template <class T>
  T* array(size_t n) {
    if (!n) return nullptr;
    auto* p = static_cast<T*>(arena.alloc(sizeof(T) * n, alignof(T)));
    if (p)
      for (size_t i = 0; i < n; ++i) new (&p[i]) T();
    return p;
  }

  PageKind kind;
  uint32_t handle = 0;
  std::atomic<bool> valid{true};
  bool end = false;
  Cursor next;
  Dialog* dialogs = nullptr;
  Message* messages = nullptr;
  size_t count = 0;

 private:
  std::shared_ptr<PageTracker> tracker_;
  bool attached_ = false;

 public:
  Arena arena;
};

inline std::vector<uint32_t> PageTracker::invalidateAll() {
  std::lock_guard<std::mutex> g(mu_);
  std::vector<uint32_t> handles;
  for (PageImpl* p : live_) {
    if (p->valid.exchange(false)) handles.push_back(p->handle);
  }
  return handles;
}

// ---------------------------------------------------------------- operations

enum class OpKind : uint8_t { Restore, QrLogin, Dialogs, History, LogOut, Forget, Suspend };

enum class Await : uint8_t { None, Password, Confirm, RetrySave };

struct OpState {
  OpId id = 0;
  OpKind kind = OpKind::Restore;
  std::atomic<bool> cancel{false};
  std::atomic<bool> finished{false};

  std::mutex mu;
  std::condition_variable cv;
  bool committing = false;  // irreversible commit in progress: cancel -> TooLate
  Await awaiting = Await::None;
  bool inputReady = false;
  SecretBuffer password;

  // arguments
  int32_t folder = 0;
  PeerKey peer;
  Cursor cursor;
  int32_t limit = 20;
  bool pageReserved = false;
};

// ---------------------------------------------------------------- events

class EventQueue {
 public:
  explicit EventQueue(size_t cap) : cap_(cap) {}
  // Reserves room for the final event of an accepted operation.
  bool reserveFinal(bool priority) {
    std::lock_guard<std::mutex> g(mu_);
    size_t limit = cap_ + (priority ? kPriorityExtra : 0);
    if (q_.size() + reserved_ >= limit) return false;
    ++reserved_;
    return true;
  }
  void unreserve() {
    std::lock_guard<std::mutex> g(mu_);
    if (reserved_) --reserved_;
  }
  void pushFinal(Event&& e) {
    std::lock_guard<std::mutex> g(mu_);
    if (reserved_) --reserved_;
    q_.push_back(std::move(e));
  }
  // Intermediate events; QrChanged is coalesced: at most one per operation.
  void pushIntermediate(Event&& e) {
    std::lock_guard<std::mutex> g(mu_);
    if (e.type == EventType::QrChanged) {
      for (auto& x : q_) {
        if (x.type == EventType::QrChanged && x.op == e.op) {
          x = std::move(e);
          return;
        }
      }
    }
    q_.push_back(std::move(e));
  }
  bool pop(Event& out) {
    std::lock_guard<std::mutex> g(mu_);
    if (q_.empty()) return false;
    out = std::move(q_.front());
    q_.pop_front();
    return true;
  }
  void clear() {
    std::lock_guard<std::mutex> g(mu_);
    q_.clear();
  }

 private:
  static constexpr size_t kPriorityExtra = 3;  // cancel / suspend / forgetLocal
  std::mutex mu_;
  std::deque<Event> q_;
  size_t cap_;
  size_t reserved_ = 0;
};

}  // namespace tgr
