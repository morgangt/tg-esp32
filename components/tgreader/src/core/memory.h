// Explicit placement of large buffers (PSRAM on ESP32-S3, spec 7.2).
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>

#include "core/bytes.h"

namespace tgr {

class Port;

namespace mem {
void setPort(Port* port);  // nullptr -> malloc/free
void* allocLarge(size_t n);
void freeLarge(void* p);
}  // namespace mem

// Growable byte buffer allocated with allocLarge. Wiped on free.
class LargeBuf {
 public:
  LargeBuf() = default;
  ~LargeBuf() { reset(); }
  LargeBuf(LargeBuf&& o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
  LargeBuf& operator=(LargeBuf&& o) noexcept {
    if (this != &o) {
      reset();
      std::swap(p_, o.p_);
      std::swap(n_, o.n_);
      std::swap(cap_, o.cap_);
    }
    return *this;
  }
  LargeBuf(const LargeBuf&) = delete;
  LargeBuf& operator=(const LargeBuf&) = delete;

  bool resize(size_t n);   // false on allocation failure
  bool reserve(size_t n);
  bool append(const uint8_t* d, size_t n);
  void clear() { n_ = 0; }
  void reset();
  uint8_t* data() { return p_; }
  const uint8_t* data() const { return p_; }
  size_t size() const { return n_; }
  ByteView view() const { return ByteView(p_, n_); }

 private:
  uint8_t* p_ = nullptr;
  size_t n_ = 0;
  size_t cap_ = 0;
};

// Bump allocator over large chunks; everything is freed (and wiped) at once.
class Arena {
 public:
  explicit Arena(size_t chunk = 16 * 1024) : chunk_(chunk) {}
  ~Arena() { reset(); }
  Arena(const Arena&) = delete;
  Arena& operator=(const Arena&) = delete;
  Arena(Arena&& o) noexcept : chunk_(o.chunk_), head_(o.head_), used_(o.used_) { o.head_ = nullptr; o.used_ = 0; }

  void* alloc(size_t n, size_t align = 8);  // nullptr on failure
  const char* copyStr(const char* s, size_t n);  // NUL terminated copy
  void reset();
  size_t used() const { return used_; }

 private:
  struct Chunk {
    Chunk* next;
    size_t cap;
    size_t pos;
  };
  size_t chunk_;
  Chunk* head_ = nullptr;
  size_t used_ = 0;
};

}  // namespace tgr
