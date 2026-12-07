#include "core/memory.h"

#include <cstdlib>

#include "crypto/crypto.h"
#include "tgreader/port.h"

namespace tgr {
namespace mem {
static Port* gPort = nullptr;
void setPort(Port* port) { gPort = port; }
void* allocLarge(size_t n) { return gPort ? gPort->alloc(n, MemKind::Large) : std::malloc(n); }
void freeLarge(void* p) {
  if (!p) return;
  if (gPort) gPort->free(p, MemKind::Large);
  else std::free(p);
}
}  // namespace mem

bool LargeBuf::reserve(size_t n) {
  if (n <= cap_) return true;
  size_t cap = cap_ ? cap_ : 256;
  while (cap < n) cap *= 2;
  auto* np = static_cast<uint8_t*>(mem::allocLarge(cap));
  if (!np) return false;
  if (p_) {
    std::memcpy(np, p_, n_);
    crypto::secureZero(p_, cap_);
    mem::freeLarge(p_);
  }
  p_ = np;
  cap_ = cap;
  return true;
}

bool LargeBuf::resize(size_t n) {
  if (!reserve(n)) return false;
  n_ = n;
  return true;
}

bool LargeBuf::append(const uint8_t* d, size_t n) {
  if (!reserve(n_ + n)) return false;
  if (n) std::memcpy(p_ + n_, d, n);
  n_ += n;
  return true;
}

void LargeBuf::reset() {
  if (p_) {
    crypto::secureZero(p_, cap_);
    mem::freeLarge(p_);
  }
  p_ = nullptr;
  n_ = cap_ = 0;
}

void* Arena::alloc(size_t n, size_t align) {
  if (head_) {
    size_t pos = (head_->pos + align - 1) & ~(align - 1);
    if (pos + n <= head_->cap) {
      head_->pos = pos + n;
      used_ += n;
      return reinterpret_cast<uint8_t*>(head_ + 1) + pos;
    }
  }
  size_t cap = n + align > chunk_ ? n + align : chunk_;
  auto* c = static_cast<Chunk*>(mem::allocLarge(sizeof(Chunk) + cap));
  if (!c) return nullptr;
  c->next = head_;
  c->cap = cap;
  c->pos = 0;
  head_ = c;
  size_t pos = 0;
  uintptr_t base = reinterpret_cast<uintptr_t>(c + 1);
  while ((base + pos) % align) ++pos;
  c->pos = pos + n;
  used_ += n;
  return reinterpret_cast<uint8_t*>(c + 1) + pos;
}

const char* Arena::copyStr(const char* s, size_t n) {
  auto* p = static_cast<char*>(alloc(n + 1, 1));
  if (!p) return nullptr;
  if (n) std::memcpy(p, s, n);
  p[n] = 0;
  return p;
}

void Arena::reset() {
  while (head_) {
    Chunk* n = head_->next;
    crypto::secureZero(head_ + 1, head_->cap);
    mem::freeLarge(head_);
    head_ = n;
  }
  used_ = 0;
}

}  // namespace tgr
