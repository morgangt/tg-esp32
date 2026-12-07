// TL binary serialization primitives (bounds checked).
#pragma once

#include <cstdint>
#include <cstring>

#include "core/bytes.h"
#include "tl/gen/tl_gen.h"

namespace tgr::tl {

constexpr uint32_t kVector = 0x1cb5c415u;
constexpr uint32_t kBoolTrue = 0x997275b5u;
constexpr uint32_t kBoolFalse = 0xbc799737u;
constexpr uint32_t kRpcResult = 0xf35c6d01u;
constexpr uint32_t kMsgContainer = 0x73f1f8dcu;
constexpr uint32_t kGzipPacked = 0x3072cfa1u;
constexpr uint32_t kMsgCopy = 0xe06046b2u;

class Writer {
 public:
  Writer() { buf_.reserve(256); }
  void u32(uint32_t v) { uint8_t b[4]; storeLe32(b, v); buf_.insert(buf_.end(), b, b + 4); }
  void i32(int32_t v) { u32(static_cast<uint32_t>(v)); }
  void u64(uint64_t v) { uint8_t b[8]; storeLe64(b, v); buf_.insert(buf_.end(), b, b + 8); }
  void i64(int64_t v) { u64(static_cast<uint64_t>(v)); }
  void f64(double v) { uint64_t u; std::memcpy(&u, &v, 8); u64(u); }
  void boolean(bool v) { u32(v ? kBoolTrue : kBoolFalse); }
  void raw(ByteView v) { append(buf_, v); }
  void bytes(ByteView v) {
    size_t n = v.size();
    size_t hdr;
    if (n < 254) {
      buf_.push_back(uint8_t(n));
      hdr = 1;
    } else {
      buf_.push_back(254);
      buf_.push_back(uint8_t(n));
      buf_.push_back(uint8_t(n >> 8));
      buf_.push_back(uint8_t(n >> 16));
      hdr = 4;
    }
    append(buf_, v);
    while ((hdr + n) % 4) {
      buf_.push_back(0);
      ++n;
    }
  }
  void string(std::string_view s) { bytes(ByteView(s)); }
  void vectorHeader(uint32_t n) { u32(kVector); u32(n); }

  Bytes& buffer() { return buf_; }
  const Bytes& buffer() const { return buf_; }
  Bytes take() { return std::move(buf_); }
  size_t size() const { return buf_.size(); }

 private:
  Bytes buf_;
};

class Reader {
 public:
  Reader() = default;
  explicit Reader(ByteView v) : d_(v) {}

  bool ok() const { return ok_; }
  void fail() { ok_ = false; }
  size_t pos() const { return pos_; }
  size_t remaining() const { return ok_ ? d_.size() - pos_ : 0; }
  bool atEnd() const { return pos_ == d_.size(); }
  ByteView rest() const { return ok_ ? d_.sub(pos_) : ByteView(); }

  uint32_t u32() {
    if (!need(4)) return 0;
    uint32_t v = loadLe32(d_.data() + pos_);
    pos_ += 4;
    return v;
  }
  int32_t i32() { return static_cast<int32_t>(u32()); }
  uint32_t peekU32() const { return (ok_ && d_.size() - pos_ >= 4) ? loadLe32(d_.data() + pos_) : 0; }
  uint64_t u64() {
    if (!need(8)) return 0;
    uint64_t v = loadLe64(d_.data() + pos_);
    pos_ += 8;
    return v;
  }
  int64_t i64() { return static_cast<int64_t>(u64()); }
  double f64() { uint64_t u = u64(); double v; std::memcpy(&v, &u, 8); return v; }
  ByteView raw(size_t n) {
    if (!need(n)) return ByteView();
    ByteView v = d_.sub(pos_, n);
    pos_ += n;
    return v;
  }
  ByteView bytes() {
    if (!need(1)) return ByteView();
    size_t n = d_[pos_];
    size_t hdr = 1;
    if (n == 254) {
      if (!need(4)) return ByteView();
      n = size_t(d_[pos_ + 1]) | size_t(d_[pos_ + 2]) << 8 | size_t(d_[pos_ + 3]) << 16;
      hdr = 4;
    } else if (n == 255) {
      ok_ = false;
      return ByteView();
    }
    size_t total = (hdr + n + 3) & ~size_t(3);
    if (!need(total)) return ByteView();
    ByteView v = d_.sub(pos_ + hdr, n);
    pos_ += total;
    return v;
  }
  bool boolean() {
    uint32_t c = u32();
    if (c == kBoolTrue) return true;
    if (c != kBoolFalse) ok_ = false;
    return false;
  }
  void skip(size_t n) { if (need(n)) pos_ += n; }

 private:
  bool need(size_t n) {
    if (!ok_ || d_.size() - pos_ < n) {
      ok_ = false;
      return false;
    }
    return true;
  }
  ByteView d_;
  size_t pos_ = 0;
  bool ok_ = true;
};

}  // namespace tgr::tl
