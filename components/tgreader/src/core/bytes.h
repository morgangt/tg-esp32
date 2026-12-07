// Byte buffers and views used across the library.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace tgr {

using Bytes = std::vector<uint8_t>;

class ByteView {
 public:
  constexpr ByteView() = default;
  constexpr ByteView(const uint8_t* d, size_t n) : d_(d), n_(n) {}
  ByteView(const Bytes& b) : d_(b.data()), n_(b.size()) {}  // NOLINT(implicit)
  ByteView(std::string_view s)                               // NOLINT(implicit)
      : d_(reinterpret_cast<const uint8_t*>(s.data())), n_(s.size()) {}
  template <size_t N>
  constexpr ByteView(const uint8_t (&a)[N]) : d_(a), n_(N) {}  // NOLINT(implicit)

  const uint8_t* data() const { return d_; }
  size_t size() const { return n_; }
  bool empty() const { return n_ == 0; }
  const uint8_t* begin() const { return d_; }
  const uint8_t* end() const { return d_ + n_; }
  uint8_t operator[](size_t i) const { return d_[i]; }
  ByteView sub(size_t off, size_t len) const { return ByteView(d_ + off, len); }
  ByteView sub(size_t off) const { return ByteView(d_ + off, n_ - off); }
  Bytes toBytes() const { return Bytes(d_, d_ + n_); }
  std::string_view str() const { return std::string_view(reinterpret_cast<const char*>(d_), n_); }
  bool operator==(ByteView o) const { return n_ == o.n_ && (n_ == 0 || std::memcmp(d_, o.d_, n_) == 0); }
  bool operator!=(ByteView o) const { return !(*this == o); }

 private:
  const uint8_t* d_ = nullptr;
  size_t n_ = 0;
};

inline void append(Bytes& b, ByteView v) { b.insert(b.end(), v.begin(), v.end()); }

inline Bytes concat(std::initializer_list<ByteView> parts) {
  size_t n = 0;
  for (auto p : parts) n += p.size();
  Bytes out;
  out.reserve(n);
  for (auto p : parts) append(out, p);
  return out;
}

inline uint32_t loadLe32(const uint8_t* p) {
  return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline uint64_t loadLe64(const uint8_t* p) { return uint64_t(loadLe32(p)) | uint64_t(loadLe32(p + 4)) << 32; }
inline void storeLe32(uint8_t* p, uint32_t v) {
  p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}
inline void storeLe64(uint8_t* p, uint64_t v) { storeLe32(p, uint32_t(v)); storeLe32(p + 4, uint32_t(v >> 32)); }

std::string toHex(ByteView v);
Bytes fromHex(std::string_view hex);  // empty on error
std::string base64Url(ByteView v);    // no padding

}  // namespace tgr
