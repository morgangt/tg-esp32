#include "read/text.h"

namespace tgr::read {

// Length of the UTF-8 sequence starting at s[i] and its UTF-16 width.
static void step(std::string_view s, size_t i, size_t& bytes, uint32_t& units) {
  unsigned char c = static_cast<unsigned char>(s[i]);
  size_t n = c < 0x80 ? 1 : (c >> 5) == 6 ? 2 : (c >> 4) == 14 ? 3 : (c >> 3) == 30 ? 4 : 1;
  if (i + n > s.size()) n = 1;
  for (size_t k = 1; k < n; ++k) {
    if ((static_cast<unsigned char>(s[i + k]) & 0xC0) != 0x80) {
      n = 1;  // invalid sequence: count the byte as one unit
      break;
    }
  }
  bytes = n;
  units = n == 4 ? 2 : 1;
}

bool utf16ToByte(std::string_view text, uint32_t u16, uint32_t& byteOut) {
  uint32_t pos = 0;
  size_t i = 0;
  while (i < text.size()) {
    if (pos == u16) {
      byteOut = uint32_t(i);
      return true;
    }
    size_t b;
    uint32_t u;
    step(text, i, b, u);
    if (pos < u16 && u16 < pos + u) return false;  // inside a surrogate pair
    pos += u;
    i += b;
  }
  if (pos == u16) {
    byteOut = uint32_t(text.size());
    return true;
  }
  return false;
}

bool utf16RangeToBytes(std::string_view text, int64_t offset, int64_t length, uint32_t& byteOff,
                       uint32_t& byteLen) {
  if (offset < 0 || length <= 0 || offset > 0x7fffffff || length > 0x7fffffff) return false;
  int64_t end = offset + length;
  if (end > 0x7fffffff) return false;
  uint32_t b0, b1;
  if (!utf16ToByte(text, uint32_t(offset), b0) || !utf16ToByte(text, uint32_t(end), b1)) return false;
  if (b1 < b0) return false;
  byteOff = b0;
  byteLen = b1 - b0;
  return true;
}

std::string_view truncateUtf8(std::string_view s, size_t maxBytes) {
  if (s.size() <= maxBytes) return s;
  size_t n = maxBytes;
  while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) --n;
  return s.substr(0, n);
}

}  // namespace tgr::read
