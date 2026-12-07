#include "core/bytes.h"

namespace tgr {

std::string toHex(ByteView v) {
  static const char* kDigits = "0123456789abcdef";
  std::string s;
  s.reserve(v.size() * 2);
  for (uint8_t b : v) {
    s.push_back(kDigits[b >> 4]);
    s.push_back(kDigits[b & 15]);
  }
  return s;
}

static int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

Bytes fromHex(std::string_view hex) {
  Bytes out;
  if (hex.size() % 2) return out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    int a = hexVal(hex[i]), b = hexVal(hex[i + 1]);
    if (a < 0 || b < 0) return Bytes();
    out.push_back(uint8_t(a << 4 | b));
  }
  return out;
}

std::string base64Url(ByteView v) {
  static const char* kAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string s;
  s.reserve((v.size() + 2) / 3 * 4);
  size_t i = 0;
  for (; i + 3 <= v.size(); i += 3) {
    uint32_t n = uint32_t(v[i]) << 16 | uint32_t(v[i + 1]) << 8 | v[i + 2];
    s.push_back(kAlpha[n >> 18]);
    s.push_back(kAlpha[(n >> 12) & 63]);
    s.push_back(kAlpha[(n >> 6) & 63]);
    s.push_back(kAlpha[n & 63]);
  }
  size_t rest = v.size() - i;
  if (rest == 1) {
    uint32_t n = uint32_t(v[i]) << 16;
    s.push_back(kAlpha[n >> 18]);
    s.push_back(kAlpha[(n >> 12) & 63]);
  } else if (rest == 2) {
    uint32_t n = uint32_t(v[i]) << 16 | uint32_t(v[i + 1]) << 8;
    s.push_back(kAlpha[n >> 18]);
    s.push_back(kAlpha[(n >> 12) & 63]);
    s.push_back(kAlpha[(n >> 6) & 63]);
  }
  return s;
}

}  // namespace tgr
