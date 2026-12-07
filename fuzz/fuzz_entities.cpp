// F1: UTF-16 entity ranges on arbitrary (possibly invalid) UTF-8.
// Input: [u32 offset][u32 length][text...]
#include <cstring>
#include <string_view>

#include "read/text.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;
  int32_t off, len;
  std::memcpy(&off, data, 4);
  std::memcpy(&len, data + 4, 4);
  std::string_view text(reinterpret_cast<const char*>(data + 8), size - 8);
  uint32_t bo = 0, bl = 0;
  if (tgr::read::utf16RangeToBytes(text, off, len, bo, bl)) {
    if (size_t(bo) + bl > text.size()) __builtin_trap();
  }
  std::string_view t = tgr::read::truncateUtf8(text, size_t(len & 0xff));
  if (t.size() > text.size()) __builtin_trap();
  return 0;
}
