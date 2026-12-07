// F1: bounded gzip_packed inflate.
#include "mtproto/inflate.h"

using namespace tgr;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  LargeBuf out;
  if (mt::inflateBounded(ByteView(data, size), out, 256 * 1024) && out.size() > 256 * 1024) __builtin_trap();
  return 0;
}
