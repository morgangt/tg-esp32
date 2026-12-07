#include "mtproto/inflate.h"

#include <zlib.h>

#include <cstring>

namespace tgr::mt {

bool inflateBounded(ByteView packed, LargeBuf& out, size_t limit) {
  z_stream zs;
  std::memset(&zs, 0, sizeof zs);
  zs.zalloc = [](voidpf, uInt items, uInt size) -> voidpf { return mem::allocLarge(size_t(items) * size); };
  zs.zfree = [](voidpf, voidpf p) { mem::freeLarge(p); };
  if (inflateInit2(&zs, 15 + 32) != Z_OK) return false;  // gzip or zlib header
  out.clear();
  zs.next_in = const_cast<Bytef*>(packed.data());
  zs.avail_in = uInt(packed.size());
  bool ok = false;
  for (;;) {
    size_t have = out.size();
    if (have >= limit) break;
    size_t step = 16 * 1024;
    if (have + step > limit) step = limit - have;
    if (!out.resize(have + step)) break;
    zs.next_out = out.data() + have;
    zs.avail_out = uInt(step);
    int r = ::inflate(&zs, Z_NO_FLUSH);
    out.resize(have + step - zs.avail_out);
    if (r == Z_STREAM_END) {
      ok = true;
      break;
    }
    if (r != Z_OK && r != Z_BUF_ERROR) break;
    if (r == Z_BUF_ERROR && zs.avail_in == 0) break;  // truncated input
  }
  inflateEnd(&zs);
  if (!ok) out.reset();
  return ok;
}

}  // namespace tgr::mt
