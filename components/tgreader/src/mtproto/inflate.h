// Bounded gzip/zlib inflate for gzip_packed (spec 7.2: 1 MiB limit).
#pragma once

#include "core/memory.h"

namespace tgr::mt {

// Returns false on malformed data or if the output would exceed `limit`.
bool inflateBounded(ByteView packed, LargeBuf& out, size_t limit);

}  // namespace tgr::mt
