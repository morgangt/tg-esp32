// SRP-2048 check for the cloud password (spec 3.2, core.telegram.org/api/srp).
#pragma once

#include <functional>

#include "core/bytes.h"
#include "tgreader/types.h"

namespace tgr::auth {

struct SrpParams {
  Bytes salt1, salt2, p, srpB;
  int32_t g = 0;
  int64_t srpId = 0;
};

struct SrpResult {
  ErrorCode code = ErrorCode::Ok;  // Ok, ProtocolViolation (bad params), Cancelled/DeadlineExceeded, EntropyUnavailable
  Bytes a;   // A, 256 bytes
  Bytes m1;  // 32 bytes
};

// `yield` is called at least every few ms of work; returning false aborts.
SrpResult computeSrp(const SrpParams& params, ByteView password,
                     const std::function<bool(uint8_t*, size_t)>& rng,
                     const std::function<bool()>& yield);

}  // namespace tgr::auth
