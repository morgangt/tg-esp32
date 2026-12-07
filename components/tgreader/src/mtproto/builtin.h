// Built-in bootstrap data: DC addresses, Telegram RSA keys, the known DH prime.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "core/bytes.h"

namespace tgr::mt {

struct DcEndpoint {
  int32_t id;
  std::string ip;
  uint16_t port;
};

struct RsaKey {
  Bytes n;  // big-endian modulus
  Bytes e;  // big-endian exponent
  int64_t fingerprint;
};

std::vector<DcEndpoint> builtinDcs(bool test);
std::vector<RsaKey> builtinRsaKeys(bool test);
int64_t rsaFingerprint(ByteView n, ByteView e);
ByteView knownDhPrime();

}  // namespace tgr::mt
