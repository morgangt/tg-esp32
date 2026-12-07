#include "tglaunch/image.h"

#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>

#include <cstring>

namespace tglaunch {
namespace {

uint32_t le32(const uint8_t* p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24; }

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; ++i) d |= uint8_t(a[i] ^ b[i]);
  return d == 0;
}

void sha256(const uint8_t* d, size_t n, uint8_t out[32]) { mbedtls_sha256(d, n, out, 0); }

}  // namespace

const char* imageErrorName(ImageError e) {
  switch (e) {
    case ImageError::Ok: return "Ok";
    case ImageError::Truncated: return "Truncated";
    case ImageError::BadFormat: return "BadFormat";
    case ImageError::UnknownKey: return "UnknownKey";
    case ImageError::BadSignature: return "BadSignature";
    case ImageError::HashMismatch: return "HashMismatch";
    case ImageError::TooLarge: return "TooLarge";
    case ImageError::ReadError: return "ReadError";
  }
  return "?";
}

ImageError parseTrailer(const uint8_t* raw, size_t fileSize, Trailer& out) {
  out = Trailer();
  if (fileSize < kTrailerSize + 64) return ImageError::Truncated;
  if (std::memcmp(raw, "TGRSIG01", 8) != 0 || std::memcmp(raw + 172, "TGR!", 4) != 0) return ImageError::BadFormat;
  if (le32(raw + 8) != kTrailerSize) return ImageError::BadFormat;
  out.imageSize = le32(raw + 12);
  if (uint64_t(out.imageSize) + kTrailerSize != fileSize) return ImageError::Truncated;
  std::memcpy(out.imageSha, raw + 16, 32);
  std::memcpy(out.appDigest, raw + 48, 32);
  std::memcpy(out.keyId, raw + 80, 8);
  out.flags = le32(raw + 88);
  out.sigLen = le32(raw + 92);
  if (out.flags != 0 || out.sigLen < 8 || out.sigLen > kMaxSigLen || le32(raw + 168) != 0) return ImageError::BadFormat;
  std::memcpy(out.sig, raw + 96, out.sigLen);
  std::memcpy(out.signedPrefix, raw, kSignedPrefix);
  return ImageError::Ok;
}

void keyIdOf(const PublicKey& key, uint8_t out[8]) {
  uint8_t h[32];
  sha256(key.point, sizeof key.point, h);
  std::memcpy(out, h, 8);
}

ImageError verifyTrailer(const Trailer& t, const PublicKey* keys, size_t keyCount) {
  const PublicKey* key = nullptr;
  for (size_t i = 0; i < keyCount && !key; ++i) {
    uint8_t id[8];
    keyIdOf(keys[i], id);
    if (std::memcmp(id, t.keyId, 8) == 0) key = &keys[i];
  }
  if (!key) return ImageError::UnknownKey;
  uint8_t h[32];
  sha256(t.signedPrefix, kSignedPrefix, h);
  mbedtls_ecdsa_context ctx;
  mbedtls_ecdsa_init(&ctx);
  int rc = mbedtls_ecp_group_load(&ctx.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1);
  if (rc == 0) rc = mbedtls_ecp_point_read_binary(&ctx.MBEDTLS_PRIVATE(grp), &ctx.MBEDTLS_PRIVATE(Q), key->point, sizeof key->point);
  if (rc == 0) rc = mbedtls_ecp_check_pubkey(&ctx.MBEDTLS_PRIVATE(grp), &ctx.MBEDTLS_PRIVATE(Q));
  if (rc == 0) rc = mbedtls_ecdsa_read_signature(&ctx, h, sizeof h, t.sig, t.sigLen);
  mbedtls_ecdsa_free(&ctx);
  return rc == 0 ? ImageError::Ok : ImageError::BadSignature;
}

ImageHasher::ImageHasher() {
  auto* c = new mbedtls_sha256_context;
  mbedtls_sha256_init(c);
  mbedtls_sha256_starts(c, 0);
  ctx_ = c;
}

ImageHasher::~ImageHasher() {
  auto* c = static_cast<mbedtls_sha256_context*>(ctx_);
  mbedtls_sha256_free(c);
  delete c;
}

void ImageHasher::update(const uint8_t* data, size_t n) {
  if (!n) return;
  if (fed_ == 0) first_ = data[0];
  mbedtls_sha256_update(static_cast<mbedtls_sha256_context*>(ctx_), data, n);
  // Keep the last 32 bytes seen.
  if (n >= 32) {
    std::memcpy(tail_, data + n - 32, 32);
  } else {
    std::memmove(tail_, tail_ + n, 32 - n);
    std::memcpy(tail_ + 32 - n, data, n);
  }
  fed_ += n;
}

ImageError ImageHasher::finish(const Trailer& t) {
  uint8_t h[32];
  mbedtls_sha256_finish(static_cast<mbedtls_sha256_context*>(ctx_), h);
  if (fed_ != t.imageSize) return ImageError::Truncated;
  if (!ctEqual(h, t.imageSha, 32)) return ImageError::HashMismatch;
  if (first_ != 0xE9 || !ctEqual(tail_, t.appDigest, 32)) return ImageError::BadFormat;
  return ImageError::Ok;
}

}  // namespace tglaunch
