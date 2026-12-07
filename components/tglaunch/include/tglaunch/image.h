// Signed Telegram app image on SD (spec 2.5, 2.6): an ESP-IDF app image
// (with its appended SHA-256) followed by a fixed 176-byte trailer.
//
// Trailer layout (little-endian):
//   0   char[8]  magic "TGRSIG01"
//   8   u32      trailer size (176)
//   12  u32      image size (bytes before the trailer)
//   16  u8[32]   SHA-256 of the image bytes
//   48  u8[32]   app digest: the SHA-256 appended by esptool (last 32 image
//                bytes); equals esp_partition_get_sha256() of a slot holding it
//   80  u8[8]    key id: first 8 bytes of SHA-256(uncompressed P-256 point)
//   88  u32      flags (0)
//   92  u32      signature length (DER, <= 72)
//   96  u8[72]   ECDSA P-256 signature over SHA-256(trailer[0..92))
//   168 u32      reserved (0)
//   172 char[4]  end magic "TGR!"
#pragma once

#include <cstddef>
#include <cstdint>

namespace tglaunch {

constexpr size_t kTrailerSize = 176;
constexpr size_t kSignedPrefix = 92;
constexpr size_t kMaxSigLen = 72;

struct PublicKey {
  uint8_t point[65];  // 0x04 || X || Y
};

struct Trailer {
  uint32_t imageSize = 0;
  uint8_t imageSha[32] = {};
  uint8_t appDigest[32] = {};
  uint8_t keyId[8] = {};
  uint32_t flags = 0;
  uint32_t sigLen = 0;
  uint8_t sig[kMaxSigLen] = {};
  uint8_t signedPrefix[kSignedPrefix] = {};  // raw bytes the signature covers
};

enum class ImageError : uint8_t {
  Ok = 0,
  Truncated,        // file too small or sizes inconsistent
  BadFormat,        // magic, sizes or ESP image header wrong
  UnknownKey,       // key id not among embedded keys
  BadSignature,
  HashMismatch,     // image bytes do not match the signed SHA-256
  TooLarge,         // does not fit the target slot
  ReadError,
};

const char* imageErrorName(ImageError e);

// Parses the last kTrailerSize bytes of a file of `fileSize` bytes.
ImageError parseTrailer(const uint8_t* raw, size_t fileSize, Trailer& out);

// Key id of a public key.
void keyIdOf(const PublicKey& key, uint8_t out[8]);

// Verifies the trailer signature with the matching key among `keys`.
ImageError verifyTrailer(const Trailer& t, const PublicKey* keys, size_t keyCount);

// Incremental SHA-256 over the image bytes; also checks the ESP image magic
// and that the last 32 bytes equal the signed app digest.
class ImageHasher {
 public:
  ImageHasher();
  ~ImageHasher();
  ImageHasher(const ImageHasher&) = delete;
  ImageHasher& operator=(const ImageHasher&) = delete;
  void update(const uint8_t* data, size_t n);
  // Call after exactly t.imageSize bytes were fed.
  ImageError finish(const Trailer& t);

 private:
  void* ctx_;
  uint64_t fed_ = 0;
  uint8_t first_ = 0;
  uint8_t tail_[32] = {};
};

}  // namespace tglaunch
