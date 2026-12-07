// Crypto primitives over mbedTLS (spec 1: AES, SHA and bignum come from mbedTLS).
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>

#include "core/bytes.h"

namespace tgr::crypto {

void secureZero(void* p, size_t n);

void sha1(const uint8_t* d, size_t n, uint8_t out[20]);
void sha256(const uint8_t* d, size_t n, uint8_t out[32]);
void sha512(const uint8_t* d, size_t n, uint8_t out[64]);

class Sha1 {
 public:
  Sha1();
  ~Sha1();
  Sha1(const Sha1&) = delete;
  Sha1& operator=(const Sha1&) = delete;
  Sha1& update(const uint8_t* d, size_t n);
  Sha1& update(ByteView v) { return update(v.data(), v.size()); }
  void finish(uint8_t out[20]);

 private:
  mbedtls_sha1_context ctx_;
};

class Sha256 {
 public:
  Sha256();
  ~Sha256();
  Sha256(const Sha256&) = delete;
  Sha256& operator=(const Sha256&) = delete;
  Sha256& update(const uint8_t* d, size_t n);
  Sha256& update(ByteView v) { return update(v.data(), v.size()); }
  void finish(uint8_t out[32]);

 private:
  mbedtls_sha256_context ctx_;
};

// AES-256-IGE (MTProto). len must be a multiple of 16.
void aesIgeEncrypt(const uint8_t key[32], const uint8_t iv[32], uint8_t* data, size_t len);
void aesIgeDecrypt(const uint8_t key[32], const uint8_t iv[32], uint8_t* data, size_t len);

// Streaming IGE decryptor for frames that must not be buffered (spec 7.2).
class IgeDecryptor {
 public:
  IgeDecryptor(const uint8_t key[32], const uint8_t iv[32]);
  ~IgeDecryptor();
  void process(uint8_t* data, size_t len);  // len % 16 == 0

 private:
  struct Impl;
  Impl* impl_;
};

// AES-256-GCM with a 16 byte tag. decrypt returns false if the tag is wrong.
bool gcmEncrypt(const uint8_t key[32], const uint8_t nonce[12], ByteView aad, ByteView plain,
                uint8_t* out, uint8_t tag[16]);
bool gcmDecrypt(const uint8_t key[32], const uint8_t nonce[12], ByteView aad, ByteView cipher,
                const uint8_t tag[16], uint8_t* out);

void hmacSha256(ByteView key, ByteView data, uint8_t out[32]);

// PBKDF2-HMAC-SHA512 with precomputed ipad/opad states. `yield` is invoked
// periodically; returning false aborts (deadline / cancel).
bool pbkdf2Sha512(ByteView password, ByteView salt, uint32_t iterations, uint8_t* out,
                  size_t outLen, const std::function<bool()>& yield);

// Arbitrary precision integer (wrapper over mbedtls_mpi).
class BigNum {
 public:
  BigNum();
  explicit BigNum(uint32_t v);
  explicit BigNum(ByteView be);
  ~BigNum();
  BigNum(const BigNum& o);
  BigNum& operator=(const BigNum& o);
  BigNum(BigNum&& o) noexcept;
  BigNum& operator=(BigNum&& o) noexcept;

  bool setBytes(ByteView be);
  // Big-endian, left padded to `len`; returns false if it does not fit.
  bool toBytes(uint8_t* out, size_t len) const;
  Bytes toBytes(size_t len) const;
  size_t bitLength() const;
  int compare(const BigNum& o) const;
  int compare(uint32_t v) const;
  bool isZero() const { return compare(0u) == 0; }

  static BigNum add(const BigNum& a, const BigNum& b);
  static BigNum sub(const BigNum& a, const BigNum& b);
  static BigNum mul(const BigNum& a, const BigNum& b);
  static BigNum mod(const BigNum& a, const BigNum& m);   // non-negative result
  static BigNum modExp(const BigNum& base, const BigNum& exp, const BigNum& m);
  static BigNum shiftLeft(const BigNum& a, size_t bits);
  static BigNum shiftRight(const BigNum& a, size_t bits);
  bool isProbablePrime(const std::function<bool(uint8_t*, size_t)>& rng) const;
  uint32_t modU32(uint32_t m) const;

  void* raw() { return mpi_; }
  const void* raw() const { return mpi_; }

 private:
  void* mpi_;
};

// Pollard rho (Brent); returns the smaller factor of pq or 0.
uint64_t factorizePq(uint64_t pq);

}  // namespace tgr::crypto
