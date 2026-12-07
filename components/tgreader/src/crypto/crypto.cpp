#include "crypto/crypto.h"

#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha512.h>

#include <cstring>
#include <new>

namespace tgr::crypto {

void secureZero(void* p, size_t n) {
  if (p && n) mbedtls_platform_zeroize(p, n);
}

void sha1(const uint8_t* d, size_t n, uint8_t out[20]) { mbedtls_sha1(d, n, out); }
void sha256(const uint8_t* d, size_t n, uint8_t out[32]) { mbedtls_sha256(d, n, out, 0); }
void sha512(const uint8_t* d, size_t n, uint8_t out[64]) { mbedtls_sha512(d, n, out, 0); }

Sha1::Sha1() {
  mbedtls_sha1_init(&ctx_);
  mbedtls_sha1_starts(&ctx_);
}
Sha1::~Sha1() { mbedtls_sha1_free(&ctx_); }
Sha1& Sha1::update(const uint8_t* d, size_t n) {
  mbedtls_sha1_update(&ctx_, d, n);
  return *this;
}
void Sha1::finish(uint8_t out[20]) { mbedtls_sha1_finish(&ctx_, out); }

Sha256::Sha256() {
  mbedtls_sha256_init(&ctx_);
  mbedtls_sha256_starts(&ctx_, 0);
}
Sha256::~Sha256() { mbedtls_sha256_free(&ctx_); }
Sha256& Sha256::update(const uint8_t* d, size_t n) {
  mbedtls_sha256_update(&ctx_, d, n);
  return *this;
}
void Sha256::finish(uint8_t out[32]) { mbedtls_sha256_finish(&ctx_, out); }

// ---------------------------------------------------------------- AES-IGE

static void xor16(uint8_t* dst, const uint8_t* a, const uint8_t* b) {
  for (int i = 0; i < 16; ++i) dst[i] = a[i] ^ b[i];
}

void aesIgeEncrypt(const uint8_t key[32], const uint8_t iv[32], uint8_t* data, size_t len) {
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, key, 256);
  uint8_t prevC[16], prevP[16], tmp[16], p[16];
  std::memcpy(prevC, iv, 16);
  std::memcpy(prevP, iv + 16, 16);
  for (size_t off = 0; off + 16 <= len; off += 16) {
    std::memcpy(p, data + off, 16);
    xor16(tmp, p, prevC);
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, tmp, tmp);
    xor16(data + off, tmp, prevP);
    std::memcpy(prevC, data + off, 16);
    std::memcpy(prevP, p, 16);
  }
  mbedtls_aes_free(&aes);
  secureZero(p, 16);
  secureZero(prevP, 16);
}

struct IgeDecryptor::Impl {
  mbedtls_aes_context aes;
  uint8_t prevC[16];
  uint8_t prevP[16];
};

IgeDecryptor::IgeDecryptor(const uint8_t key[32], const uint8_t iv[32]) : impl_(new Impl) {
  mbedtls_aes_init(&impl_->aes);
  mbedtls_aes_setkey_dec(&impl_->aes, key, 256);
  std::memcpy(impl_->prevC, iv, 16);
  std::memcpy(impl_->prevP, iv + 16, 16);
}

IgeDecryptor::~IgeDecryptor() {
  mbedtls_aes_free(&impl_->aes);
  secureZero(impl_, sizeof(Impl));
  delete impl_;
}

void IgeDecryptor::process(uint8_t* data, size_t len) {
  uint8_t c[16], tmp[16];
  for (size_t off = 0; off + 16 <= len; off += 16) {
    std::memcpy(c, data + off, 16);
    xor16(tmp, c, impl_->prevP);
    mbedtls_aes_crypt_ecb(&impl_->aes, MBEDTLS_AES_DECRYPT, tmp, tmp);
    xor16(data + off, tmp, impl_->prevC);
    std::memcpy(impl_->prevP, data + off, 16);
    std::memcpy(impl_->prevC, c, 16);
  }
}

void aesIgeDecrypt(const uint8_t key[32], const uint8_t iv[32], uint8_t* data, size_t len) {
  IgeDecryptor d(key, iv);
  d.process(data, len);
}

// ---------------------------------------------------------------- AES-GCM

bool gcmEncrypt(const uint8_t key[32], const uint8_t nonce[12], ByteView aad, ByteView plain,
                uint8_t* out, uint8_t tag[16]) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, plain.size(), nonce, 12, aad.data(),
                                      aad.size(), plain.data(), out, 16, tag) == 0;
  mbedtls_gcm_free(&g);
  return ok;
}

bool gcmDecrypt(const uint8_t key[32], const uint8_t nonce[12], ByteView aad, ByteView cipher,
                const uint8_t tag[16], uint8_t* out) {
  mbedtls_gcm_context g;
  mbedtls_gcm_init(&g);
  bool ok = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256) == 0 &&
            mbedtls_gcm_auth_decrypt(&g, cipher.size(), nonce, 12, aad.data(), aad.size(), tag, 16,
                                     cipher.data(), out) == 0;
  mbedtls_gcm_free(&g);
  if (!ok && out) secureZero(out, cipher.size());
  return ok;
}

// ---------------------------------------------------------------- HMAC / PBKDF2

void hmacSha256(ByteView key, ByteView data, uint8_t out[32]) {
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key.data(), key.size(), data.data(),
                  data.size(), out);
}

bool pbkdf2Sha512(ByteView password, ByteView salt, uint32_t iterations, uint8_t* out,
                  size_t outLen, const std::function<bool()>& yield) {
  constexpr size_t kBlock = 128, kHash = 64;
  uint8_t key[kBlock] = {0};
  if (password.size() > kBlock) {
    sha512(password.data(), password.size(), key);
  } else if (!password.empty()) {
    std::memcpy(key, password.data(), password.size());
  }
  uint8_t pad[kBlock];
  mbedtls_sha512_context ipad, opad, work;
  mbedtls_sha512_init(&ipad);
  mbedtls_sha512_init(&opad);
  mbedtls_sha512_init(&work);
  for (size_t i = 0; i < kBlock; ++i) pad[i] = key[i] ^ 0x36;
  mbedtls_sha512_starts(&ipad, 0);
  mbedtls_sha512_update(&ipad, pad, kBlock);
  for (size_t i = 0; i < kBlock; ++i) pad[i] = key[i] ^ 0x5c;
  mbedtls_sha512_starts(&opad, 0);
  mbedtls_sha512_update(&opad, pad, kBlock);
  secureZero(key, sizeof key);
  secureZero(pad, sizeof pad);

  bool ok = true;
  uint8_t u[kHash], t[kHash], inner[kHash];
  uint32_t blockIndex = 1;
  size_t produced = 0;
  while (ok && produced < outLen) {
    uint8_t be[4] = {uint8_t(blockIndex >> 24), uint8_t(blockIndex >> 16), uint8_t(blockIndex >> 8),
                     uint8_t(blockIndex)};
    mbedtls_sha512_clone(&work, &ipad);
    mbedtls_sha512_update(&work, salt.data(), salt.size());
    mbedtls_sha512_update(&work, be, 4);
    mbedtls_sha512_finish(&work, inner);
    mbedtls_sha512_clone(&work, &opad);
    mbedtls_sha512_update(&work, inner, kHash);
    mbedtls_sha512_finish(&work, u);
    std::memcpy(t, u, kHash);
    for (uint32_t it = 1; it < iterations; ++it) {
      mbedtls_sha512_clone(&work, &ipad);
      mbedtls_sha512_update(&work, u, kHash);
      mbedtls_sha512_finish(&work, inner);
      mbedtls_sha512_clone(&work, &opad);
      mbedtls_sha512_update(&work, inner, kHash);
      mbedtls_sha512_finish(&work, u);
      for (size_t i = 0; i < kHash; ++i) t[i] ^= u[i];
      if ((it & 127) == 0 && yield && !yield()) {
        ok = false;
        break;
      }
    }
    size_t take = outLen - produced < kHash ? outLen - produced : kHash;
    std::memcpy(out + produced, t, take);
    produced += take;
    ++blockIndex;
  }
  mbedtls_sha512_free(&ipad);
  mbedtls_sha512_free(&opad);
  mbedtls_sha512_free(&work);
  secureZero(u, sizeof u);
  secureZero(t, sizeof t);
  secureZero(inner, sizeof inner);
  if (!ok) secureZero(out, outLen);
  return ok;
}

// ---------------------------------------------------------------- BigNum

#define MPI(x) static_cast<mbedtls_mpi*>((x).mpi_)
#define CMPI(x) static_cast<const mbedtls_mpi*>((x).mpi_)

BigNum::BigNum() : mpi_(new mbedtls_mpi) { mbedtls_mpi_init(MPI(*this)); }
BigNum::BigNum(uint32_t v) : BigNum() { mbedtls_mpi_lset(MPI(*this), static_cast<mbedtls_mpi_sint>(v)); }
BigNum::BigNum(ByteView be) : BigNum() { setBytes(be); }
BigNum::~BigNum() {
  if (mpi_) {
    mbedtls_mpi_free(MPI(*this));  // mbedtls zeroizes limbs on free
    delete MPI(*this);
  }
}
BigNum::BigNum(const BigNum& o) : BigNum() { mbedtls_mpi_copy(MPI(*this), CMPI(o)); }
BigNum& BigNum::operator=(const BigNum& o) {
  if (this != &o) mbedtls_mpi_copy(MPI(*this), CMPI(o));
  return *this;
}
BigNum::BigNum(BigNum&& o) noexcept : mpi_(o.mpi_) { o.mpi_ = nullptr; }
BigNum& BigNum::operator=(BigNum&& o) noexcept {
  if (this != &o) {
    if (mpi_) {
      mbedtls_mpi_free(MPI(*this));
      delete MPI(*this);
    }
    mpi_ = o.mpi_;
    o.mpi_ = nullptr;
  }
  return *this;
}

bool BigNum::setBytes(ByteView be) { return mbedtls_mpi_read_binary(MPI(*this), be.data(), be.size()) == 0; }
bool BigNum::toBytes(uint8_t* out, size_t len) const { return mbedtls_mpi_write_binary(CMPI(*this), out, len) == 0; }
Bytes BigNum::toBytes(size_t len) const {
  Bytes b(len);
  if (!toBytes(b.data(), len)) b.clear();
  return b;
}
size_t BigNum::bitLength() const { return mbedtls_mpi_bitlen(CMPI(*this)); }
int BigNum::compare(const BigNum& o) const { return mbedtls_mpi_cmp_mpi(CMPI(*this), CMPI(o)); }
int BigNum::compare(uint32_t v) const { return mbedtls_mpi_cmp_int(CMPI(*this), static_cast<mbedtls_mpi_sint>(v)); }

BigNum BigNum::add(const BigNum& a, const BigNum& b) {
  BigNum r;
  mbedtls_mpi_add_mpi(MPI(r), CMPI(a), CMPI(b));
  return r;
}
BigNum BigNum::sub(const BigNum& a, const BigNum& b) {
  BigNum r;
  mbedtls_mpi_sub_mpi(MPI(r), CMPI(a), CMPI(b));
  return r;
}
BigNum BigNum::mul(const BigNum& a, const BigNum& b) {
  BigNum r;
  mbedtls_mpi_mul_mpi(MPI(r), CMPI(a), CMPI(b));
  return r;
}
BigNum BigNum::mod(const BigNum& a, const BigNum& m) {
  BigNum r;
  mbedtls_mpi_mod_mpi(MPI(r), CMPI(a), CMPI(m));
  return r;
}
BigNum BigNum::modExp(const BigNum& base, const BigNum& exp, const BigNum& m) {
  BigNum r;
  mbedtls_mpi_exp_mod(MPI(r), CMPI(base), CMPI(exp), CMPI(m), nullptr);
  return r;
}
BigNum BigNum::shiftLeft(const BigNum& a, size_t bits) {
  BigNum r(a);
  mbedtls_mpi_shift_l(MPI(r), bits);
  return r;
}
BigNum BigNum::shiftRight(const BigNum& a, size_t bits) {
  BigNum r(a);
  mbedtls_mpi_shift_r(MPI(r), bits);
  return r;
}
uint32_t BigNum::modU32(uint32_t m) const {
  mbedtls_mpi_uint r = 0;
  mbedtls_mpi_mod_int(&r, CMPI(*this), static_cast<mbedtls_mpi_sint>(m));
  return static_cast<uint32_t>(r);
}

namespace {
int rngTrampoline(void* ctx, unsigned char* out, size_t len) {
  auto* fn = static_cast<const std::function<bool(uint8_t*, size_t)>*>(ctx);
  return (*fn)(out, len) ? 0 : -1;
}
}  // namespace

bool BigNum::isProbablePrime(const std::function<bool(uint8_t*, size_t)>& rng) const {
  return mbedtls_mpi_is_prime_ext(CMPI(*this), 40, rngTrampoline,
                                  const_cast<std::function<bool(uint8_t*, size_t)>*>(&rng)) == 0;
}

// ---------------------------------------------------------------- pq

namespace {
// 64-bit modular multiplication without __int128 (Xtensa has none).
uint64_t mulMod(uint64_t a, uint64_t b, uint64_t m) {
  uint64_t r = 0;
  a %= m;
  while (b) {
    if (b & 1) {
      r = (r >= m - a) ? r - (m - a) : r + a;
    }
    b >>= 1;
    a = (a >= m - a) ? a - (m - a) : a + a;
  }
  return r;
}
uint64_t gcd(uint64_t a, uint64_t b) {
  while (b) {
    uint64_t t = a % b;
    a = b;
    b = t;
  }
  return a;
}
}  // namespace

uint64_t factorizePq(uint64_t pq) {
  if (pq < 4) return 0;
  if ((pq & 1) == 0) return 2;
  for (uint64_t c = 1; c < 64; ++c) {
    uint64_t y = 2, x = 2, g = 1, q = 1, ys = 2;
    uint64_t r = 1;
    const uint64_t m = 128;
    auto f = [&](uint64_t v) { return (mulMod(v, v, pq) + c) % pq; };
    do {
      x = y;
      for (uint64_t i = 0; i < r; ++i) y = f(y);
      uint64_t k = 0;
      do {
        ys = y;
        uint64_t lim = (m < r - k) ? m : r - k;
        for (uint64_t i = 0; i < lim; ++i) {
          y = f(y);
          q = mulMod(q, x > y ? x - y : y - x, pq);
        }
        g = gcd(q, pq);
        k += m;
      } while (k < r && g == 1);
      r <<= 1;
    } while (g == 1 && r < (uint64_t(1) << 40));
    if (g == pq) {
      do {
        ys = f(ys);
        g = gcd(x > ys ? x - ys : ys - x, pq);
      } while (g == 1);
    }
    if (g != pq && g > 1) {
      uint64_t o = pq / g;
      return g < o ? g : o;
    }
  }
  return 0;
}

}  // namespace tgr::crypto
