#include <cstring>

#include "core/bytes.h"
#include "crypto/crypto.h"
#include "test.h"

using namespace tgr;
using namespace tgr::crypto;

TEST(sha_vectors) {
  uint8_t out[64];
  sha1(reinterpret_cast<const uint8_t*>("abc"), 3, out);
  CHECK_EQ(toHex(ByteView(out, 20)), std::string("a9993e364706816aba3e25717850c26c9cd0d89d"));
  sha256(reinterpret_cast<const uint8_t*>("abc"), 3, out);
  CHECK_EQ(toHex(ByteView(out, 32)),
           std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
  Sha256 s;
  s.update(reinterpret_cast<const uint8_t*>("a"), 1).update(reinterpret_cast<const uint8_t*>("bc"), 2);
  s.finish(out);
  CHECK_EQ(toHex(ByteView(out, 32)),
           std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
}

TEST(aes_ige_roundtrip_and_vector) {
  uint8_t key[32], iv[32], pt[64];
  for (int i = 0; i < 32; ++i) key[i] = uint8_t(i), iv[i] = uint8_t(32 + i);
  for (int i = 0; i < 64; ++i) pt[i] = uint8_t(i * 7);
  uint8_t buf[64];
  std::memcpy(buf, pt, 64);
  aesIgeEncrypt(key, iv, buf, 64);
  CHECK_EQ(toHex(ByteView(buf, 64)),
           std::string("cc0c5d515adb2aaaae819c8bbd2731cf61b0d03bea09707d9ff68ee10dd151ad"
                       "0298448342333558988043fdead0e3d8451fd4df8eaf9d97b6659f82bdec1fbe"));
  // streaming decryption in uneven chunks
  IgeDecryptor d(key, iv);
  d.process(buf, 16);
  d.process(buf + 16, 48);
  CHECK(std::memcmp(buf, pt, 64) == 0);
}

TEST(aes_gcm_vector) {
  uint8_t key[32], nonce[12], pt[37];
  for (int i = 0; i < 32; ++i) key[i] = uint8_t(i);
  for (int i = 0; i < 12; ++i) nonce[i] = uint8_t(i);
  for (int i = 0; i < 37; ++i) pt[i] = uint8_t(i * 7);
  uint8_t ct[37], tag[16];
  REQUIRE(gcmEncrypt(key, nonce, ByteView(std::string_view("hdr")), ByteView(pt, 37), ct, tag));
  CHECK_EQ(toHex(ByteView(ct, 37)) + toHex(ByteView(tag, 16)),
           std::string("4705d80ed9c6e82ab57ed1c6e5b21a04f3a1f9b17ce8c5dd90c85338d9a2d26be1f7400953"
                       "e5616b59113d52ef72d4f137205b3689"));
  uint8_t back[37];
  CHECK(gcmDecrypt(key, nonce, ByteView(std::string_view("hdr")), ByteView(ct, 37), tag, back));
  CHECK(std::memcmp(back, pt, 37) == 0);
  tag[0] ^= 1;
  CHECK(!gcmDecrypt(key, nonce, ByteView(std::string_view("hdr")), ByteView(ct, 37), tag, back));
}

TEST(hmac_pbkdf2_vectors) {
  uint8_t out[80];
  hmacSha256(ByteView(std::string_view("key")), ByteView(std::string_view("data")), out);
  CHECK_EQ(toHex(ByteView(out, 32)),
           std::string("5031fe3d989c6d1537a013fa6e739da23463fdaec3b70137d828e36ace221bd0"));
  int yields = 0;
  REQUIRE(pbkdf2Sha512(ByteView(std::string_view("password")), ByteView(std::string_view("salt")), 1000,
                       out, 64, [&] { ++yields; return true; }));
  CHECK_EQ(toHex(ByteView(out, 64)),
           std::string("afe6c5530785b6cc6b1c6453384731bd5ee432ee549fd42fb6695779ad8a1c5bf59de69c48f774efc"
                       "4007d5298f9033c0241d5ab69305e7b64eceeb8d834cfec"));
  CHECK(yields >= 7);
  std::string longPw(200, 'p');
  REQUIRE(pbkdf2Sha512(ByteView(longPw), ByteView(std::string_view("salt")), 3, out, 80, nullptr));
  CHECK_EQ(toHex(ByteView(out, 80)),
           std::string("0499d2f52a54272883fc04786c49cbfe54771bb53aa16a2f8d3fdad6a6ef15fad0133b49b8e08dc4bb"
                       "d208c754356edd34d0e5e2516c4975f9150c616cc96d356e8358be8ec6f4dd31f51d5bef0bb3cb"));
  // abort via yield
  CHECK(!pbkdf2Sha512(ByteView(longPw), ByteView(std::string_view("salt")), 1000, out, 64,
                      [] { return false; }));
}

TEST(bignum_modexp) {
  BigNum b(fromHex("1234567890abcdef")), e(fromHex("0fedcba987654321"));
  BigNum m = BigNum::sub(BigNum::shiftLeft(BigNum(1u), 127), BigNum(1u));
  BigNum r = BigNum::modExp(b, e, m);
  CHECK_EQ(toHex(r.toBytes(16)), std::string("2a767415dbb277360980ef5f7e8f9abe"));
  CHECK_EQ(m.bitLength(), size_t(127));
  CHECK(BigNum(5u).compare(BigNum(3u)) > 0);
}

TEST(pq_factorization) {
  // Example from the MTProto documentation.
  CHECK_EQ(factorizePq(0x17ED48941A08F981ull), uint64_t(0x494C553B));
  CHECK_EQ(factorizePq(uint64_t(1000000007) * 998244353ull), uint64_t(998244353));
}

TEST_MAIN()
