// Permanent auth key creation with the checks from the MTProto security
// guidelines: nonces, RSA_PAD, server DH parameters, g_a/g_b ranges.
#include <cstring>

#include "crypto/crypto.h"
#include "mtproto/session.h"
#include "tl/tl.h"

namespace tgr::mt {

namespace {

using crypto::BigNum;

bool rng(Port& port, uint8_t* p, size_t n) { return port.random(p, n); }

Bytes beU64(uint64_t v) {
  Bytes b;
  bool started = false;
  for (int i = 7; i >= 0; --i) {
    uint8_t x = uint8_t(v >> (i * 8));
    if (x || started) {
      b.push_back(x);
      started = true;
    }
  }
  return b;
}

// RSA_PAD (MTProto 2.0) of up to 144 bytes of data.
bool rsaPad(Port& port, ByteView data, const RsaKey& key, uint8_t out[256]) {
  if (data.size() > 144) return false;
  BigNum n(key.n), e(key.e);
  for (int attempt = 0; attempt < 16; ++attempt) {
    uint8_t withPad[192];
    std::memcpy(withPad, data.data(), data.size());
    if (!rng(port, withPad + data.size(), 192 - data.size())) return false;
    uint8_t tempKey[32];
    if (!rng(port, tempKey, 32)) return false;
    uint8_t dataWithHash[224];
    for (int i = 0; i < 192; ++i) dataWithHash[i] = withPad[191 - i];
    crypto::Sha256().update(tempKey, 32).update(withPad, 192).finish(dataWithHash + 192);
    uint8_t zeroIv[32] = {0};
    crypto::aesIgeEncrypt(tempKey, zeroIv, dataWithHash, 224);
    uint8_t h[32];
    crypto::sha256(dataWithHash, 224, h);
    uint8_t keyAes[256];
    for (int i = 0; i < 32; ++i) keyAes[i] = tempKey[i] ^ h[i];
    std::memcpy(keyAes + 32, dataWithHash, 224);
    crypto::secureZero(tempKey, 32);
    BigNum m{ByteView(keyAes, 256)};
    if (m.compare(n) >= 0) continue;
    BigNum c = BigNum::modExp(m, e, n);
    bool ok = c.toBytes(out, 256);
    crypto::secureZero(keyAes, sizeof keyAes);
    crypto::secureZero(withPad, sizeof withPad);
    return ok;
  }
  return false;
}

void tmpAesKeyIv(const uint8_t newNonce[32], const uint8_t serverNonce[16], uint8_t key[32],
                 uint8_t iv[32]) {
  uint8_t a[20], b[20], c[20];
  crypto::Sha1().update(newNonce, 32).update(serverNonce, 16).finish(a);
  crypto::Sha1().update(serverNonce, 16).update(newNonce, 32).finish(b);
  crypto::Sha1().update(newNonce, 32).update(newNonce, 32).finish(c);
  std::memcpy(key, a, 20);
  std::memcpy(key + 20, b, 12);
  std::memcpy(iv, b + 12, 8);
  std::memcpy(iv + 8, c, 20);
  std::memcpy(iv + 28, newNonce, 4);
}

bool checkDhPrime(Port& port, const BigNum& p, int32_t g) {
  if (p.bitLength() != 2048) return false;
  Bytes pb = p.toBytes(256);
  if (ByteView(pb) != knownDhPrime()) {
    auto r = [&port](uint8_t* b, size_t n) { return port.random(b, n); };
    if (!p.isProbablePrime(r)) return false;
    BigNum q = BigNum::shiftRight(BigNum::sub(p, BigNum(1u)), 1);
    if (!q.isProbablePrime(r)) return false;
  }
  switch (g) {
    case 2: return p.modU32(8) == 7;
    case 3: return p.modU32(3) == 2;
    case 4: return true;
    case 5: { uint32_t m = p.modU32(5); return m == 1 || m == 4; }
    case 6: { uint32_t m = p.modU32(24); return m == 19 || m == 23; }
    case 7: { uint32_t m = p.modU32(7); return m == 3 || m == 5 || m == 6; }
    default: return false;
  }
}

// 1 < x < p-1 and 2^(2048-64) <= x <= p - 2^(2048-64)
bool checkDhValue(const BigNum& x, const BigNum& p) {
  BigNum low = BigNum::shiftLeft(BigNum(1u), 2048 - 64);
  BigNum high = BigNum::sub(p, low);
  return x.compare(BigNum(1u)) > 0 && x.compare(BigNum::sub(p, BigNum(1u))) < 0 &&
         x.compare(low) >= 0 && x.compare(high) <= 0;
}

}  // namespace

HandshakeResult createAuthKey(Session& s, int32_t dcId, bool testDc, const std::vector<RsaKey>& keys,
                              const Deadline& dl) {
  HandshakeResult res;
  Port& port = s.port();
  auto fail = [&](ErrorCode c) {
    res.code = c;
    res.key.wipe();
    return res;
  };

  uint8_t nonce[16];
  if (!rng(port, nonce, 16)) return fail(ErrorCode::EntropyUnavailable);

  // 1. req_pq_multi -> resPQ
  tl::Writer w;
  w.u32(tl::fn::req_pq_multi);
  w.raw(ByteView(nonce, 16));
  if (s.sendPlain(ByteView(w.buffer())) != NetStatus::Ok) return fail(ErrorCode::NetworkUnavailable);
  LargeBuf body;
  ErrorCode e = s.recvPlain(body, dl);
  if (e != ErrorCode::Ok) return fail(e);
  tl::Reader r(body.view());
  if (r.u32() != tl::id::resPQ) return fail(ErrorCode::ProtocolViolation);
  ByteView rn = r.raw(16);
  ByteView sn = r.raw(16);
  if (!r.ok()) return fail(ErrorCode::ProtocolViolation);
  uint8_t serverNonce[16];
  std::memcpy(serverNonce, sn.data(), 16);
  ByteView pqBytes = r.bytes();
  if (r.u32() != tl::kVector) return fail(ErrorCode::ProtocolViolation);
  uint32_t nfp = r.u32();
  if (!r.ok() || nfp > 64 || rn != ByteView(nonce, 16) || pqBytes.size() > 8)
    return fail(ErrorCode::ProtocolViolation);
  const RsaKey* key = nullptr;
  for (uint32_t i = 0; i < nfp; ++i) {
    int64_t fp = r.i64();
    for (const auto& k : keys)
      if (!key && k.fingerprint == fp) key = &k;
  }
  if (!r.ok() || !key) return fail(ErrorCode::ProtocolViolation);

  uint64_t pq = 0;
  for (uint8_t b : pqBytes) pq = pq << 8 | b;
  uint64_t p = crypto::factorizePq(pq);
  if (!p) return fail(ErrorCode::ProtocolViolation);
  uint64_t q = pq / p;

  // 2. req_DH_params
  uint8_t newNonce[32];
  if (!rng(port, newNonce, 32)) return fail(ErrorCode::EntropyUnavailable);
  tl::Writer inner;
  inner.u32(tl::id::p_q_inner_data_dc);
  inner.bytes(pqBytes);
  inner.bytes(ByteView(beU64(p)));
  inner.bytes(ByteView(beU64(q)));
  inner.raw(ByteView(nonce, 16));
  inner.raw(ByteView(serverNonce, 16));
  inner.raw(ByteView(newNonce, 32));
  inner.i32(testDc ? 10000 + dcId : dcId);
  uint8_t encrypted[256];
  if (!rsaPad(port, ByteView(inner.buffer()), *key, encrypted)) return fail(ErrorCode::EntropyUnavailable);
  crypto::secureZero(inner.buffer().data(), inner.size());

  tl::Writer req;
  req.u32(tl::fn::req_DH_params);
  req.raw(ByteView(nonce, 16));
  req.raw(ByteView(serverNonce, 16));
  req.bytes(ByteView(beU64(p)));
  req.bytes(ByteView(beU64(q)));
  req.i64(key->fingerprint);
  req.bytes(ByteView(encrypted, 256));
  if (s.sendPlain(ByteView(req.buffer())) != NetStatus::Ok) return fail(ErrorCode::NetworkUnavailable);
  e = s.recvPlain(body, dl);
  if (e != ErrorCode::Ok) return fail(e);

  r = tl::Reader(body.view());
  uint32_t c = r.u32();
  if (c != tl::id::server_DH_params_ok) return fail(ErrorCode::ProtocolViolation);
  if (r.raw(16) != ByteView(nonce, 16) || r.raw(16) != ByteView(serverNonce, 16))
    return fail(ErrorCode::ProtocolViolation);
  ByteView encAnswer = r.bytes();
  if (!r.ok() || encAnswer.size() % 16 != 0 || encAnswer.size() < 32 || encAnswer.size() > 4096)
    return fail(ErrorCode::ProtocolViolation);

  uint8_t tmpKey[32], tmpIv[32];
  tmpAesKeyIv(newNonce, serverNonce, tmpKey, tmpIv);
  Bytes answer = encAnswer.toBytes();
  crypto::aesIgeDecrypt(tmpKey, tmpIv, answer.data(), answer.size());

  tl::Reader ar(ByteView(answer).sub(20));
  if (ar.u32() != tl::id::server_DH_inner_data) return fail(ErrorCode::ProtocolViolation);
  ByteView an = ar.raw(16), asn = ar.raw(16);
  int32_t g = ar.i32();
  ByteView dhPrime = ar.bytes();
  ByteView gaBytes = ar.bytes();
  int32_t serverTime = ar.i32();
  if (!ar.ok()) return fail(ErrorCode::ProtocolViolation);
  size_t innerLen = ar.pos();
  uint8_t h[20];
  crypto::sha1(answer.data() + 20, innerLen, h);
  if (std::memcmp(h, answer.data(), 20) != 0 || answer.size() - 20 - innerLen >= 16)
    return fail(ErrorCode::ProtocolViolation);
  if (an != ByteView(nonce, 16) || asn != ByteView(serverNonce, 16)) return fail(ErrorCode::ProtocolViolation);
  s.clock().syncUnixSec(serverTime);

  BigNum dhP(dhPrime), gA(gaBytes);
  BigNum gBig(static_cast<uint32_t>(g));
  if (!checkDhPrime(port, dhP, g) || !checkDhValue(gA, dhP)) return fail(ErrorCode::ProtocolViolation);
  port.yield();

  // 3. set_client_DH_params (with dh_gen_retry support)
  uint64_t retryId = 0;
  for (int round = 0; round < 3; ++round) {
    if (dl.cancelled()) return fail(ErrorCode::Cancelled);
    uint8_t bRaw[256];
    if (!rng(port, bRaw, 256)) return fail(ErrorCode::EntropyUnavailable);
    BigNum b{ByteView(bRaw, 256)};
    crypto::secureZero(bRaw, 256);
    BigNum gB = BigNum::modExp(gBig, b, dhP);
    port.yield();
    if (!checkDhValue(gB, dhP)) continue;
    BigNum authKey = BigNum::modExp(gA, b, dhP);
    port.yield();
    uint8_t authKeyBytes[256];
    authKey.toBytes(authKeyBytes, 256);

    tl::Writer cd;
    cd.u32(tl::id::client_DH_inner_data);
    cd.raw(ByteView(nonce, 16));
    cd.raw(ByteView(serverNonce, 16));
    cd.u64(retryId);
    cd.bytes(ByteView(gB.toBytes(256)));
    Bytes dataWithHash(20);
    crypto::sha1(cd.buffer().data(), cd.size(), dataWithHash.data());
    append(dataWithHash, ByteView(cd.buffer()));
    size_t padTo = (dataWithHash.size() + 15) / 16 * 16;
    size_t old = dataWithHash.size();
    dataWithHash.resize(padTo);
    if (!rng(port, dataWithHash.data() + old, padTo - old)) return fail(ErrorCode::EntropyUnavailable);
    crypto::aesIgeEncrypt(tmpKey, tmpIv, dataWithHash.data(), dataWithHash.size());

    tl::Writer set;
    set.u32(tl::fn::set_client_DH_params);
    set.raw(ByteView(nonce, 16));
    set.raw(ByteView(serverNonce, 16));
    set.bytes(ByteView(dataWithHash));
    if (s.sendPlain(ByteView(set.buffer())) != NetStatus::Ok) return fail(ErrorCode::NetworkUnavailable);
    e = s.recvPlain(body, dl);
    if (e != ErrorCode::Ok) return fail(e);

    uint8_t auxHash[20];
    crypto::sha1(authKeyBytes, 256, auxHash);
    tl::Reader gr(body.view());
    uint32_t gc = gr.u32();
    if (gr.raw(16) != ByteView(nonce, 16) || gr.raw(16) != ByteView(serverNonce, 16))
      return fail(ErrorCode::ProtocolViolation);
    ByteView nnh = gr.raw(16);
    if (!gr.ok()) return fail(ErrorCode::ProtocolViolation);
    uint8_t marker = gc == tl::id::dh_gen_ok ? 1 : gc == tl::id::dh_gen_retry ? 2 : 3;
    uint8_t expect[20];
    crypto::Sha1().update(newNonce, 32).update(&marker, 1).update(auxHash, 8).finish(expect);
    if (std::memcmp(expect + 4, nnh.data(), 16) != 0) return fail(ErrorCode::ProtocolViolation);
    if (gc == tl::id::dh_gen_ok) {
      res.key.set(authKeyBytes);
      res.salt = loadLe64(newNonce) ^ loadLe64(serverNonce);
      crypto::secureZero(authKeyBytes, 256);
      crypto::secureZero(newNonce, 32);
      crypto::secureZero(tmpKey, 32);
      crypto::secureZero(tmpIv, 32);
      res.code = ErrorCode::Ok;
      return res;
    }
    crypto::secureZero(authKeyBytes, 256);
    if (gc != tl::id::dh_gen_retry) return fail(ErrorCode::ProtocolViolation);
    retryId = loadLe64(auxHash);
  }
  return fail(ErrorCode::ProtocolViolation);
}

}  // namespace tgr::mt
