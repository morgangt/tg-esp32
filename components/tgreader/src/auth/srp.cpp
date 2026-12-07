#include "auth/srp.h"

#include <cstring>

#include "crypto/crypto.h"
#include "mtproto/builtin.h"

namespace tgr::auth {

using crypto::BigNum;

namespace {

void sh(ByteView data, ByteView salt, uint8_t out[32]) {
  crypto::Sha256().update(salt).update(data).update(salt).finish(out);
}

Bytes pad256(const BigNum& v) { return v.toBytes(256); }

void h(std::initializer_list<ByteView> parts, uint8_t out[32]) {
  crypto::Sha256 s;
  for (auto p : parts) s.update(p);
  s.finish(out);
}

bool validGroup(const BigNum& p, int32_t g, const std::function<bool(uint8_t*, size_t)>& rng) {
  if (p.bitLength() != 2048) return false;
  Bytes pb = p.toBytes(256);
  if (ByteView(pb) != mt::knownDhPrime()) {
    if (!p.isProbablePrime(rng)) return false;
    if (!BigNum::shiftRight(BigNum::sub(p, BigNum(1u)), 1).isProbablePrime(rng)) return false;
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

}  // namespace

SrpResult computeSrp(const SrpParams& prm, ByteView password,
                     const std::function<bool(uint8_t*, size_t)>& rng,
                     const std::function<bool()>& yield) {
  SrpResult res;
  BigNum p(ByteView(prm.p)), gB(ByteView(prm.srpB));
  BigNum g(static_cast<uint32_t>(prm.g));
  if (!validGroup(p, prm.g, rng)) {
    res.code = ErrorCode::ProtocolViolation;
    return res;
  }
  if (gB.compare(BigNum(1u)) <= 0 || gB.compare(BigNum::sub(p, BigNum(1u))) >= 0) {
    res.code = ErrorCode::ProtocolViolation;
    return res;
  }
  if (yield && !yield()) return res.code = ErrorCode::Cancelled, res;

  // x = PH2(password, salt1, salt2)
  uint8_t t1[32], t2[32], hash[64], x[32];
  sh(password, ByteView(prm.salt1), t1);
  sh(ByteView(t1, 32), ByteView(prm.salt2), t2);
  if (!crypto::pbkdf2Sha512(ByteView(t2, 32), ByteView(prm.salt1), 100000, hash, 64, yield)) {
    crypto::secureZero(t1, 32);
    crypto::secureZero(t2, 32);
    res.code = ErrorCode::Cancelled;
    return res;
  }
  sh(ByteView(hash, 64), ByteView(prm.salt2), x);
  crypto::secureZero(t1, 32);
  crypto::secureZero(t2, 32);
  crypto::secureZero(hash, 64);
  BigNum xBn{ByteView(x, 32)};

  Bytes pPad = pad256(p), gPad = pad256(g), bPad = pad256(gB);
  BigNum v = BigNum::modExp(g, xBn, p);
  if (yield && !yield()) return res.code = ErrorCode::Cancelled, res;
  uint8_t kh[32];
  h({ByteView(pPad), ByteView(gPad)}, kh);
  BigNum k{ByteView(kh, 32)};

  for (int attempt = 0; attempt < 8; ++attempt) {
    uint8_t aRaw[256];
    if (!rng(aRaw, 256)) {
      res.code = ErrorCode::EntropyUnavailable;
      return res;
    }
    BigNum a{ByteView(aRaw, 256)};
    crypto::secureZero(aRaw, 256);
    BigNum gA = BigNum::modExp(g, a, p);
    if (yield && !yield()) return res.code = ErrorCode::Cancelled, res;
    if (gA.compare(BigNum(1u)) <= 0 || gA.compare(BigNum::sub(p, BigNum(1u))) >= 0) continue;
    Bytes aPad = pad256(gA);
    uint8_t uh[32];
    h({ByteView(aPad), ByteView(bPad)}, uh);
    BigNum u{ByteView(uh, 32)};
    if (u.isZero()) continue;

    BigNum kv = BigNum::mod(BigNum::mul(k, v), p);
    BigNum t = BigNum::sub(gB, kv);
    if (t.compare(0u) < 0) t = BigNum::add(t, p);
    t = BigNum::mod(t, p);
    BigNum exp = BigNum::add(a, BigNum::mul(u, xBn));
    BigNum s = BigNum::modExp(t, exp, p);
    if (yield && !yield()) return res.code = ErrorCode::Cancelled, res;
    Bytes sPad = pad256(s);
    uint8_t kk[32];
    crypto::sha256(sPad.data(), sPad.size(), kk);
    crypto::secureZero(sPad.data(), sPad.size());

    uint8_t hp[32], hg[32], hs1[32], hs2[32];
    crypto::sha256(pPad.data(), pPad.size(), hp);
    crypto::sha256(gPad.data(), gPad.size(), hg);
    for (int i = 0; i < 32; ++i) hp[i] ^= hg[i];
    crypto::sha256(prm.salt1.data(), prm.salt1.size(), hs1);
    crypto::sha256(prm.salt2.data(), prm.salt2.size(), hs2);
    uint8_t m1[32];
    h({ByteView(hp, 32), ByteView(hs1, 32), ByteView(hs2, 32), ByteView(aPad), ByteView(bPad),
       ByteView(kk, 32)},
      m1);
    crypto::secureZero(kk, 32);
    crypto::secureZero(x, 32);
    res.a = std::move(aPad);
    res.m1.assign(m1, m1 + 32);
    res.code = ErrorCode::Ok;
    return res;
  }
  res.code = ErrorCode::EntropyUnavailable;
  return res;
}

}  // namespace tgr::auth
