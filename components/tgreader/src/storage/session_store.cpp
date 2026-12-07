#include "storage/session_store.h"

#include <cstring>

#include "crypto/crypto.h"

namespace tgr::storage {

namespace {
const char* kSlotNames[2] = {"session.a", "session.b"};
const char* kDevKey = "devkey";
const char* kPendingWipe = "pendwipe";
const uint8_t kMagic[4] = {'T', 'G', 'R', 'S'};
constexpr size_t kTag = 16;
constexpr size_t kPlainSize = 1 + 1 + 4 + 256 + 8 + 8 + 1 + 1 + 8 + 8 + 8;

struct Header {
  uint16_t version = 0;
  uint64_t generation = 0;
  uint8_t salt[16];
  uint8_t nonce[12];
  uint8_t kcv[8];
  uint32_t ctLen = 0;
};

bool parseHeader(ByteView f, Header& h, bool& magicOk) {
  magicOk = f.size() >= 4 && std::memcmp(f.data(), kMagic, 4) == 0;
  if (!magicOk || f.size() < SessionStore::kHeaderSize) return false;
  const uint8_t* p = f.data() + 4;
  h.version = uint16_t(p[0] | p[1] << 8);
  p += 4;  // version + reserved
  h.generation = loadLe64(p);
  p += 8;
  std::memcpy(h.salt, p, 16);
  p += 16;
  std::memcpy(h.nonce, p, 12);
  p += 12;
  std::memcpy(h.kcv, p, 8);
  p += 8;
  h.ctLen = loadLe32(p);
  return true;
}
}  // namespace

void Record::wipe() {
  crypto::secureZero(authKey, sizeof authKey);
  authKeyId = 0;
  selfId = 0;
  saltHint = 0;
}

Bytes serializeRecord(const Record& r) {
  Bytes b(kPlainSize);
  uint8_t* p = b.data();
  *p++ = 1;  // record layout
  *p++ = r.testDc ? 1 : 0;
  storeLe32(p, uint32_t(r.dcId)); p += 4;
  std::memcpy(p, r.authKey, 256); p += 256;
  storeLe64(p, r.authKeyId); p += 8;
  storeLe64(p, uint64_t(r.selfId)); p += 8;
  *p++ = uint8_t(r.state);
  *p++ = r.finish ? 1 : 0;
  storeLe64(p, r.saltHint); p += 8;
  storeLe64(p, uint64_t(r.timeHint)); p += 8;
  storeLe64(p, uint64_t(r.loginFloodUntil)); p += 8;
  return b;
}

bool parseRecord(ByteView b, Record& r) {
  if (b.size() != kPlainSize || b[0] != 1) return false;
  const uint8_t* p = b.data() + 1;
  r.testDc = *p++ != 0;
  r.dcId = int32_t(loadLe32(p)); p += 4;
  std::memcpy(r.authKey, p, 256); p += 256;
  r.authKeyId = loadLe64(p); p += 8;
  r.selfId = int64_t(loadLe64(p)); p += 8;
  uint8_t st = *p++;
  if (st < 1 || st > 3) return false;
  r.state = AuthState(st);
  r.finish = *p++ != 0;
  r.saltHint = loadLe64(p); p += 8;
  r.timeHint = int64_t(loadLe64(p)); p += 8;
  r.loginFloodUntil = int64_t(loadLe64(p)); p += 8;
  return r.dcId > 0 && r.dcId < 1000;
}

ErrorCode SessionStore::storageError(StorageReason* reason) {
  StorageStatus s = port_->storageStatus();
  if (reason) *reason = s.available ? StorageReason::IoError : s.reason;
  return ErrorCode::StorageUnavailable;
}

bool SessionStore::hasDeviceKey() {
  uint8_t k[32];
  bool ok = loadDeviceKey(k);
  crypto::secureZero(k, 32);
  return ok;
}

bool SessionStore::loadDeviceKey(uint8_t out[32]) {
  size_t n = 0;
  if (port_->kvGet(kDevKey, out, 32, &n) != KvResult::Ok || n != 32) return false;
  return true;
}

bool SessionStore::deriveKey(const uint8_t devkey[32], ByteView salt, uint8_t out[32]) {
  Bytes msg = concat({ByteView(std::string_view("tgreader/v1/record")), salt});
  crypto::hmacSha256(ByteView(devkey, 32), ByteView(msg), out);
  return true;
}

void SessionStore::kcv(const uint8_t devkey[32], ByteView salt, uint8_t out[8]) {
  Bytes msg = concat({ByteView(std::string_view("tgreader/v1/kcv")), salt});
  uint8_t h[32];
  crypto::hmacSha256(ByteView(devkey, 32), ByteView(msg), h);
  std::memcpy(out, h, 8);
}

ErrorCode SessionStore::checkWritable(StorageReason* reason) {
  StorageStatus s = port_->storageStatus();
  if (!s.available) {
    if (reason) *reason = s.reason;
    return ErrorCode::StorageUnavailable;
  }
  if (port_->ensureDataDir() != FileResult::Ok) return storageError(reason);
  // Probe write access with a tiny file.
  const uint8_t probe = 0;
  if (port_->writeFileSync("probe", &probe, 1) != FileResult::Ok) return storageError(reason);
  port_->removeFile("probe");
  uint8_t test[1];
  if (!port_->random(test, 1)) return ErrorCode::EntropyUnavailable;
  return ErrorCode::Ok;
}

void SessionStore::finishPendingWipe() {
  uint8_t v = 0;
  size_t n = 0;
  if (port_->kvGet(kPendingWipe, &v, 1, &n) != KvResult::Ok) return;
  port_->kvErase(kDevKey);
  if (!port_->storageStatus().available) return;
  bool ok = true;
  for (const char* name : kSlotNames) {
    FileResult r = port_->removeFile(name);
    if (r != FileResult::Ok && r != FileResult::NotFound) ok = false;
  }
  if (ok) port_->kvErase(kPendingWipe);
}

LoadResult SessionStore::load(Record& out) {
  LoadResult res;
  StorageStatus st = port_->storageStatus();
  if (!st.available) {
    res.code = ErrorCode::StorageUnavailable;
    res.reason = st.reason;
    return res;
  }
  finishPendingWipe();

  Bytes files[2];
  bool exists[2] = {false, false};
  for (int i = 0; i < 2; ++i) {
    FileResult r = port_->readFile(kSlotNames[i], files[i], kMaxFile);
    if (r == FileResult::Ok) exists[i] = true;
    else if (r == FileResult::TooLarge) exists[i] = true, files[i].clear();
    else if (r == FileResult::IoError) {
      res.code = storageError(&res.reason);
      return res;
    }
  }
  if (!exists[0] && !exists[1]) {
    res.code = ErrorCode::NoSession;
    return res;
  }
  uint8_t devkey[32];
  if (!loadDeviceKey(devkey)) {
    res.code = ErrorCode::StorageForeign;
    return res;
  }

  bool anyForeign = false, anyCorrupt = false, anyVersion = false;
  int best = -1;
  uint64_t bestGen = 0;
  Record cand[2];
  for (int i = 0; i < 2; ++i) {
    if (!exists[i]) continue;
    ByteView f(files[i]);
    Header h;
    bool magicOk = false;
    if (!parseHeader(f, h, magicOk)) {
      anyCorrupt = true;
      continue;
    }
    if (h.version != kVersion) {
      anyVersion = true;
      continue;
    }
    uint8_t expectKcv[8];
    kcv(devkey, ByteView(h.salt, 16), expectKcv);
    if (std::memcmp(expectKcv, h.kcv, 8) != 0) {
      anyForeign = true;
      continue;
    }
    // Length and tag are verified before anything is parsed (spec 4.3).
    if (h.ctLen != kPlainSize || f.size() != kHeaderSize + h.ctLen + kTag) {
      anyCorrupt = true;
      continue;
    }
    uint8_t key[32];
    deriveKey(devkey, ByteView(h.salt, 16), key);
    Bytes plain(h.ctLen);
    bool ok = crypto::gcmDecrypt(key, h.nonce, f.sub(0, kHeaderSize), f.sub(kHeaderSize, h.ctLen),
                                 f.data() + kHeaderSize + h.ctLen, plain.data());
    crypto::secureZero(key, 32);
    if (!ok || !parseRecord(ByteView(plain), cand[i])) {
      crypto::secureZero(plain.data(), plain.size());
      anyCorrupt = true;
      continue;
    }
    crypto::secureZero(plain.data(), plain.size());
    if (best < 0 || h.generation > bestGen) {
      best = i;
      bestGen = h.generation;
    }
  }
  crypto::secureZero(devkey, 32);
  for (auto& f : files) crypto::secureZero(f.data(), f.size());

  if (best >= 0) {
    out = cand[best];
    cand[0].wipe();
    cand[1].wipe();
    lastGeneration_ = bestGen;
    lastSlot_ = best;
    res.code = ErrorCode::Ok;
    return res;
  }
  if (anyVersion && !anyCorrupt && !anyForeign) res.code = ErrorCode::StorageVersionUnsupported;
  else if (anyForeign && !anyCorrupt) res.code = ErrorCode::StorageForeign;
  else res.code = ErrorCode::StorageCorrupt;
  return res;
}

ErrorCode SessionStore::save(const Record& r, bool newDeviceKey, StorageReason* reason) {
  StorageStatus st = port_->storageStatus();
  if (!st.available) {
    if (reason) *reason = st.reason;
    return ErrorCode::StorageUnavailable;
  }
  if (port_->ensureDataDir() != FileResult::Ok) return storageError(reason);

  uint8_t devkey[32];
  if (newDeviceKey) {
    if (!port_->random(devkey, 32)) return ErrorCode::EntropyUnavailable;
    if (port_->kvSet(kDevKey, devkey, 32) != KvResult::Ok) {
      crypto::secureZero(devkey, 32);
      return storageError(reason);
    }
    port_->kvErase(kPendingWipe);
    // Old slots belong to the previous key: start a new generation line.
    lastGeneration_ = 0;
    lastSlot_ = -1;
    for (const char* name : kSlotNames) port_->removeFile(name);
  } else if (!loadDeviceKey(devkey)) {
    return ErrorCode::StorageForeign;
  }

  int slot = lastSlot_ < 0 ? 0 : 1 - lastSlot_;
  uint64_t gen = lastGeneration_ + 1;

  uint8_t salt[16], nonce[12];
  if (!port_->random(salt, 16) || !port_->random(nonce, 12)) {
    crypto::secureZero(devkey, 32);
    return ErrorCode::EntropyUnavailable;
  }
  Bytes plain = serializeRecord(r);
  Bytes file(kHeaderSize + plain.size() + kTag);
  uint8_t* p = file.data();
  std::memcpy(p, kMagic, 4);
  p[4] = uint8_t(kVersion);
  p[5] = uint8_t(kVersion >> 8);
  p[6] = p[7] = 0;
  storeLe64(p + 8, gen);
  std::memcpy(p + 16, salt, 16);
  std::memcpy(p + 32, nonce, 12);
  kcv(devkey, ByteView(salt, 16), p + 44);
  storeLe32(p + 52, uint32_t(plain.size()));
  uint8_t key[32];
  deriveKey(devkey, ByteView(salt, 16), key);
  crypto::secureZero(devkey, 32);
  bool ok = crypto::gcmEncrypt(key, nonce, ByteView(file.data(), kHeaderSize), ByteView(plain),
                               file.data() + kHeaderSize, file.data() + kHeaderSize + plain.size());
  crypto::secureZero(key, 32);
  crypto::secureZero(plain.data(), plain.size());
  if (!ok) return ErrorCode::Internal;
  FileResult wr = port_->writeFileSync(kSlotNames[slot], file.data(), file.size());
  if (wr != FileResult::Ok) return storageError(reason);
  lastGeneration_ = gen;
  lastSlot_ = slot;
  return ErrorCode::Ok;
}

ErrorCode SessionStore::erase() {
  const uint8_t one = 1;
  port_->kvSet(kPendingWipe, &one, 1);
  KvResult kr = port_->kvErase(kDevKey);
  if (kr == KvResult::Error) return ErrorCode::Internal;
  lastGeneration_ = 0;
  lastSlot_ = -1;
  if (port_->storageStatus().available) finishPendingWipe();
  return ErrorCode::Ok;
}

}  // namespace tgr::storage
