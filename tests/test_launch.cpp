// Launcher: signed image format, copy/skip logic and boot guard against a
// simulated flash (checks L1-L5) plus a cross-check with tools/sign/imgsign.py.
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/entropy.h>
#include <mbedtls/sha256.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "test.h"
#include "tglaunch/launch.h"
#include "tglaunch/ota_select.h"

using namespace tglaunch;
using Bytes = std::vector<uint8_t>;

namespace {

void sha256(const uint8_t* d, size_t n, uint8_t out[32]) { mbedtls_sha256(d, n, out, 0); }

void put32(Bytes& b, uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(uint8_t(v >> (8 * i)));
}

// Fake ESP app image: magic, hash_appended, body, appended SHA-256.
Bytes fakeEspImage(size_t n, uint8_t seed) {
  Bytes img(n - 32);
  for (size_t i = 0; i < img.size(); ++i) img[i] = uint8_t(i * 31 + seed);
  img[0] = 0xE9;
  img[23] = 1;
  uint8_t h[32];
  sha256(img.data(), img.size(), h);
  img.insert(img.end(), h, h + 32);
  return img;
}

struct Signer {
  mbedtls_ecdsa_context key;
  mbedtls_entropy_context ent;
  mbedtls_ctr_drbg_context drbg;
  PublicKey pub{};

  Signer() {
    mbedtls_ecdsa_init(&key);
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, nullptr, 0);
    mbedtls_ecdsa_genkey(&key, MBEDTLS_ECP_DP_SECP256R1, mbedtls_ctr_drbg_random, &drbg);
    size_t olen = 0;
    mbedtls_ecp_point_write_binary(&key.MBEDTLS_PRIVATE(grp), &key.MBEDTLS_PRIVATE(Q), MBEDTLS_ECP_PF_UNCOMPRESSED,
                                   &olen, pub.point, sizeof pub.point);
  }
  ~Signer() {
    mbedtls_ecdsa_free(&key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
  }

  Bytes sign(const Bytes& img) {
    Bytes t;
    const char* magic = "TGRSIG01";
    t.insert(t.end(), magic, magic + 8);
    put32(t, kTrailerSize);
    put32(t, uint32_t(img.size()));
    uint8_t h[32];
    sha256(img.data(), img.size(), h);
    t.insert(t.end(), h, h + 32);
    t.insert(t.end(), img.end() - 32, img.end());
    uint8_t id[8];
    keyIdOf(pub, id);
    t.insert(t.end(), id, id + 8);
    put32(t, 0);
    uint8_t d[32];
    sha256(t.data(), t.size(), d);
    uint8_t sig[MBEDTLS_ECDSA_MAX_LEN];
    size_t slen = 0;
    mbedtls_ecdsa_write_signature(&key, MBEDTLS_MD_SHA256, d, 32, sig, sizeof sig, &slen, mbedtls_ctr_drbg_random,
                                  &drbg);
    put32(t, uint32_t(slen));
    Bytes s(sig, sig + slen);
    s.resize(kMaxSigLen, 0);
    t.insert(t.end(), s.begin(), s.end());
    put32(t, 0);
    t.insert(t.end(), {'T', 'G', 'R', '!'});
    Bytes out = img;
    out.insert(out.end(), t.begin(), t.end());
    return out;
  }
};

struct MemSource : ImageSource {
  Bytes data;
  int reads = 0;
  int corruptAfterReads = -1;  // flip a byte once this many reads happened
  size_t size() override { return data.size(); }
  bool read(size_t off, uint8_t* buf, size_t n) override {
    if (off + n > data.size()) return false;
    ++reads;
    if (corruptAfterReads >= 0 && reads > corruptAfterReads) data[100] ^= 1, corruptAfterReads = -1;
    std::memcpy(buf, data.data() + off, n);
    return true;
  }
};

// Two app slots; an image is "valid" when its last 32 bytes are the SHA-256
// of the rest (what esp_image_verify/esp_partition_get_sha256 check).
struct FakeFlash : FlashOps {
  int running = 0;
  int boot = 0;
  size_t cap = 64 * 1024;
  Bytes slot[2];
  int writing = -1;
  Bytes pending;
  size_t writes = 0;
  long failAfterBytes = -1;  // simulated power loss / flash error
  bool markedValid = false;
  int writesToRunning = 0;

  int runningSlot() override { return running; }
  size_t slotSize(int) override { return cap; }
  bool slotDigest(int s, size_t, uint8_t out[32]) override {
    const Bytes& b = slot[s];
    if (b.size() < 64 || b[0] != 0xE9) return false;
    uint8_t h[32];
    sha256(b.data(), b.size() - 32, h);
    if (std::memcmp(h, b.data() + b.size() - 32, 32) != 0) return false;
    std::memcpy(out, h, 32);
    return true;
  }
  bool beginWrite(int s, size_t) override {
    if (s == running) ++writesToRunning;
    writing = s;
    slot[s].clear();  // esp_ota_begin erases
    pending.clear();
    return true;
  }
  bool write(const uint8_t* d, size_t n) override {
    if (failAfterBytes >= 0 && long(pending.size() + n) > failAfterBytes) return false;
    pending.insert(pending.end(), d, d + n);
    slot[writing] = pending;
    ++writes;
    return true;
  }
  bool endWrite() override {
    uint8_t tmp[32];
    bool ok = slotDigest(writing, 0, tmp);
    writing = -1;
    return ok;
  }
  void abortWrite() override { writing = -1; }
  bool setBootSlot(int s) override {
    boot = s;
    return true;
  }
  void markRunningValid() override { markedValid = true; }
};

struct FakeKv : KvStore {
  std::map<std::string, uint8_t> m;
  bool getU8(const char* k, uint8_t& out) override {
    auto it = m.find(k);
    if (it == m.end()) return false;
    out = it->second;
    return true;
  }
  bool setU8(const char* k, uint8_t v) override {
    m[k] = v;
    return true;
  }
  bool commit() override { return true; }
};

struct CountingProgress : Progress {
  size_t verify = 0, copy = 0, lastDone = 0;
  void onProgress(Phase p, size_t done, size_t) override {
    (p == Phase::Verifying ? verify : copy)++;
    lastDone = done;
  }
};

}  // namespace

TEST(l1_first_copy_then_skip) {
  Signer s;
  MemSource src;
  src.data = s.sign(fakeEspImage(40000, 1));
  FakeFlash fl;
  FakeKv kv;
  CountingProgress pr;
  LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1, &pr, 4096);
  CHECK(r.status == LaunchStatus::ReadyToReboot);
  CHECK(r.copied);
  CHECK_EQ(r.targetSlot, 1);
  CHECK_EQ(fl.boot, 1);
  CHECK(pr.verify > 0 && pr.copy > 0);
  CHECK_EQ(kv.m["ret"], uint8_t(0));
  CHECK_EQ(kv.m["tries"], uint8_t(0));
  // Second launch: same image already in slot 1, no copy and no SD pass.
  fl.boot = 0;
  size_t writesBefore = fl.writes;
  src.reads = 0;
  r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.status == LaunchStatus::ReadyToReboot);
  CHECK(!r.copied);
  CHECK_EQ(fl.writes, writesBefore);
  CHECK_EQ(src.reads, 1);  // only the trailer
  CHECK_EQ(fl.boot, 1);
  // A new image version is copied again.
  src.data = s.sign(fakeEspImage(41000, 2));
  r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.status == LaunchStatus::ReadyToReboot && r.copied);
  CHECK_EQ(fl.writesToRunning, 0);
}

TEST(l2_rejections_leave_flash_untouched) {
  Signer s, other;
  Bytes good = s.sign(fakeEspImage(30000, 3));
  struct Case {
    const char* name;
    Bytes data;
    ImageError want;
  };
  std::vector<Case> cases;
  Bytes b = good;
  b[good.size() - kTrailerSize + 100] ^= 1;  // signature byte
  cases.push_back({"sig", b, ImageError::BadSignature});
  b = good;
  b[5000] ^= 1;  // image byte
  cases.push_back({"body", b, ImageError::HashMismatch});
  b = good;
  b.erase(b.begin() + 1000, b.begin() + 2000);  // truncated in the middle
  cases.push_back({"cut", b, ImageError::Truncated});
  b = Bytes(good.begin(), good.end() - 10);  // trailer cut
  cases.push_back({"tail", b, ImageError::BadFormat});
  cases.push_back({"key", other.sign(fakeEspImage(30000, 3)), ImageError::UnknownKey});
  b = good;
  b[good.size() - kTrailerSize + 20] ^= 1;  // signed SHA field altered
  cases.push_back({"field", b, ImageError::BadSignature});
  cases.push_back({"small", Bytes(100, 0), ImageError::Truncated});
  for (auto& c : cases) {
    MemSource src;
    src.data = c.data;
    FakeFlash fl;
    FakeKv kv;
    LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1);
    if (r.image != c.want) std::fprintf(stderr, "  case %s: got %s\n", c.name, imageErrorName(r.image));
    CHECK(r.status == LaunchStatus::ImageRejected);
    CHECK(r.image == c.want);
    CHECK_EQ(fl.writes, size_t(0));
    CHECK_EQ(fl.boot, 0);
    CHECK(kv.m.empty());
  }
  // Too large for the slot.
  MemSource src;
  src.data = s.sign(fakeEspImage(70000, 4));
  FakeFlash fl;
  FakeKv kv;
  LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.image == ImageError::TooLarge);
  CHECK_EQ(fl.writes, size_t(0));
}

TEST(l3_power_loss_during_copy) {
  Signer s;
  MemSource src;
  src.data = s.sign(fakeEspImage(40000, 5));
  FakeFlash fl;
  FakeKv kv;
  fl.failAfterBytes = 20000;
  LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.status == LaunchStatus::FlashError);
  CHECK_EQ(fl.boot, 0);  // CrossPoint still boots
  uint8_t d[32];
  CHECK(!fl.slotDigest(1, 40000, d));  // half-written slot is invalid
  fl.failAfterBytes = -1;
  r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.status == LaunchStatus::ReadyToReboot && r.copied);
}

TEST(sd_changed_between_passes) {
  Signer s;
  MemSource src;
  src.data = s.sign(fakeEspImage(40000, 6));
  src.corruptAfterReads = 1 + 10;  // trailer + whole verify pass (10 chunks), then flip
  FakeFlash fl;
  FakeKv kv;
  LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1, nullptr, 4096);
  CHECK(r.status == LaunchStatus::ChangedDuringCopy);
  CHECK_EQ(fl.boot, 0);
  CHECK(kv.m.empty());
}

TEST(l5_after_crosspoint_ota_slot_swap) {
  Signer s;
  MemSource src;
  src.data = s.sign(fakeEspImage(40000, 7));
  FakeFlash fl;
  FakeKv kv;
  CHECK(prepareLaunch(src, fl, kv, &s.pub, 1).copied);  // into slot 1
  // CrossPoint OTA writes its new version into slot 1 and now runs from it.
  fl.slot[1] = fakeEspImage(50000, 99);
  fl.running = 1;
  fl.boot = 1;
  LaunchResult r = prepareLaunch(src, fl, kv, &s.pub, 1);
  CHECK(r.status == LaunchStatus::ReadyToReboot && r.copied);
  CHECK_EQ(r.targetSlot, 0);
  CHECK_EQ(fl.boot, 0);
  CHECK_EQ(kv.m["ret"], uint8_t(1));
  CHECK_EQ(fl.writesToRunning, 0);
  CHECK_EQ(fl.slot[1], fakeEspImage(50000, 99));  // reader slot intact
}

TEST(l4_boot_guard_attempts) {
  FakeFlash fl;
  FakeKv kv;
  kv.m["ret"] = 0;
  kv.m["tries"] = 0;
  fl.running = 1;
  BootGuard g(fl, kv);
  // Three crashing starts, the fourth returns to the reader.
  for (int i = 0; i < 3; ++i) CHECK(g.onStart() == BootGuard::Start::Continue);
  CHECK(g.onStart() == BootGuard::Start::ReturnNow);
  CHECK(g.returnToReader());
  CHECK_EQ(fl.boot, 0);
  // A healthy start resets the counter.
  kv.m["tries"] = 0;
  CHECK(g.onStart() == BootGuard::Start::Continue);
  g.markHealthy();
  CHECK_EQ(kv.m["tries"], uint8_t(0));
  CHECK(fl.markedValid);
  // Missing or bogus return slot: the slot we are not running from.
  kv.m.erase("ret");
  CHECK_EQ(g.returnSlot(), 0);
  kv.m["ret"] = 1;  // equals running slot: ignored
  CHECK_EQ(g.returnSlot(), 0);
}

TEST(otadata_planning) {
  CHECK_EQ(otaSeqCrc(1), 0x4743989au);  // bytes 9a 98 43 47 in real otadata dumps
  CHECK_EQ(otaSeqCrc(2), 0x55f63774u);
  OtaSelectEntry cur[2];
  std::memset(cur, 0xFF, sizeof cur);  // erased otadata: factory/ota_0
  CHECK_EQ(activeEntry(cur), -1);
  int sector = -1;
  OtaSelectEntry e;
  REQUIRE(planOtaSwitch(cur, 1, 2, sector, e));
  CHECK_EQ(e.seq, 2u);
  CHECK_EQ(sector, 0);
  cur[0] = e;
  CHECK_EQ(bootSlotOf(cur, 2), 1);
  REQUIRE(planOtaSwitch(cur, 0, 2, sector, e));
  CHECK_EQ(e.seq, 3u);
  CHECK_EQ(sector, 1);
  cur[1] = e;
  CHECK_EQ(bootSlotOf(cur, 2), 0);
  // A corrupt CRC or an invalid state is ignored.
  cur[1].crc ^= 1;
  CHECK_EQ(bootSlotOf(cur, 2), 1);
  cur[1].crc ^= 1;
  cur[1].state = kOtaStateInvalid;
  CHECK_EQ(bootSlotOf(cur, 2), 1);
  REQUIRE(planOtaSwitch(cur, 1, 2, sector, e));
  CHECK_EQ(e.seq, 4u);  // above active seq 2, maps to slot 1
  CHECK_EQ(sector, 1);  // active entry is in sector 0
  CHECK(!planOtaSwitch(cur, 2, 2, sector, e));
}

TEST(python_tool_cross_check) {
#ifdef TGR_SOURCE_DIR
  std::string dir = "/tmp/tgr-sign-" + std::to_string(::getpid());
  std::string tool = std::string("python3 ") + TGR_SOURCE_DIR + "/tools/sign/imgsign.py";
  if (std::system(("mkdir -p " + dir + " && " + tool + " keygen " + dir + "/k.pem >/dev/null 2>&1").c_str()) != 0) {
    std::fprintf(stderr, "  (python3 cryptography not available, skipped)\n");
    return;
  }
  Bytes img = fakeEspImage(20000, 8);
  FILE* f = std::fopen((dir + "/app.bin").c_str(), "wb");
  std::fwrite(img.data(), 1, img.size(), f);
  std::fclose(f);
  REQUIRE(std::system((tool + " sign " + dir + "/k.pem " + dir + "/app.bin " + dir + "/tg.bin >/dev/null").c_str()) == 0);
  REQUIRE(std::system((tool + " pubkey " + dir + "/k.pem -o " + dir + "/key.h").c_str()) == 0);
  CHECK(std::system((tool + " verify " + dir + "/k.pem " + dir + "/tg.bin >/dev/null").c_str()) == 0);
  // Parse the generated header's 65 bytes.
  PublicKey pub{};
  {
    FILE* h = std::fopen((dir + "/key.h").c_str(), "r");
    std::string text;
    char buf[512];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, h)) > 0) text.append(buf, n);
    std::fclose(h);
    size_t pos = text.find("{{{");
    REQUIRE(pos != std::string::npos);
    pos += 3;
    for (int i = 0; i < 65; ++i) {
      pub.point[i] = uint8_t(std::stoul(text.substr(pos, 4), nullptr, 16));
      pos = text.find("0x", pos + 4);
      if (i < 64) REQUIRE(pos != std::string::npos);
    }
  }
  MemSource src;
  FILE* g = std::fopen((dir + "/tg.bin").c_str(), "rb");
  uint8_t buf[4096];
  size_t n;
  while ((n = std::fread(buf, 1, sizeof buf, g)) > 0) src.data.insert(src.data.end(), buf, buf + n);
  std::fclose(g);
  FakeFlash fl;
  FakeKv kv;
  LaunchResult r = prepareLaunch(src, fl, kv, &pub, 1);
  CHECK(r.status == LaunchStatus::ReadyToReboot && r.copied);
  // The Python verifier rejects a tampered image too.
  src.data[1234] ^= 1;
  f = std::fopen((dir + "/bad.bin").c_str(), "wb");
  std::fwrite(src.data.data(), 1, src.data.size(), f);
  std::fclose(f);
  CHECK(std::system((tool + " verify " + dir + "/k.pem " + dir + "/bad.bin >/dev/null 2>&1").c_str()) != 0);
  (void)!std::system(("rm -rf " + dir).c_str());
#endif
}

TEST_MAIN()
