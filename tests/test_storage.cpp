#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "storage/session_store.h"
#include "test.h"
#include "tgreader/linux_port.h"

using namespace tgr;
using namespace tgr::storage;

namespace {
std::string freshDir(const char* name) {
  std::string d = std::string("/tmp/tgr-test-") + name + "-" + std::to_string(::getpid());
  (void)!std::system(("rm -rf " + d + " " + d + ".nvs").c_str());
  return d;
}
struct Bench {
  std::string dir;
  LinuxPort port;
  explicit Bench(const char* name) : dir(freshDir(name)), port(dir, dir + ".nvs") {}
  ~Bench() { (void)!std::system(("rm -rf " + dir + " " + dir + ".nvs*").c_str()); }
};

Record sample(int64_t self, AuthState st = AuthState::Active) {
  Record r;
  r.dcId = 2;
  for (int i = 0; i < 256; ++i) r.authKey[i] = uint8_t(i ^ self);
  r.authKeyId = 0x1122334455667788ull;
  r.selfId = self;
  r.state = st;
  r.saltHint = 42;
  r.timeHint = 1765000000;
  return r;
}
}  // namespace

TEST(store_roundtrip_and_generations) {
  Bench b("rt");
  SessionStore s(b.port);
  Record r;
  CHECK_EQ(s.load(r).code, ErrorCode::NoSession);
  CHECK_EQ(s.checkWritable(nullptr), ErrorCode::Ok);
  REQUIRE(s.save(sample(7, AuthState::Unconfirmed), true) == ErrorCode::Ok);
  REQUIRE(s.save(sample(7, AuthState::Active), false) == ErrorCode::Ok);
  REQUIRE(s.save(sample(8, AuthState::Active), false) == ErrorCode::Ok);
  SessionStore s2(b.port);
  REQUIRE(s2.load(r).code == ErrorCode::Ok);
  CHECK_EQ(r.selfId, int64_t(8));
  CHECK(r.state == AuthState::Active);
  CHECK_EQ(r.authKey[5], uint8_t(5 ^ 8));
  CHECK_EQ(r.dcId, 2);
  // Neither file name nor content reveals the account.
  std::vector<uint8_t> raw;
  REQUIRE(b.port.readFile("session.a", raw, 4096) == FileResult::Ok);
  CHECK(std::string(raw.begin(), raw.end()).find("TGRS") == 0);
}

TEST(store_power_loss_keeps_previous_record) {
  Bench b("pl");
  SessionStore s(b.port);
  REQUIRE(s.save(sample(1), true) == ErrorCode::Ok);
  REQUIRE(s.save(sample(2), false) == ErrorCode::Ok);
  for (size_t keep : {size_t(0), size_t(10), size_t(56), size_t(100), size_t(200)}) {
    b.port.failWriteAfter(0, keep);
    CHECK(s.save(sample(3), false) == ErrorCode::StorageUnavailable);
    SessionStore s2(b.port);
    Record r;
    REQUIRE(s2.load(r).code == ErrorCode::Ok);
    CHECK_EQ(r.selfId, int64_t(2));
    s = SessionStore(b.port);
    s.load(r);
  }
  // Next successful save wins.
  REQUIRE(s.save(sample(4), false) == ErrorCode::Ok);
  Record r;
  SessionStore s3(b.port);
  REQUIRE(s3.load(r).code == ErrorCode::Ok);
  CHECK_EQ(r.selfId, int64_t(4));
}

TEST(store_foreign_corrupt_version_unavailable) {
  Bench b("fc");
  SessionStore s(b.port);
  REQUIRE(s.save(sample(1), true) == ErrorCode::Ok);
  Record r;
  // Card from another reader: different device key.
  uint8_t other[32] = {9};
  b.port.kvSet("devkey", other, 32);
  CHECK_EQ(SessionStore(b.port).load(r).code, ErrorCode::StorageForeign);
  // NVS reset: no key at all.
  b.port.kvErase("devkey");
  CHECK_EQ(SessionStore(b.port).load(r).code, ErrorCode::StorageForeign);
  // Files are never deleted automatically in these cases.
  std::vector<uint8_t> raw;
  CHECK(b.port.readFile("session.a", raw, 4096) == FileResult::Ok);

  Bench c("cr");
  SessionStore t(c.port);
  REQUIRE(t.save(sample(1), true) == ErrorCode::Ok);
  REQUIRE(c.port.readFile("session.a", raw, 4096) == FileResult::Ok);
  auto flipped = raw;
  flipped[flipped.size() - 20] ^= 1;
  c.port.writeFileSync("session.a", flipped.data(), flipped.size());
  CHECK_EQ(SessionStore(c.port).load(r).code, ErrorCode::StorageCorrupt);
  c.port.writeFileSync("session.a", raw.data(), raw.size() - 7);
  CHECK_EQ(SessionStore(c.port).load(r).code, ErrorCode::StorageCorrupt);
  auto ver = raw;
  ver[4] = 9;
  c.port.writeFileSync("session.a", ver.data(), ver.size());
  CHECK_EQ(SessionStore(c.port).load(r).code, ErrorCode::StorageVersionUnsupported);

  c.port.setStorage({false, StorageReason::UsbMode});
  LoadResult lr = SessionStore(c.port).load(r);
  CHECK_EQ(lr.code, ErrorCode::StorageUnavailable);
  CHECK(lr.reason == StorageReason::UsbMode);
  StorageReason why = StorageReason::None;
  CHECK_EQ(SessionStore(c.port).checkWritable(&why), ErrorCode::StorageUnavailable);
  CHECK(why == StorageReason::UsbMode);
}

TEST(store_erase_with_and_without_card) {
  Bench b("er");
  SessionStore s(b.port);
  REQUIRE(s.save(sample(1), true) == ErrorCode::Ok);
  std::vector<uint8_t> copyA;
  REQUIRE(b.port.readFile("session.a", copyA, 4096) == FileResult::Ok);
  // Card removed: erase succeeds after the device key is gone.
  b.port.setStorage({false, StorageReason::NotMounted});
  CHECK_EQ(s.erase(), ErrorCode::Ok);
  CHECK(!s.hasDeviceKey());
  b.port.setStorage({true, StorageReason::None});
  Record r;
  // Files are removed at the next mount, result is a clean state.
  CHECK_EQ(SessionStore(b.port).load(r).code, ErrorCode::NoSession);
  std::vector<uint8_t> tmp;
  CHECK(b.port.readFile("session.a", tmp, 4096) == FileResult::NotFound);
  // A copy of the card taken before "forget" cannot be restored, even after a
  // new login creates a new device key.
  SessionStore s2(b.port);
  REQUIRE(s2.save(sample(5), true) == ErrorCode::Ok);
  b.port.writeFileSync("session.b", copyA.data(), copyA.size());
  b.port.removeFile("session.a");
  CHECK_EQ(SessionStore(b.port).load(r).code, ErrorCode::StorageForeign);
}

TEST(store_power_loss_cycles) {
  // P1 on the bench: repeated interrupted writes/erases never leave a state
  // other than "one valid record" or "clean".
  Bench b("p1");
  SessionStore s(b.port);
  REQUIRE(s.save(sample(1), true) == ErrorCode::Ok);
  int64_t last = 1;
  for (int i = 0; i < 100; ++i) {
    bool crash = i % 3 != 0;
    if (crash) b.port.failWriteAfter(0, size_t((i * 37) % 360));
    ErrorCode e = s.save(sample(100 + i), false);
    if (e == ErrorCode::Ok) last = 100 + i;
    SessionStore fresh(b.port);
    Record r;
    REQUIRE(fresh.load(r).code == ErrorCode::Ok);
    CHECK_EQ(r.selfId, last);
    s = SessionStore(b.port);
    s.load(r);
  }
  CHECK_EQ(s.erase(), ErrorCode::Ok);
  Record r;
  CHECK_EQ(SessionStore(b.port).load(r).code, ErrorCode::NoSession);
}

TEST_MAIN()
