#include "tglaunch/launch.h"

#include <cstring>
#include <vector>

namespace tglaunch {

const char* launchStatusName(LaunchStatus s) {
  switch (s) {
    case LaunchStatus::ReadyToReboot: return "ReadyToReboot";
    case LaunchStatus::ImageMissing: return "ImageMissing";
    case LaunchStatus::ImageRejected: return "ImageRejected";
    case LaunchStatus::NoTargetSlot: return "NoTargetSlot";
    case LaunchStatus::FlashError: return "FlashError";
    case LaunchStatus::ChangedDuringCopy: return "ChangedDuringCopy";
    case LaunchStatus::NvsError: return "NvsError";
  }
  return "?";
}

namespace {

LaunchResult reject(ImageError e) {
  LaunchResult r;
  r.status = LaunchStatus::ImageRejected;
  r.image = e;
  return r;
}

// Streams the image bytes through a hasher, optionally writing them to flash.
ImageError streamImage(ImageSource& src, const Trailer& t, std::vector<uint8_t>& buf, FlashOps* flash,
                       Progress* progress, Phase phase, bool& flashFailed) {
  ImageHasher hasher;
  size_t done = 0;
  flashFailed = false;
  while (done < t.imageSize) {
    size_t n = t.imageSize - done < buf.size() ? t.imageSize - done : buf.size();
    if (!src.read(done, buf.data(), n)) return ImageError::ReadError;
    hasher.update(buf.data(), n);
    if (flash && !flash->write(buf.data(), n)) {
      flashFailed = true;
      return ImageError::ReadError;
    }
    done += n;
    if (progress) progress->onProgress(phase, done, t.imageSize);
  }
  return hasher.finish(t);
}

}  // namespace

LaunchResult prepareLaunch(ImageSource& src, FlashOps& flash, KvStore& kv, const PublicKey* keys,
                           size_t keyCount, Progress* progress, size_t chunk) {
  size_t fileSize = src.size();
  if (fileSize == 0) return LaunchResult();

  // 1. Trailer and signature: cheap, before anything else.
  uint8_t raw[kTrailerSize];
  if (fileSize < kTrailerSize) return reject(ImageError::Truncated);
  if (!src.read(fileSize - kTrailerSize, raw, kTrailerSize)) return reject(ImageError::ReadError);
  Trailer t;
  ImageError e = parseTrailer(raw, fileSize, t);
  if (e != ImageError::Ok) return reject(e);
  e = verifyTrailer(t, keys, keyCount);
  if (e != ImageError::Ok) return reject(e);

  // 2. Target slot: the one CrossPoint is not running from.
  int running = flash.runningSlot();
  if (running != 0 && running != 1) {
    LaunchResult r;
    r.status = LaunchStatus::NoTargetSlot;
    return r;
  }
  int target = 1 - running;
  if (t.imageSize > flash.slotSize(target)) return reject(ImageError::TooLarge);

  LaunchResult r;
  r.targetSlot = target;

  // 3. Same image already in the slot? The signed app digest is compared with
  //    the digest of the slot contents, so no copy and no SD pass is needed.
  uint8_t have[32];
  bool same = flash.slotDigest(target, t.imageSize, have) && std::memcmp(have, t.appDigest, 32) == 0;

  if (!same) {
    std::vector<uint8_t> buf(chunk ? chunk : 4096);
    bool flashFailed = false;
    // 3a. Full verification pass before flash is touched.
    e = streamImage(src, t, buf, nullptr, progress, Phase::Verifying, flashFailed);
    if (e != ImageError::Ok) return reject(e);
    // 3b. Copy, hashing again: the card could change between the passes.
    if (!flash.beginWrite(target, t.imageSize)) {
      r.status = LaunchStatus::FlashError;
      return r;
    }
    e = streamImage(src, t, buf, &flash, progress, Phase::Copying, flashFailed);
    if (e != ImageError::Ok) {
      flash.abortWrite();
      r.status = flashFailed ? LaunchStatus::FlashError : LaunchStatus::ChangedDuringCopy;
      r.image = e;
      return r;
    }
    if (!flash.endWrite()) {
      r.status = LaunchStatus::FlashError;
      return r;
    }
    if (!flash.slotDigest(target, t.imageSize, have) || std::memcmp(have, t.appDigest, 32) != 0) {
      r.status = LaunchStatus::FlashError;
      return r;
    }
    r.copied = true;
  }

  // 4. Return slot and attempt counter, then the boot slot.
  if (!kv.setU8(kKeyReturnSlot, uint8_t(running)) || !kv.setU8(kKeyAttempts, 0) || !kv.commit()) {
    r.status = LaunchStatus::NvsError;
    return r;
  }
  if (!flash.setBootSlot(target)) {
    r.status = LaunchStatus::FlashError;
    return r;
  }
  r.status = LaunchStatus::ReadyToReboot;
  return r;
}

// ---------------------------------------------------------------- boot guard

int BootGuard::returnSlot() {
  uint8_t v = 0xFF;
  if (kv_.getU8(kKeyReturnSlot, v) && (v == 0 || v == 1) && int(v) != flash_.runningSlot()) return v;
  int running = flash_.runningSlot();
  return running == 0 || running == 1 ? 1 - running : -1;
}

BootGuard::Start BootGuard::onStart() {
  uint8_t tries = 0;
  kv_.getU8(kKeyAttempts, tries);
  if (tries >= kMaxAttempts) return Start::ReturnNow;  // started and failed 3 times
  kv_.setU8(kKeyAttempts, uint8_t(tries + 1));
  kv_.commit();
  return Start::Continue;
}

void BootGuard::markHealthy() {
  kv_.setU8(kKeyAttempts, 0);
  kv_.commit();
  flash_.markRunningValid();
}

bool BootGuard::returnToReader() {
  int slot = returnSlot();
  if (slot < 0) return false;
  return flash_.setBootSlot(slot);
}

}  // namespace tglaunch
