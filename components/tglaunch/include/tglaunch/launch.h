// Launcher logic (spec 2.5, checks L1-L5) and the app-side boot guard (L4, L6).
// Platform independent: flash, NVS and the SD file come in through small
// interfaces; esp_glue.h implements them with ESP-IDF APIs.
#pragma once

#include <cstddef>
#include <cstdint>

#include "tglaunch/image.h"

namespace tglaunch {

// Image file on SD.
class ImageSource {
 public:
  virtual ~ImageSource() = default;
  virtual size_t size() = 0;
  virtual bool read(size_t offset, uint8_t* buf, size_t n) = 0;
};

// The two OTA app slots (ota_0 = 0, ota_1 = 1).
class FlashOps {
 public:
  virtual ~FlashOps() = default;
  virtual int runningSlot() = 0;                          // -1 if unknown
  virtual size_t slotSize(int slot) = 0;
  // SHA-256 the image in `slot` carries (its last 32 bytes) after checking it
  // matches the first imageSize-32 bytes; false if the slot holds no valid
  // image of that size.
  virtual bool slotDigest(int slot, size_t imageSize, uint8_t out[32]) = 0;
  virtual bool beginWrite(int slot, size_t imageSize) = 0;
  virtual bool write(const uint8_t* data, size_t n) = 0;
  virtual bool endWrite() = 0;                            // validates the image
  virtual void abortWrite() = 0;
  virtual bool setBootSlot(int slot) = 0;
  virtual void markRunningValid() {}                      // cancel bootloader rollback
};

// NVS namespace "tglaunch".
class KvStore {
 public:
  virtual ~KvStore() = default;
  virtual bool getU8(const char* key, uint8_t& out) = 0;
  virtual bool setU8(const char* key, uint8_t v) = 0;
  virtual bool commit() = 0;
};

constexpr const char* kKeyReturnSlot = "ret";
constexpr const char* kKeyAttempts = "tries";
constexpr uint8_t kMaxAttempts = 3;

enum class Phase : uint8_t { Verifying, Copying };

class Progress {
 public:
  virtual ~Progress() = default;
  virtual void onProgress(Phase phase, size_t done, size_t total) = 0;
};

enum class LaunchStatus : uint8_t {
  ReadyToReboot = 0,   // boot slot set; caller restarts
  ImageMissing,
  ImageRejected,       // see `image` for the reason; flash untouched
  NoTargetSlot,
  FlashError,          // write/validate failed; boot slot unchanged
  ChangedDuringCopy,   // SD data differed between verify and copy
  NvsError,
};

struct LaunchResult {
  LaunchStatus status = LaunchStatus::ImageMissing;
  ImageError image = ImageError::Ok;
  bool copied = false;   // false: the target slot already held this image
  int targetSlot = -1;
};

const char* launchStatusName(LaunchStatus s);

// Verifies the image, copies it into the slot CrossPoint is not running from
// (skipped when that slot already holds the same app digest), stores the
// return slot and a zero attempt counter, and selects the Telegram slot for
// the next boot. Never writes the running slot.
LaunchResult prepareLaunch(ImageSource& src, FlashOps& flash, KvStore& kv, const PublicKey* keys,
                           size_t keyCount, Progress* progress = nullptr, size_t chunk = 4096);

// App side. Call onStart() first thing; if it returns ReturnNow, call
// returnToReader() and restart.
class BootGuard {
 public:
  enum class Start : uint8_t { Continue, ReturnNow };
  BootGuard(FlashOps& flash, KvStore& kv) : flash_(flash), kv_(kv) {}
  Start onStart();
  // After the first screen is shown: resets the attempt counter and marks the
  // image valid for the bootloader.
  void markHealthy();
  // Selects the reader slot for the next boot. Caller restarts afterwards.
  bool returnToReader();
  int returnSlot();

 private:
  FlashOps& flash_;
  KvStore& kv_;
};

}  // namespace tglaunch
