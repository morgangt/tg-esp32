// ESP-IDF implementations of the launcher interfaces. Usable from ESP-IDF and
// from Arduino-ESP32 (CrossPoint), which ships the same OTA/NVS APIs.
#pragma once

#include <cstdio>

#include "tglaunch/launch.h"

#if defined(ESP_PLATFORM)
#include <esp_ota_ops.h>
#include <nvs.h>

namespace tglaunch {

class EspFlashOps final : public FlashOps {
 public:
  // Raw (default): esp_partition erase/write, our own read-back SHA-256
  // check and a direct otadata switch, like CrossPoint's own SD/OTA updater.
  // Verified: esp_ota_begin/end, esp_partition_get_sha256 and
  // esp_ota_set_boot_partition, which run esp_image_verify (it misreads
  // eFuse block revisions on some Xteink units).
  enum class Mode : uint8_t { Raw, Verified };
  explicit EspFlashOps(Mode mode = Mode::Raw) : mode_(mode) {}

  int runningSlot() override;
  size_t slotSize(int slot) override;
  bool slotDigest(int slot, size_t imageSize, uint8_t out[32]) override;
  bool beginWrite(int slot, size_t imageSize) override;
  bool write(const uint8_t* data, size_t n) override;
  bool endWrite() override;
  void abortWrite() override;
  bool setBootSlot(int slot) override;
  void markRunningValid() override;

 private:
  Mode mode_;
  esp_ota_handle_t handle_ = 0;
  const esp_partition_t* part_ = nullptr;
  size_t offset_ = 0, erased_ = 0, size_ = 0;
  bool open_ = false;
};

class NvsKv final : public KvStore {
 public:
  NvsKv();
  ~NvsKv() override;
  bool ok() const { return open_; }
  bool getU8(const char* key, uint8_t& out) override;
  bool setU8(const char* key, uint8_t v) override;
  bool commit() override;

 private:
  nvs_handle_t h_ = 0;
  bool open_ = false;
};

}  // namespace tglaunch
#endif

namespace tglaunch {

// Image source over stdio (ESP-IDF VFS FAT, Linux).
class StdioImageSource final : public ImageSource {
 public:
  explicit StdioImageSource(const char* path) : f_(std::fopen(path, "rb")) {}
  ~StdioImageSource() override {
    if (f_) std::fclose(f_);
  }
  bool ok() const { return f_ != nullptr; }
  size_t size() override {
    if (!f_ || std::fseek(f_, 0, SEEK_END) != 0) return 0;
    long n = std::ftell(f_);
    return n > 0 ? size_t(n) : 0;
  }
  bool read(size_t offset, uint8_t* buf, size_t n) override {
    return f_ && std::fseek(f_, long(offset), SEEK_SET) == 0 && std::fread(buf, 1, n, f_) == n;
  }

 private:
  std::FILE* f_;
};

// Adapter for Arduino/SdFat-style file objects (CrossPoint uses SdFat):
// needs size(), seek(pos) -> bool and read(buf, n) -> int.
template <class File>
class FileObjectSource final : public ImageSource {
 public:
  explicit FileObjectSource(File& f) : f_(f) {}
  size_t size() override { return size_t(f_.size()); }
  bool read(size_t offset, uint8_t* buf, size_t n) override {
    return f_.seek(offset) && f_.read(buf, n) == int(n);
  }

 private:
  File& f_;
};

}  // namespace tglaunch
