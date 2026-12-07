// ESP32-S3 port (ESP-IDF): lwIP sockets, esp_timer, hardware RNG, PSRAM for
// large buffers, a FreeRTOS worker task, FAT on SD through VFS, NVS.
#pragma once

#include <atomic>
#include <functional>
#include <string>

#include "tgreader/port.h"

namespace tgr {

class Esp32Port : public Port {
 public:
  struct Options {
    std::string sdMountPoint = "/sdcard";  // VFS mount point of the card
    int workerCore = 1;                    // keep Wi-Fi (core 0) separate
    unsigned workerPriority = 5;
    // Optional storage probe (e.g. "card present and not exported over USB").
    std::function<StorageStatus()> storageProbe;
  };

  explicit Esp32Port(Options opts);
  Esp32Port() : Esp32Port(Options()) {}

  // The hardware RNG is cryptographically secure only while Wi-Fi/BT is on
  // (or bootloader_random_enable() is active). The app calls this after
  // esp_wifi_start() and before esp_wifi_stop().
  void setEntropySourceActive(bool on) { entropy_ = on; }

  uint64_t monotonicMs() override;
  bool random(uint8_t* buf, size_t len) override;
  void* alloc(size_t size, MemKind kind) override;
  void free(void* ptr, MemKind kind) override;
  std::unique_ptr<Task> spawn(const char* name, size_t stackBytes, std::function<void()> fn) override;
  void yield() override;
  std::unique_ptr<Socket> connect(const char* ipv4, uint16_t port, uint32_t timeoutMs) override;
  StorageStatus storageStatus() override;
  FileResult ensureDataDir() override;
  FileResult readFile(const char* name, std::vector<uint8_t>& out, size_t maxSize) override;
  FileResult writeFileSync(const char* name, const uint8_t* data, size_t len) override;
  FileResult removeFile(const char* name) override;
  KvResult kvGet(const char* key, uint8_t* out, size_t cap, size_t* outLen) override;
  KvResult kvSet(const char* key, const uint8_t* data, size_t len) override;
  KvResult kvErase(const char* key) override;
  void log(int level, const char* msg) override;

  // Diagnostics for acceptance check A9.
  std::atomic<int> liveTasks{0};
  std::atomic<int> liveSockets{0};
  std::atomic<int> liveAllocations{0};

 private:
  std::string path(const char* name) const;
  Options opts_;
  std::atomic<bool> entropy_{false};
};

}  // namespace tgr
