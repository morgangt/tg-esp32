// Linux test-bench port: POSIX sockets, a directory standing in for the SD
// card, a file standing in for the NVS namespace, std::thread worker.
#pragma once

#include <atomic>
#include <map>
#include <mutex>
#include <string>

#include "tgreader/port.h"

namespace tgr {

class LinuxPort : public Port {
 public:
  // sdRoot: directory emulating the SD card root (data in sdRoot/.tgreader/).
  // nvsFile: file emulating the NVS namespace.
  LinuxPort(std::string sdRoot, std::string nvsFile);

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

  // ---- test controls ----
  void setStorage(StorageStatus s) { storage_ = s; }
  void setEntropyAvailable(bool v) { entropy_ = v; }
  void setNetworkAvailable(bool v) { network_ = v; }
  // Fails the n-th following file write in the middle (power-loss simulation):
  // the file is left truncated after `keepBytes`.
  void failWriteAfter(int nthWrite, size_t keepBytes) { failWrite_ = nthWrite; failKeep_ = keepBytes; }
  void setVerbose(bool v) { verbose_ = v; }
  std::atomic<size_t> liveAllocations{0};
  std::atomic<size_t> sockets{0};

  std::string dataPath(const char* name) const;

 private:
  bool loadKv();
  bool saveKv();
  std::string root_;
  std::string nvsFile_;
  StorageStatus storage_{true, StorageReason::None};
  bool entropy_ = true;
  bool network_ = true;
  int failWrite_ = -1;
  size_t failKeep_ = 0;
  bool verbose_ = false;
  std::mutex kvMu_;
  std::map<std::string, std::string> kv_;
};

}  // namespace tgr
