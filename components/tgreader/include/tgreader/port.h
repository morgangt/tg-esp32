// esp32-tgreader: platform port (spec 2.3, 4.5, 7.2).
// The library never includes Arduino, FreeRTOS, CrossPoint, display or SD headers;
// everything platform specific comes through this interface. The port must
// outlive every TgClient created with it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include "tgreader/types.h"

namespace tgr {

class Socket {
 public:
  virtual ~Socket() = default;
  // Returns bytes sent (all of them) or -1 on error.
  virtual int send(const uint8_t* data, size_t len) = 0;
  // Returns >0 bytes read, 0 on timeout, -1 on error / peer closed.
  virtual int recv(uint8_t* buf, size_t len, uint32_t timeoutMs) = 0;
};

class Task {
 public:
  virtual ~Task() = default;
  virtual void join() = 0;
};

enum class MemKind : uint8_t {
  Internal,  // stacks, small hot objects
  Large,     // frames, TL arenas, pages, zlib (PSRAM on ESP32-S3)
};

struct StorageStatus {
  bool available = false;
  StorageReason reason = StorageReason::NotMounted;
};

enum class FileResult : uint8_t { Ok, NotFound, IoError, TooLarge };
enum class KvResult : uint8_t { Ok, NotFound, Error };

class Port {
 public:
  virtual ~Port() = default;

  // ---- time / entropy ----
  virtual uint64_t monotonicMs() = 0;
  // Fills buf with cryptographically secure random bytes. Returns false when
  // the entropy source is not ready (Wi-Fi/BT off on ESP32 and no RF noise).
  virtual bool random(uint8_t* buf, size_t len) = 0;

  // ---- memory ----
  virtual void* alloc(size_t size, MemKind kind) = 0;
  virtual void free(void* ptr, MemKind kind) = 0;

  // ---- tasks ----
  // Starts the single worker task with a stack in internal memory.
  virtual std::unique_ptr<Task> spawn(const char* name, size_t stackBytes,
                                      std::function<void()> fn) = 0;
  // Lets lower-priority tasks and the watchdog run (called at least every 50 ms
  // during long computations such as PBKDF2 or modexp).
  virtual void yield() = 0;

  // ---- network ----
  virtual std::unique_ptr<Socket> connect(const char* ipv4, uint16_t port,
                                          uint32_t timeoutMs) = 0;

  // ---- SD storage (paths are names inside the library data directory /.tgreader/) ----
  virtual StorageStatus storageStatus() = 0;
  virtual FileResult ensureDataDir() = 0;
  virtual FileResult readFile(const char* name, std::vector<uint8_t>& out, size_t maxSize) = 0;
  // Writes the whole file, flushes, fsyncs and closes it.
  virtual FileResult writeFileSync(const char* name, const uint8_t* data, size_t len) = 0;
  virtual FileResult removeFile(const char* name) = 0;

  // ---- NVS: one namespace "tgreader" owned by the library ----
  virtual KvResult kvGet(const char* key, uint8_t* out, size_t cap, size_t* outLen) = 0;
  virtual KvResult kvSet(const char* key, const uint8_t* data, size_t len) = 0;
  virtual KvResult kvErase(const char* key) = 0;

  // ---- diagnostics (never receives secrets) ----
  virtual void log(int level, const char* msg) { (void)level; (void)msg; }
};

}  // namespace tgr
