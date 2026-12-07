#include "tgreader/esp32_port.h"

#include <errno.h>
#include <esp_heap_caps.h>
#include <esp_log.h>
#include <esp_random.h>
#include <esp_timer.h>
#include <dirent.h>
#include <fcntl.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <lwip/inet.h>
#include <lwip/netdb.h>
#include <lwip/sockets.h>
#include <nvs.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>

namespace tgr {
namespace {

constexpr const char* kTag = "tgr";

class LwipSocket final : public Socket {
 public:
  LwipSocket(int fd, std::atomic<int>& live) : fd_(fd), live_(live) { ++live_; }
  ~LwipSocket() override {
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    --live_;
  }
  int send(const uint8_t* data, size_t len) override {
    size_t done = 0;
    while (done < len) {
      int r = ::send(fd_, data + done, len - done, 0);
      if (r < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      done += size_t(r);
    }
    return int(len);
  }
  int recv(uint8_t* buf, size_t len, uint32_t timeoutMs) override {
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(fd_, &rd);
    timeval tv{long(timeoutMs / 1000), long((timeoutMs % 1000) * 1000)};
    int s = ::select(fd_ + 1, &rd, nullptr, nullptr, &tv);
    if (s == 0) return 0;
    if (s < 0) return errno == EINTR ? 0 : -1;
    int r = ::recv(fd_, buf, len, 0);
    return r > 0 ? r : -1;
  }

 private:
  int fd_;
  std::atomic<int>& live_;
};

struct TaskCtx {
  std::function<void()> fn;
  SemaphoreHandle_t done;
  std::atomic<int>* live;
};

class FreeRtosTask final : public Task {
 public:
  explicit FreeRtosTask(TaskCtx* ctx) : ctx_(ctx) {}
  ~FreeRtosTask() override { join(); }
  void join() override {
    if (!ctx_) return;
    xSemaphoreTake(ctx_->done, portMAX_DELAY);
    vSemaphoreDelete(ctx_->done);
    delete ctx_;
    ctx_ = nullptr;
  }

 private:
  TaskCtx* ctx_;
};

void taskEntry(void* arg) {
  auto* ctx = static_cast<TaskCtx*>(arg);
  ctx->fn();
  ctx->fn = nullptr;  // release captures before signalling
  --*ctx->live;
  xSemaphoreGive(ctx->done);
  vTaskDelete(nullptr);
}

}  // namespace

Esp32Port::Esp32Port(Options opts) : opts_(std::move(opts)) {}

uint64_t Esp32Port::monotonicMs() { return uint64_t(esp_timer_get_time() / 1000); }

bool Esp32Port::random(uint8_t* buf, size_t len) {
  if (!entropy_) return false;
  esp_fill_random(buf, len);
  return true;
}

void* Esp32Port::alloc(size_t size, MemKind kind) {
  if (!size) size = 1;
  void* p = nullptr;
  if (kind == MemKind::Large) p = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!p) p = heap_caps_malloc(size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (p) ++liveAllocations;
  return p;
}

void Esp32Port::free(void* ptr, MemKind) {
  if (!ptr) return;
  --liveAllocations;
  heap_caps_free(ptr);
}

std::unique_ptr<Task> Esp32Port::spawn(const char* name, size_t stackBytes, std::function<void()> fn) {
  auto* ctx = new TaskCtx{std::move(fn), xSemaphoreCreateBinary(), &liveTasks};
  if (!ctx->done) {
    delete ctx;
    return nullptr;
  }
  ++liveTasks;
  // ESP-IDF stack depth is in bytes; the stack comes from internal RAM.
  if (xTaskCreatePinnedToCore(taskEntry, name, stackBytes, ctx, opts_.workerPriority, nullptr, opts_.workerCore) !=
      pdPASS) {
    --liveTasks;
    vSemaphoreDelete(ctx->done);
    delete ctx;
    return nullptr;
  }
  return std::unique_ptr<Task>(new FreeRtosTask(ctx));
}

void Esp32Port::yield() { vTaskDelay(1); }

std::unique_ptr<Socket> Esp32Port::connect(const char* ipv4, uint16_t port, uint32_t timeoutMs) {
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  if (inet_pton(AF_INET, ipv4, &addr.sin_addr) != 1) return nullptr;
  int fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) return nullptr;
  int one = 1;
  ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  int flags = ::fcntl(fd, F_GETFL, 0);
  ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  int r = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
  if (r != 0 && errno != EINPROGRESS) {
    ::close(fd);
    return nullptr;
  }
  if (r != 0) {
    fd_set wr;
    FD_ZERO(&wr);
    FD_SET(fd, &wr);
    timeval tv{long(timeoutMs / 1000), long((timeoutMs % 1000) * 1000)};
    int err = 0;
    socklen_t len = sizeof err;
    if (::select(fd + 1, nullptr, &wr, nullptr, &tv) <= 0 || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0 ||
        err != 0) {
      ::close(fd);
      return nullptr;
    }
  }
  ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
  return std::unique_ptr<Socket>(new LwipSocket(fd, liveSockets));
}

std::string Esp32Port::path(const char* name) const {
  std::string p = opts_.sdMountPoint + "/.tgreader";
  if (name && *name) {
    p += '/';
    p += name;
  }
  return p;
}

StorageStatus Esp32Port::storageStatus() {
  if (opts_.storageProbe) return opts_.storageProbe();
  // stat() on a FATFS mount root fails on some IDF versions; opendir() works.
  DIR* d = ::opendir(opts_.sdMountPoint.c_str());
  if (!d) return {false, StorageReason::NotMounted};
  ::closedir(d);
  return {true, StorageReason::None};
}

FileResult Esp32Port::ensureDataDir() {
  if (!storageStatus().available) return FileResult::IoError;
  std::string d = path(nullptr);
  struct stat st;
  if (::stat(d.c_str(), &st) == 0) return S_ISDIR(st.st_mode) ? FileResult::Ok : FileResult::IoError;
  return ::mkdir(d.c_str(), 0700) == 0 ? FileResult::Ok : FileResult::IoError;
}

FileResult Esp32Port::readFile(const char* name, std::vector<uint8_t>& out, size_t maxSize) {
  if (!storageStatus().available) return FileResult::IoError;
  FILE* f = std::fopen(path(name).c_str(), "rb");
  if (!f) return errno == ENOENT ? FileResult::NotFound : FileResult::IoError;
  out.clear();
  uint8_t buf[512];
  size_t n;
  while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) {
    if (out.size() + n > maxSize) {
      std::fclose(f);
      return FileResult::TooLarge;
    }
    out.insert(out.end(), buf, buf + n);
  }
  bool err = std::ferror(f);
  std::fclose(f);
  return err ? FileResult::IoError : FileResult::Ok;
}

FileResult Esp32Port::writeFileSync(const char* name, const uint8_t* data, size_t len) {
  if (!storageStatus().available) return FileResult::IoError;
  int fd = ::open(path(name).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) return FileResult::IoError;
  size_t done = 0;
  while (done < len) {
    int r = ::write(fd, data + done, len - done);
    if (r <= 0) {
      ::close(fd);
      return FileResult::IoError;
    }
    done += size_t(r);
  }
  bool ok = ::fsync(fd) == 0;
  ok = (::close(fd) == 0) && ok;
  return ok ? FileResult::Ok : FileResult::IoError;
}

FileResult Esp32Port::removeFile(const char* name) {
  if (!storageStatus().available) return FileResult::IoError;
  if (::unlink(path(name).c_str()) != 0) return errno == ENOENT ? FileResult::NotFound : FileResult::IoError;
  return FileResult::Ok;
}

KvResult Esp32Port::kvGet(const char* key, uint8_t* out, size_t cap, size_t* outLen) {
  nvs_handle_t h;
  esp_err_t e = nvs_open("tgreader", NVS_READONLY, &h);
  if (e == ESP_ERR_NVS_NOT_FOUND) return KvResult::NotFound;
  if (e != ESP_OK) return KvResult::Error;
  size_t len = cap;
  e = nvs_get_blob(h, key, out, &len);
  nvs_close(h);
  if (e == ESP_ERR_NVS_NOT_FOUND) return KvResult::NotFound;
  if (e != ESP_OK) return KvResult::Error;
  if (outLen) *outLen = len;
  return KvResult::Ok;
}

KvResult Esp32Port::kvSet(const char* key, const uint8_t* data, size_t len) {
  nvs_handle_t h;
  if (nvs_open("tgreader", NVS_READWRITE, &h) != ESP_OK) return KvResult::Error;
  esp_err_t e = nvs_set_blob(h, key, data, len);
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  return e == ESP_OK ? KvResult::Ok : KvResult::Error;
}

KvResult Esp32Port::kvErase(const char* key) {
  nvs_handle_t h;
  esp_err_t e = nvs_open("tgreader", NVS_READWRITE, &h);
  if (e == ESP_ERR_NVS_NOT_FOUND) return KvResult::NotFound;
  if (e != ESP_OK) return KvResult::Error;
  e = nvs_erase_key(h, key);
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  if (e == ESP_ERR_NVS_NOT_FOUND) return KvResult::NotFound;
  return e == ESP_OK ? KvResult::Ok : KvResult::Error;
}

void Esp32Port::log(int level, const char* msg) {
  if (level <= 1) ESP_LOGE(kTag, "%s", msg);
  else if (level == 2) ESP_LOGW(kTag, "%s", msg);
  else ESP_LOGI(kTag, "%s", msg);
}

}  // namespace tgr
