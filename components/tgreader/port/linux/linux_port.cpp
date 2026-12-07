#include "tgreader/linux_port.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

namespace tgr {

namespace {

class PosixSocket : public Socket {
 public:
  PosixSocket(int fd, std::atomic<size_t>& counter) : fd_(fd), counter_(counter) { ++counter_; }
  ~PosixSocket() override {
    ::close(fd_);
    --counter_;
  }
  int send(const uint8_t* data, size_t len) override {
    size_t sent = 0;
    while (sent < len) {
      ssize_t r = ::send(fd_, data + sent, len - sent, MSG_NOSIGNAL);
      if (r < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN) {
          pollfd p{fd_, POLLOUT, 0};
          if (::poll(&p, 1, 10000) <= 0) return -1;
          continue;
        }
        return -1;
      }
      sent += size_t(r);
    }
    return int(len);
  }
  int recv(uint8_t* buf, size_t len, uint32_t timeoutMs) override {
    pollfd p{fd_, POLLIN, 0};
    int pr = ::poll(&p, 1, int(timeoutMs));
    if (pr == 0) return 0;
    if (pr < 0) return errno == EINTR ? 0 : -1;
    ssize_t r = ::recv(fd_, buf, len, 0);
    if (r == 0) return -1;
    if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
    return int(r);
  }

 private:
  int fd_;
  std::atomic<size_t>& counter_;
};

class ThreadTask : public Task {
 public:
  explicit ThreadTask(std::function<void()> fn) : t_(std::move(fn)) {}
  ~ThreadTask() override { join(); }
  void join() override {
    if (t_.joinable()) t_.join();
  }

 private:
  std::thread t_;
};

}  // namespace

LinuxPort::LinuxPort(std::string sdRoot, std::string nvsFile)
    : root_(std::move(sdRoot)), nvsFile_(std::move(nvsFile)) {
  loadKv();
}

uint64_t LinuxPort::monotonicMs() {
  using namespace std::chrono;
  return uint64_t(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

bool LinuxPort::random(uint8_t* buf, size_t len) {
  if (!entropy_) return false;
  size_t got = 0;
  while (got < len) {
    ssize_t r = getrandom(buf + got, len - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += size_t(r);
  }
  return true;
}

void* LinuxPort::alloc(size_t size, MemKind) {
  void* p = std::malloc(size ? size : 1);
  if (p) ++liveAllocations;
  return p;
}

void LinuxPort::free(void* ptr, MemKind) {
  if (!ptr) return;
  --liveAllocations;
  std::free(ptr);
}

std::unique_ptr<Task> LinuxPort::spawn(const char*, size_t, std::function<void()> fn) {
  return std::make_unique<ThreadTask>(std::move(fn));
}

void LinuxPort::yield() { std::this_thread::yield(); }

std::unique_ptr<Socket> LinuxPort::connect(const char* ipv4, uint16_t port, uint32_t timeoutMs) {
  if (!network_) return nullptr;
  int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return nullptr;
  sockaddr_in sa{};
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  if (inet_pton(AF_INET, ipv4, &sa.sin_addr) != 1) {
    ::close(fd);
    return nullptr;
  }
  int fl = fcntl(fd, F_GETFL, 0);
  fcntl(fd, F_SETFL, fl | O_NONBLOCK);
  int r = ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
  if (r < 0 && errno != EINPROGRESS) {
    ::close(fd);
    return nullptr;
  }
  if (r < 0) {
    pollfd p{fd, POLLOUT, 0};
    if (::poll(&p, 1, int(timeoutMs)) <= 0) {
      ::close(fd);
      return nullptr;
    }
    int err = 0;
    socklen_t el = sizeof err;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
    if (err) {
      ::close(fd);
      return nullptr;
    }
  }
  int one = 1;
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  return std::make_unique<PosixSocket>(fd, sockets);
}

std::string LinuxPort::dataPath(const char* name) const {
  return root_ + "/.tgreader/" + name;
}

StorageStatus LinuxPort::storageStatus() { return storage_; }

FileResult LinuxPort::ensureDataDir() {
  if (!storage_.available) return FileResult::IoError;
  ::mkdir(root_.c_str(), 0700);
  std::string d = root_ + "/.tgreader";
  if (::mkdir(d.c_str(), 0700) != 0 && errno != EEXIST) return FileResult::IoError;
  return FileResult::Ok;
}

FileResult LinuxPort::readFile(const char* name, std::vector<uint8_t>& out, size_t maxSize) {
  if (!storage_.available) return FileResult::IoError;
  FILE* f = std::fopen(dataPath(name).c_str(), "rb");
  if (!f) return errno == ENOENT ? FileResult::NotFound : FileResult::IoError;
  out.clear();
  uint8_t buf[4096];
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

FileResult LinuxPort::writeFileSync(const char* name, const uint8_t* data, size_t len) {
  if (!storage_.available) return FileResult::IoError;
  int fd = ::open(dataPath(name).c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return FileResult::IoError;
  size_t limit = len;
  bool crash = false;
  if (failWrite_ == 0) {
    limit = failKeep_ < len ? failKeep_ : len;
    crash = true;
  }
  if (failWrite_ >= 0) --failWrite_;
  size_t done = 0;
  while (done < limit) {
    ssize_t r = ::write(fd, data + done, limit - done);
    if (r < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return FileResult::IoError;
    }
    done += size_t(r);
  }
  ::fsync(fd);
  ::close(fd);
  return crash ? FileResult::IoError : FileResult::Ok;
}

FileResult LinuxPort::removeFile(const char* name) {
  if (!storage_.available) return FileResult::IoError;
  if (::unlink(dataPath(name).c_str()) != 0) return errno == ENOENT ? FileResult::NotFound : FileResult::IoError;
  return FileResult::Ok;
}

static std::string hexEnc(const std::string& s) {
  static const char* d = "0123456789abcdef";
  std::string o;
  for (unsigned char c : s) {
    o.push_back(d[c >> 4]);
    o.push_back(d[c & 15]);
  }
  return o;
}

static std::string hexDec(const std::string& h) {
  std::string o;
  for (size_t i = 0; i + 1 < h.size(); i += 2) o.push_back(char(std::stoi(h.substr(i, 2), nullptr, 16)));
  return o;
}

bool LinuxPort::loadKv() {
  std::lock_guard<std::mutex> g(kvMu_);
  kv_.clear();
  FILE* f = std::fopen(nvsFile_.c_str(), "r");
  if (!f) return false;
  char line[4096];
  while (std::fgets(line, sizeof line, f)) {
    std::string l(line);
    while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
    auto eq = l.find('=');
    if (eq != std::string::npos) kv_[l.substr(0, eq)] = hexDec(l.substr(eq + 1));
  }
  std::fclose(f);
  return true;
}

bool LinuxPort::saveKv() {
  std::string tmp = nvsFile_ + ".tmp";
  FILE* f = std::fopen(tmp.c_str(), "w");
  if (!f) return false;
  for (auto& kv : kv_) std::fprintf(f, "%s=%s\n", kv.first.c_str(), hexEnc(kv.second).c_str());
  std::fflush(f);
  ::fsync(fileno(f));
  std::fclose(f);
  return std::rename(tmp.c_str(), nvsFile_.c_str()) == 0;  // NVS writes are atomic
}

KvResult LinuxPort::kvGet(const char* key, uint8_t* out, size_t cap, size_t* outLen) {
  std::lock_guard<std::mutex> g(kvMu_);
  auto it = kv_.find(key);
  if (it == kv_.end()) return KvResult::NotFound;
  if (it->second.size() > cap) return KvResult::Error;
  std::memcpy(out, it->second.data(), it->second.size());
  if (outLen) *outLen = it->second.size();
  return KvResult::Ok;
}

KvResult LinuxPort::kvSet(const char* key, const uint8_t* data, size_t len) {
  std::lock_guard<std::mutex> g(kvMu_);
  kv_[key] = std::string(reinterpret_cast<const char*>(data), len);
  return saveKv() ? KvResult::Ok : KvResult::Error;
}

KvResult LinuxPort::kvErase(const char* key) {
  std::lock_guard<std::mutex> g(kvMu_);
  if (!kv_.erase(key)) return KvResult::NotFound;
  return saveKv() ? KvResult::Ok : KvResult::Error;
}

void LinuxPort::log(int level, const char* msg) {
  if (verbose_ || level <= 1) std::fprintf(stderr, "[tgr:%d] %s\n", level, msg);
}

}  // namespace tgr
