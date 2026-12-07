// Spawns tests/fake_server/fake_tg.py and builds a client Config for it.
#pragma once

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include "core/bytes.h"
#include "tgreader/client.h"
#include "tgreader/linux_port.h"

extern char** environ;

struct FakeServer {
  pid_t pid = -1;
  int toChild = -1;
  FILE* fromChild = nullptr;
  int base = 0;
  std::string modulusHex;

  explicit FakeServer(const std::string& scenario) {
    int in[2], out[2];
    if (pipe(in) != 0 || pipe(out) != 0) return;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, in[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addclose(&fa, in[1]);
    posix_spawn_file_actions_addclose(&fa, out[0]);
    std::string script = std::string(TGR_SOURCE_DIR) + "/tests/fake_server/fake_tg.py";
    const char* argv[] = {"python3", script.c_str(), "--scenario", scenario.c_str(), nullptr};
    if (posix_spawnp(&pid, "python3", &fa, nullptr, const_cast<char**>(argv), environ) != 0) pid = -1;
    posix_spawn_file_actions_destroy(&fa);
    close(in[0]);
    close(out[1]);
    toChild = in[1];
    fromChild = fdopen(out[0], "r");
    char line[2048];
    while (fromChild && std::fgets(line, sizeof line, fromChild)) {
      if (std::strncmp(line, "READY ", 6) == 0) {
        char n[1100] = {0};
        std::sscanf(line, "READY base=%d n=%1050s", &base, n);
        modulusHex = n;
        break;
      }
    }
  }

  ~FakeServer() {
    command("quit");
    if (toChild >= 0) close(toChild);
    if (pid > 0) {
      for (int i = 0; i < 50; ++i) {
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid) {
          pid = -1;
          break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
      }
      if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
      }
    }
    if (fromChild) std::fclose(fromChild);
  }

  bool ok() const { return base > 0 && !modulusHex.empty(); }

  void command(const char* cmd) {
    if (toChild < 0) return;
    std::string s = std::string(cmd) + "\n";
    (void)!write(toChild, s.data(), s.size());
  }

  std::string calls() {
    command("calls");
    char line[65536];
    while (fromChild && std::fgets(line, sizeof line, fromChild))
      if (std::strncmp(line, "CALLS ", 6) == 0) return line + 6;
    return {};
  }

  tgr::Config config() const {
    tgr::Config c;
    c.apiId = 12345;
    c.apiHash = "0123456789abcdef0123456789abcdef";
    c.deviceModel = "Linux test";
    for (int i = 1; i <= 5; ++i) c.bootstrapDcs.push_back({i, "127.0.0.1", uint16_t(base + i)});
    tgr::RsaPublicKey k;
    k.modulus = tgr::fromHex(modulusHex);
    k.exponent = {1, 0, 1};
    c.rsaKeys.push_back(k);
    c.bootstrapDcId = 2;
    return c;
  }
};

// Polls events until one of the wanted type arrives (others are collected).
inline bool waitFor(tgr::TgClient& c, tgr::EventType t, tgr::Event& out, int timeoutMs = 20000,
                    std::vector<tgr::Event>* others = nullptr) {
  auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  while (std::chrono::steady_clock::now() < until) {
    tgr::Event e;
    while (c.nextEvent(e)) {
      if (e.type == t) {
        out = std::move(e);
        return true;
      }
      if (others) others->push_back(std::move(e));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return false;
}
