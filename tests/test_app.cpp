// Telegram app UI end to end against the fake server: QR login with 2FA typed
// on the button keyboard, account confirmation, dialog list, history,
// archive, forget; then restore on a new client. Set TGR_SNAPSHOT_DIR to dump
// every presented frame as PBM.
#include <chrono>
#include <cstdio>
#include <deque>
#include <string>
#include <thread>
#include <vector>

#include "fake_server.h"
#include "tgapp/app.h"
#include "test.h"

using namespace tgapp;

namespace {

std::string freshDir(const char* name) {
  std::string d = std::string("/tmp/tgr-app-") + name + "-" + std::to_string(::getpid());
  (void)!std::system(("rm -rf " + d + " " + d + ".nvs*").c_str());
  return d;
}

struct Sim : Platform {
  std::vector<uint8_t> fb = std::vector<uint8_t>(800 / 8 * 480, 0xFF);
  Canvas cv{fb.data(), 800, 480};
  std::vector<std::string> log;
  std::vector<std::string> frame;  // text of the last presented frame
  std::deque<Button> script;
  int frames = 0, fullFrames = 0;
  bool shown = false;
  std::string snapDir;

  Sim() {
    cv.textLog = &log;
    if (const char* d = std::getenv("TGR_SNAPSHOT_DIR")) snapDir = d;
  }
  Canvas& canvas() override { return cv; }
  void present(bool full) override {
    frame = log;
    log.clear();
    ++frames;
    fullFrames += full;
    if (!snapDir.empty()) {
      static int global = 0;
      char name[64];
      std::snprintf(name, sizeof name, "/frame%03d.pbm", ++global);
      FILE* f = std::fopen((snapDir + name).c_str(), "wb");
      if (f) {
        std::fprintf(f, "P4\n800 480\n");
        for (uint8_t b : fb) std::fputc(uint8_t(~b), f);  // PBM: 1 = black
        std::fclose(f);
      }
    }
  }
  Button waitButton(uint32_t timeoutMs) override {
    if (!script.empty()) {
      Button b = script.front();
      script.pop_front();
      return b;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(timeoutMs));
    return Button::None;
  }
  uint64_t nowMs() override {
    return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count());
  }
  int64_t wallClock() override { return int64_t(std::time(nullptr)); }
  void firstScreenShown() override { shown = true; }

  bool has(const std::string& needle) const {
    for (auto& s : frame)
      if (s.find(needle) != std::string::npos) return true;
    return false;
  }
};

bool runUntil(App& app, Sim& sim, const std::string& needle, int timeoutMs = 20000) {
  auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  while (std::chrono::steady_clock::now() < until) {
    if (!app.step(10)) return sim.has(needle);
    if (sim.script.empty() && sim.has(needle)) return true;
  }
  std::fprintf(stderr, "  timeout waiting for '%s'; frame:\n", needle.c_str());
  for (auto& s : sim.frame) std::fprintf(stderr, "    | %s\n", s.c_str());
  return false;
}

void press(App& app, Sim& sim, std::initializer_list<Button> bs) {
  for (Button b : bs) {
    sim.script.push_back(b);
    while (!sim.script.empty()) app.step(5);
  }
}

}  // namespace

TEST(app_login_read_forget_restore) {
  FakeServer srv("{\"twofa\": \"qw\", \"private_chats\": 12}");
  REQUIRE(srv.ok());
  std::string dir = freshDir("flow");
  tgr::LinuxPort port(dir, dir + ".nvs");
  tgr::Config cfg = srv.config();
  {
    auto client = tgr::TgClient::create(cfg, port);
    Sim sim;
    App app(sim, *client, cfg.strings);
    app.setUtcOffsetMinutes(180);
    app.start();
    REQUIRE(runUntil(app, sim, "Вход в Telegram"));
    CHECK(sim.shown);
    CHECK(sim.has("Наведите камеру"));
    srv.command("scan");
    REQUIRE(runUntil(app, sim, "Облачный пароль"));
    // Type "qw": row 1 col 0, then col 1; then row 4 col 3 ("Готово").
    press(app, sim, {Button::Down, Button::Confirm, Button::Right, Button::Confirm});
    CHECK(runUntil(app, sim, "\xE2\x97\x8F\xE2\x97\x8F", 2000));  // two dots
    press(app, sim, {Button::Down, Button::Down, Button::Down, Button::Right, Button::Right, Button::Confirm});
    REQUIRE(runUntil(app, sim, "Это ваш аккаунт?"));
    CHECK(sim.has("Ридер Тестов"));
    press(app, sim, {Button::Confirm});
    REQUIRE(runUntil(app, sim, "Пользователь"));
    CHECK(sim.has("[inv]Чаты"));
    // Find "Пользователь0" by moving the selection.
    bool found = false;
    for (int i = 0; i < 25 && !found; ++i) {
      for (auto& s : sim.frame)
        if (s.rfind("[inv]Пользователь0", 0) == 0) found = true;
      if (!found) {
        press(app, sim, {Button::Down});
        app.step(5);
      }
    }
    REQUIRE(found);
    press(app, sim, {Button::Confirm});
    REQUIRE(runUntil(app, sim, "Переслано от Скрытый Иван"));
    CHECK(sim.has("А\xF0\x9F\x98\x80Б \xE2\x96\x91\xE2\x96\x91\xE2\x96\x91\xE2\x96\x91\xE2\x96\x91\xE2\x96\x91"));  // spoiler masked
    // Scroll to older messages until the beginning.
    bool poll = false, pinned = false;
    for (int i = 0; i < 40 && !sim.has("начало переписки"); ++i) {
      press(app, sim, {Button::Up});
      runUntil(app, sim, "", 300);
      poll = poll || sim.has("[Опрос: Как дела?]");
      pinned = pinned || sim.has("* Сообщение закреплено");
    }
    CHECK(poll);
    CHECK(pinned);
    CHECK(sim.has("начало переписки"));
    CHECK(sim.has("Сообщение 1 в чате 0"));
    press(app, sim, {Button::Back});
    REQUIRE(runUntil(app, sim, "[inv]Чаты"));
    press(app, sim, {Button::Right});
    REQUIRE(runUntil(app, sim, "Архив0"));
    CHECK(sim.has("[inv]Архив"));
    press(app, sim, {Button::Right});
    REQUIRE(runUntil(app, sim, "Забыть аккаунт на ридере"));
    press(app, sim, {Button::Down, Button::Confirm});
    REQUIRE(runUntil(app, sim, "Вы уверены?"));
    press(app, sim, {Button::Back});
    REQUIRE(runUntil(app, sim, "[inv]Аккаунт"));
    // Back on the list returns to CrossPoint.
    press(app, sim, {Button::Back});
    CHECK(app.exitReason() == ExitReason::UserBack);
  }
  {
    // Restore with a new client: straight to the list.
    auto client = tgr::TgClient::create(cfg, port);
    Sim sim;
    App app(sim, *client, cfg.strings);
    app.start();
    REQUIRE(runUntil(app, sim, "Пользователь"));
    press(app, sim, {Button::Left});  // Чаты -> Аккаунт
    REQUIRE(runUntil(app, sim, "Забыть аккаунт на ридере"));
    press(app, sim, {Button::Down, Button::Confirm, Button::Confirm});
    REQUIRE(runUntil(app, sim, "Аккаунт удалён с ридера"));
    CHECK(sim.has("завершите её"));
    press(app, sim, {Button::Power});
    CHECK(!app.step(5));
    CHECK(app.exitReason() == ExitReason::Sleep);
  }
  {
    // After forget: QR again.
    auto client = tgr::TgClient::create(cfg, port);
    Sim sim;
    App app(sim, *client, cfg.strings);
    app.start();
    REQUIRE(runUntil(app, sim, "Вход в Telegram"));
    press(app, sim, {Button::Back});
    CHECK(app.exitReason() == ExitReason::UserBack);
  }
  (void)!std::system(("rm -rf " + dir + " " + dir + ".nvs*").c_str());
}

TEST_MAIN()
