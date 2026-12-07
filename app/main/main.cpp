// Telegram app entry point (spec 2.5): boot guard, first screen, SD, Wi-Fi
// from CrossPoint's settings, the reader UI, and the way back to CrossPoint.
#include <esp_event.h>
#include <esp_log.h>
#include <esp_netif.h>
#include <esp_netif_sntp.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>
#include <nvs_flash.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

#include "tgapp/app.h"
#include "tgapp/crosspoint_wifi.h"
#include "tglaunch/esp_glue.h"
#include "tgreader/client.h"
#include "tgreader/esp32_port.h"
#include "x4c_board.h"

namespace {

constexpr const char* kTag = "tgapp";

class X4cPlatform final : public tgapp::Platform {
 public:
  explicit X4cPlatform(tglaunch::BootGuard& guard)
      : canvas_(x4c::frameBuffer(), 800, 480), guard_(guard), lastInputUs_(esp_timer_get_time()) {}
  tgapp::Canvas& canvas() override { return canvas_; }
  void present(bool full) override {
    // Periodic full refresh against ghosting.
    if (full || ++fast_ >= 12) {
      fast_ = 0;
      full = true;
    }
    x4c::present(full);
    if (!healthy_) {
      healthy_ = true;
      guard_.markHealthy();  // first screen is on the panel
    }
  }
  tgapp::Button waitButton(uint32_t timeoutMs) override {
    int64_t until = esp_timer_get_time() + int64_t(timeoutMs) * 1000;
    do {
      tgapp::Button b = x4c::pollButton();
      if (b != tgapp::Button::None) {
        lastInputUs_ = esp_timer_get_time();
        return b;
      }
      vTaskDelay(pdMS_TO_TICKS(10));
    } while (esp_timer_get_time() < until);
    return tgapp::Button::None;
  }
  uint64_t nowMs() override { return uint64_t(esp_timer_get_time() / 1000); }
  int64_t wallClock() override {
    time_t t = time(nullptr);
    return t > 1700000000 ? int64_t(t) : 0;  // only once SNTP has set the clock
  }
  int64_t idleSeconds() const { return (esp_timer_get_time() - lastInputUs_) / 1000000; }

  // Simple full-screen message used before the UI exists.
  void message(const std::string& title, const std::string& body, const std::string& hint) {
    canvas_.clear();
    int y = 180;
    for (auto& l : tgapp::Canvas::wrap(tgapp::kFontTitle, title, 760, 3)) {
      canvas_.text(tgapp::kFontTitle, (800 - tgapp::Canvas::measure(tgapp::kFontTitle, l)) / 2, y, l);
      y += tgapp::kFontTitle.lineHeight;
    }
    y += 12;
    for (auto& l : tgapp::Canvas::wrap(tgapp::kFontBody, body, 760, 6)) {
      canvas_.text(tgapp::kFontBody, (800 - tgapp::Canvas::measure(tgapp::kFontBody, l)) / 2, y, l);
      y += tgapp::kFontBody.lineHeight;
    }
    if (!hint.empty()) {
      canvas_.hline(0, 452, 800);
      canvas_.text(tgapp::kFontSmall, 16, 473, hint);
    }
    present(true);
  }

 private:
  tgapp::Canvas canvas_;
  tglaunch::BootGuard& guard_;
  int64_t lastInputUs_;
  int fast_ = 0;
  bool healthy_ = false;
};

// ---- Wi-Fi ----
EventGroupHandle_t gWifiEvents;
constexpr EventBits_t kConnected = BIT0, kFailed = BIT1;

void onWifiEvent(void*, esp_event_base_t base, int32_t id, void*) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) xEventGroupSetBits(gWifiEvents, kFailed);
  if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) xEventGroupSetBits(gWifiEvents, kConnected);
}

bool wifiStart() {
  gWifiEvents = xEventGroupCreate();
  esp_netif_init();
  esp_event_loop_create_default();
  esp_netif_create_default_wifi_sta();
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  if (esp_wifi_init(&cfg) != ESP_OK) return false;
  esp_wifi_set_storage(WIFI_STORAGE_RAM);  // do not touch CrossPoint's NVS Wi-Fi data
  esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, onWifiEvent, nullptr);
  esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, onWifiEvent, nullptr);
  esp_wifi_set_mode(WIFI_MODE_STA);
  return esp_wifi_start() == ESP_OK;
}

bool wifiConnect(const std::vector<tgapp::WifiCred>& creds) {
  for (const auto& c : creds) {
    wifi_config_t wc{};
    snprintf(reinterpret_cast<char*>(wc.sta.ssid), sizeof wc.sta.ssid, "%s", c.ssid.c_str());
    snprintf(reinterpret_cast<char*>(wc.sta.password), sizeof wc.sta.password, "%s", c.password.c_str());
    wc.sta.threshold.authmode = c.password.empty() ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA_PSK;
    esp_wifi_set_config(WIFI_IF_STA, &wc);
    memset(&wc, 0, sizeof wc);
    xEventGroupClearBits(gWifiEvents, kConnected | kFailed);
    esp_wifi_connect();
    EventBits_t bits = xEventGroupWaitBits(gWifiEvents, kConnected | kFailed, pdFALSE, pdFALSE, pdMS_TO_TICKS(15000));
    if (bits & kConnected) {
      ESP_LOGI(kTag, "Wi-Fi connected");  // no SSID or password in logs
      return true;
    }
    esp_wifi_disconnect();
  }
  return false;
}

bool readFile(const char* path, std::string& out, size_t max) {
  FILE* f = fopen(path, "rb");
  if (!f) return false;
  char buf[512];
  size_t n;
  out.clear();
  while ((n = fread(buf, 1, sizeof buf, f)) > 0 && out.size() < max) out.append(buf, n);
  fclose(f);
  return out.size() < max;
}

[[noreturn]] void backToReader(tglaunch::BootGuard& guard, X4cPlatform* platform, bool sleep) {
  if (platform) {  // erase the QR and messages from the panel (spec 10)
    platform->canvas().clear();
    x4c::present(true);
  }
  esp_wifi_stop();
  x4c::unmountSd();
  if (!guard.returnToReader()) ESP_LOGE(kTag, "cannot select the reader slot");
  if (sleep) x4c::deepSleepUntilPower();
  esp_restart();
  for (;;) {
  }
}

}  // namespace

extern "C" void app_main() {
  // NVS is shared with CrossPoint: never erase it here.
  esp_err_t nv = nvs_flash_init();
  tglaunch::EspFlashOps flash;
  tglaunch::NvsKv kv;
  tglaunch::BootGuard guard(flash, kv);
  if (nv != ESP_OK || guard.onStart() == tglaunch::BootGuard::Start::ReturnNow) {
    ESP_LOGW(kTag, "returning to the reader (nvs=%d)", int(nv));
    backToReader(guard, nullptr, false);
  }

  if (!x4c::powerOnAndDisplay()) backToReader(guard, nullptr, false);
  x4c::buttonsInit();
  static X4cPlatform platform(guard);
  const std::string hintExit = "Назад — вернуться в CrossPoint";
  platform.message("Telegram", "Подключение…", "");

  auto waitExit = [&](bool allowRetry) -> bool {
    for (;;) {
      tgapp::Button b = platform.waitButton(1000);
      if (b == tgapp::Button::Back || b == tgapp::Button::Power) return false;
      if (allowRetry && b == tgapp::Button::Confirm) return true;
    }
  };

  if (TGR_API_ID == 0) {
    platform.message("Нет ключей API", "Соберите приложение с TGR_API_ID и TGR_API_HASH.", hintExit);
    waitExit(false);
    backToReader(guard, &platform, false);
  }
  while (!x4c::mountSd()) {
    platform.message("SD-карта недоступна", "Вставьте карту.", "● повторить   " + hintExit);
    if (!waitExit(true)) backToReader(guard, &platform, false);
  }

  std::vector<tgapp::WifiCred> creds;
  {
    std::string json;
    uint8_t mac[6];
    x4c::readMac(mac);
    if (readFile("/sdcard/.crosspoint/wifi.json", json, 64 * 1024)) tgapp::parseCrossPointWifi(json, mac, creds);
    std::fill(json.begin(), json.end(), '\0');
  }
  if (creds.empty()) {
    platform.message("Wi-Fi не настроен", "Подключитесь к сети в CrossPoint и запустите Telegram снова.", hintExit);
    waitExit(false);
    backToReader(guard, &platform, false);
  }
  tgr::Esp32Port::Options po;
  po.sdMountPoint = x4c::kSdMount;
  po.storageProbe = [] {
    struct stat st;
    if (!x4c::sdMounted() || stat(x4c::kSdMount, &st) != 0) return tgr::StorageStatus{false, tgr::StorageReason::NotMounted};
    return tgr::StorageStatus{true, tgr::StorageReason::None};
  };
  static tgr::Esp32Port port(po);

  if (!wifiStart()) backToReader(guard, &platform, false);
  while (!wifiConnect(creds)) {
    platform.message("Не удалось подключиться к Wi-Fi", "", "● повторить   " + hintExit);
    if (!waitExit(true)) backToReader(guard, &platform, false);
  }
  for (auto& c : creds) std::fill(c.password.begin(), c.password.end(), '\0');
  creds.clear();
  port.setEntropySourceActive(true);  // RF is on: the hardware RNG is secure now

  esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
  esp_netif_sntp_init(&sntp);  // wall clock for date labels only

  tgapp::ExitReason reason;
  {
    tgr::Config cfg;
    cfg.apiId = TGR_API_ID;
    cfg.apiHash = TGR_API_HASH;
    cfg.testDc = CONFIG_TGAPP_TEST_DC;
    cfg.deviceModel = "Xteink X4C";
    cfg.systemVersion = "ESP32-S3";
    std::unique_ptr<tgr::TgClient> client = tgr::TgClient::create(cfg, port);
    if (!client) backToReader(guard, &platform, false);
    tgapp::App app(platform, *client, cfg.strings);
    app.setUtcOffsetMinutes(CONFIG_TGAPP_UTC_OFFSET_MIN);
    app.start();
    while (app.step(50)) {
      if (platform.idleSeconds() > CONFIG_TGAPP_IDLE_SLEEP_S) app.requestSleep();
    }
    reason = app.exitReason();
    // App and client are destroyed here: the worker task is joined and the
    // socket closed before Wi-Fi goes down (spec 10).
  }
  port.setEntropySourceActive(false);
  ESP_LOGI(kTag, "exit %d, tasks=%d sockets=%d allocations=%d", int(reason), port.liveTasks.load(),
           port.liveSockets.load(), port.liveAllocations.load());
  backToReader(guard, &platform, reason == tgapp::ExitReason::Sleep);
}
