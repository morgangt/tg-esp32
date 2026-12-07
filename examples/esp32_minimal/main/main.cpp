// Minimal tgreader example for ESP32-S3.
//
// Connects to Wi-Fi, restores the saved session or logs in by QR code (the QR
// is drawn in the serial console; the cloud password is typed there without
// echo), then prints the first page of chats. The session file lives on a FAT
// partition in internal flash and is always encrypted by the library.
//
// The QR link, the password and message texts are secrets (spec 1): they are
// shown on the console as user interface, never passed to ESP_LOG.
#include <esp_event.h>
#include <esp_heap_caps.h>
#include <esp_log.h>
#include <esp_netif.h>
#include <esp_vfs_fat.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>
#include <nvs_flash.h>
#include <sdkconfig.h>

#if CONFIG_ESP_CONSOLE_UART
#include <driver/uart.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include "qrcode/qrcode.h"
#include "tgreader/client.h"
#include "tgreader/esp32_port.h"

using namespace tgr;

namespace {

const char* TAG = "tgr-example";
constexpr const char* kMount = "/data";
EventGroupHandle_t s_wifi;
constexpr EventBits_t kGotIp = BIT0;

void onWifi(void*, esp_event_base_t base, int32_t id, void*) {
  if (base == WIFI_EVENT && (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED)) {
    xEventGroupClearBits(s_wifi, kGotIp);
    esp_wifi_connect();
  } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    xEventGroupSetBits(s_wifi, kGotIp);
  }
}

bool startWifi() {
  s_wifi = xEventGroupCreate();
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_create_default_wifi_sta();
  wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&init));
  ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, onWifi, nullptr));
  ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, onWifi, nullptr));
  wifi_config_t wc = {};
  std::strncpy(reinterpret_cast<char*>(wc.sta.ssid), CONFIG_EXAMPLE_WIFI_SSID, sizeof wc.sta.ssid);
  std::strncpy(reinterpret_cast<char*>(wc.sta.password), CONFIG_EXAMPLE_WIFI_PASSWORD,
               sizeof wc.sta.password);
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
  ESP_ERROR_CHECK(esp_wifi_start());
  EventBits_t b = xEventGroupWaitBits(s_wifi, kGotIp, pdFALSE, pdTRUE, pdMS_TO_TICKS(30000));
  return (b & kGotIp) != 0;
}

bool mountStorage() {
  esp_vfs_fat_mount_config_t mc = {};
  mc.max_files = 4;
  mc.format_if_mount_failed = true;  // internal flash partition of this example only
  mc.allocation_unit_size = 0;
  wl_handle_t wl = WL_INVALID_HANDLE;
  esp_err_t err = esp_vfs_fat_spiflash_mount_rw_wl(kMount, "storage", &mc, &wl);
  if (err != ESP_OK) ESP_LOGE(TAG, "FAT mount failed: %s", esp_err_to_name(err));
  return err == ESP_OK;
}

// Reads one line from the console UART. echo=false for the password.
std::string readLine(const char* prompt, bool echo) {
  std::printf("%s", prompt);
  std::fflush(stdout);
  std::string s;
#if CONFIG_ESP_CONSOLE_UART
  const uart_port_t port = static_cast<uart_port_t>(CONFIG_ESP_CONSOLE_UART_NUM);
  if (!uart_is_driver_installed(port)) uart_driver_install(port, 256, 0, 0, nullptr, 0);
  for (;;) {
    uint8_t ch;
    if (uart_read_bytes(port, &ch, 1, portMAX_DELAY) != 1) continue;
    if (ch == '\r' || ch == '\n') break;
    if ((ch == 0x08 || ch == 0x7f) && !s.empty()) {
      s.pop_back();
      continue;
    }
    s.push_back(char(ch));
    if (echo) {
      std::putchar(ch);
      std::fflush(stdout);
    }
  }
#endif
  std::printf("\n");
  return s;
}

void printQr(const std::string& url) {
  qr::Code c;
  if (!c.encode(reinterpret_cast<const uint8_t*>(url.data()), url.size(), qr::Ecc::Low)) {
    std::printf("(QR encode failed)\n");
    return;
  }
  const int q = 2;
  for (int y = -q; y < c.size() + q; y += 2) {
    std::string line;
    for (int x = -q; x < c.size() + q; ++x) {
      bool top = c.module(x, y), bottom = c.module(x, y + 1);
      if (top && bottom) line += " ";
      else if (top) line += "\xE2\x96\x84";
      else if (bottom) line += "\xE2\x96\x80";
      else line += "\xE2\x96\x88";
    }
    std::printf("%s\n", line.c_str());
  }
}

bool isFinal(EventType t) {
  switch (t) {
    case EventType::Ready:
    case EventType::Cancelled:
    case EventType::PageReady:
    case EventType::Suspended:
    case EventType::LoggedOut:
    case EventType::Forgotten:
    case EventType::OperationFailed:
      return true;
    default:
      return false;
  }
}

void handleInteractive(TgClient& c, Event& e) {
  switch (e.type) {
    case EventType::QrChanged:
      std::printf("\nScan in Telegram (Settings > Devices > Link Desktop Device), %d s:\n\n",
                  int(e.expiresIn));
      printQr(e.url);
      break;
    case EventType::PasswordNeeded: {
      if (e.attempt > 1) std::printf("Wrong password.\n");
      std::string pw = readLine("Cloud password: ", false);
      SecretBuffer sb(pw);
      std::fill(pw.begin(), pw.end(), '\0');
      c.submitPassword(e.op, std::move(sb));
      break;
    }
    case EventType::AccountConfirmationRequired: {
      std::string a = readLine(("Log in as " + e.name + "? [y/N] ").c_str(), true);
      if (a == "y" || a == "Y") c.confirmAccount(e.op);
      else c.cancel(e.op);
      break;
    }
    case EventType::SavePending:
      std::printf("Could not save the session (%s), retrying.\n", errorName(e.error.code));
      c.retrySave(e.op);
      break;
    default:
      break;
  }
}

Event waitFinal(TgClient& c, OpId op) {
  for (;;) {
    Event e;
    if (!c.nextEvent(e)) {
      vTaskDelay(pdMS_TO_TICKS(50));
      continue;
    }
    if (e.op != op) continue;
    if (isFinal(e.type)) return e;
    handleInteractive(c, e);
  }
}

void run() {
  if (TGR_API_ID == 0) {
    ESP_LOGE(TAG, "Build with TGR_API_ID and TGR_API_HASH set");
    return;
  }
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);
  if (!mountStorage()) return;
  if (!startWifi()) {
    ESP_LOGE(TAG, "Wi-Fi: no IP address in 30 s");
    return;
  }

  Esp32Port::Options po;
  po.sdMountPoint = kMount;
  Esp32Port port(po);
  port.setEntropySourceActive(true);  // Wi-Fi is on: the hardware RNG is secure

  Config cfg;
  cfg.apiId = TGR_API_ID;
  cfg.apiHash = TGR_API_HASH;
  cfg.deviceModel = "ESP32-S3";
  cfg.systemVersion = "ESP-IDF";
#if CONFIG_EXAMPLE_TEST_DC
  cfg.testDc = true;
#endif
  auto client = TgClient::create(cfg, port);
  if (!client) {
    ESP_LOGE(TAG, "TgClient::create failed");
    return;
  }
  TgClient& c = *client;

  Event r = waitFinal(c, c.restoreSession().op);
  if (r.type != EventType::Ready) {
    if (r.error.code != ErrorCode::NoSession) ESP_LOGW(TAG, "restore: %s", errorName(r.error.code));
    Accepted a = c.beginQrLogin();
    if (!a.ok()) {
      ESP_LOGE(TAG, "beginQrLogin: %s", errorName(a.code));
      return;
    }
    r = waitFinal(c, a.op);
    if (r.type != EventType::Ready) {
      ESP_LOGE(TAG, "login %s: %s", eventName(r.type), errorName(r.error.code));
      return;
    }
  }
  std::printf("\nLogged in as %s\n\n", r.name.c_str());

  Accepted a = c.getDialogs(0, Cursor(), 20);
  if (!a.ok()) {
    ESP_LOGE(TAG, "getDialogs: %s", errorName(a.code));
    return;
  }
  Event e = waitFinal(c, a.op);
  if (e.type != EventType::PageReady) {
    ESP_LOGE(TAG, "dialogs: %s", errorName(e.error.code));
    return;
  }
  for (size_t i = 0; i < e.page.size(); ++i) {
    const Dialog& d = e.page.dialog(i);
    std::printf("%2u. %s%s", unsigned(i + 1), d.pinned ? "* " : "",
                std::string(d.title.view()).c_str());
    if (d.unreadCount) std::printf("  (%d)", int(d.unreadCount));
    std::printf("\n");
  }
  ESP_LOGI(TAG, "free heap: internal %u, total %u",
           unsigned(heap_caps_get_free_size(MALLOC_CAP_INTERNAL)),
           unsigned(heap_caps_get_free_size(MALLOC_CAP_DEFAULT)));
  c.suspend();
}

}  // namespace

extern "C" void app_main() { run(); }
