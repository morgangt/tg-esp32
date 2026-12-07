#include "x4c_board.h"

#include <BoardConfig.h>
#include <EInkDisplay.h>
#include <driver/gpio.h>
#include <driver/sdmmc_host.h>
#include <esp_mac.h>
#include <esp_sleep.h>
#include <esp_timer.h>
#include <esp_vfs_fat.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <sdmmc_cmd.h>

namespace x4c {
namespace {

EInkDisplay gDisplay(0, 0, 0, 0, 0, 0);  // pins come from BoardConfig::ACTIVE
sdmmc_card_t* gCard = nullptr;

struct Key {
  gpio_num_t pin;
  tgapp::Button button;
  bool down;
  int64_t changedUs;
};
Key gKeys[] = {
    {GPIO_NUM_0, tgapp::Button::Up, false, 0},       // side key, previous
    {GPIO_NUM_7, tgapp::Button::Down, false, 0},     // side key, next
    {GPIO_NUM_5, tgapp::Button::Left, false, 0},
    {GPIO_NUM_2, tgapp::Button::Right, false, 0},
    {GPIO_NUM_8, tgapp::Button::Confirm, false, 0},
    {GPIO_NUM_9, tgapp::Button::Back, false, 0},
    {GPIO_NUM_3, tgapp::Button::Power, false, 0},
};
constexpr int64_t kDebounceUs = 30000;
constexpr gpio_num_t kSdPower = GPIO_NUM_6;  // active low

}  // namespace

bool powerOnAndDisplay() {
  BoardConfig::holdPowerRails();
  gDisplay.begin();
  return gDisplay.getFrameBuffer() != nullptr;
}

uint8_t* frameBuffer() { return gDisplay.getFrameBuffer(); }

void present(bool full) {
  gDisplay.displayBuffer(full ? EInkDisplay::FULL_REFRESH : EInkDisplay::FAST_REFRESH);
}

void displaySleep() { gDisplay.deepSleep(); }

void buttonsInit() {
  for (auto& k : gKeys) {
    gpio_config_t c{};
    c.pin_bit_mask = 1ULL << k.pin;
    c.mode = GPIO_MODE_INPUT;
    c.pull_up_en = GPIO_PULLUP_ENABLE;
    gpio_config(&c);
    k.down = gpio_get_level(k.pin) == 0;  // ignore keys held at start
    k.changedUs = esp_timer_get_time();
  }
}

tgapp::Button pollButton() {
  int64_t now = esp_timer_get_time();
  for (auto& k : gKeys) {
    bool down = gpio_get_level(k.pin) == 0;
    if (down == k.down || now - k.changedUs < kDebounceUs) continue;
    k.down = down;
    k.changedUs = now;
    if (down) return k.button;
  }
  return tgapp::Button::None;
}

bool anyButtonHeld() {
  for (auto& k : gKeys)
    if (gpio_get_level(k.pin) == 0) return true;
  return false;
}

bool mountSd() {
  if (gCard) return true;
  gpio_config_t pc{};
  pc.pin_bit_mask = 1ULL << kSdPower;
  pc.mode = GPIO_MODE_OUTPUT;
  gpio_config(&pc);
  for (int attempt = 0; attempt < 2 && !gCard; ++attempt) {
    gpio_set_level(kSdPower, 1);  // power cycle the card
    vTaskDelay(pdMS_TO_TICKS(80));
    gpio_set_level(kSdPower, 0);
    vTaskDelay(pdMS_TO_TICKS(20));
    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.slot = SDMMC_HOST_SLOT_1;
    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.width = 1;
    slot.clk = GPIO_NUM_41;
    slot.cmd = GPIO_NUM_42;
    slot.d0 = GPIO_NUM_40;
    slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
    esp_vfs_fat_sdmmc_mount_config_t mc{};
    mc.format_if_mount_failed = false;  // never format the reader's card
    mc.max_files = 6;
    mc.allocation_unit_size = 16 * 1024;
    if (esp_vfs_fat_sdmmc_mount(kSdMount, &host, &slot, &mc, &gCard) != ESP_OK) gCard = nullptr;
  }
  return gCard != nullptr;
}

void unmountSd() {
  if (!gCard) return;
  esp_vfs_fat_sdcard_unmount(kSdMount, gCard);
  gCard = nullptr;
}

bool sdMounted() { return gCard != nullptr; }

void readMac(uint8_t mac[6]) { esp_efuse_mac_get_default(mac); }

void deepSleepUntilPower() {
  displaySleep();
  unmountSd();
  esp_sleep_enable_ext0_wakeup(GPIO_NUM_3, 0);
  esp_deep_sleep_start();
}

}  // namespace x4c
