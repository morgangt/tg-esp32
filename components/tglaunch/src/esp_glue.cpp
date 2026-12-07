#if defined(ESP_PLATFORM)
#include "tglaunch/esp_glue.h"

#include <esp_partition.h>
#include <mbedtls/sha256.h>
#include <spi_flash_mmap.h>

#include <cstring>

#include "tglaunch/ota_select.h"

namespace tglaunch {
namespace {

const esp_partition_t* slotPartition(int slot) {
  if (slot != 0 && slot != 1) return nullptr;
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                  slot == 0 ? ESP_PARTITION_SUBTYPE_APP_OTA_0 : ESP_PARTITION_SUBTYPE_APP_OTA_1,
                                  nullptr);
}

constexpr size_t kEraseBlock = 64 * 1024;

bool rawSwitchTo(int slot) {
  const esp_partition_t* otadata =
      esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_OTA, nullptr);
  if (!otadata || otadata->size < 2 * SPI_FLASH_SEC_SIZE) return false;
  OtaSelectEntry cur[2];
  if (esp_partition_read(otadata, 0, &cur[0], sizeof cur[0]) != ESP_OK ||
      esp_partition_read(otadata, SPI_FLASH_SEC_SIZE, &cur[1], sizeof cur[1]) != ESP_OK)
    return false;
  if (bootSlotOf(cur, 2) == slot) return true;
  int sector;
  OtaSelectEntry next;
  if (!planOtaSwitch(cur, slot, 2, sector, next)) return false;
  size_t off = size_t(sector) * SPI_FLASH_SEC_SIZE;
  return esp_partition_erase_range(otadata, off, SPI_FLASH_SEC_SIZE) == ESP_OK &&
         esp_partition_write(otadata, off, &next, sizeof next) == ESP_OK;
}

}  // namespace

int EspFlashOps::runningSlot() {
  const esp_partition_t* p = esp_ota_get_running_partition();
  if (!p || p->type != ESP_PARTITION_TYPE_APP) return -1;
  if (p->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0) return 0;
  if (p->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_1) return 1;
  return -1;
}

size_t EspFlashOps::slotSize(int slot) {
  const esp_partition_t* p = slotPartition(slot);
  return p ? p->size : 0;
}

bool EspFlashOps::slotDigest(int slot, size_t imageSize, uint8_t out[32]) {
  const esp_partition_t* p = slotPartition(slot);
  if (!p) return false;
  if (mode_ == Mode::Verified) return esp_partition_get_sha256(p, out) == ESP_OK;
  if (imageSize < 64 || imageSize > p->size) return false;
  uint8_t magic = 0;
  if (esp_partition_read(p, 0, &magic, 1) != ESP_OK || magic != 0xE9) return false;
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  uint8_t buf[1024];
  size_t body = imageSize - 32;
  bool ok = true;
  for (size_t off = 0; off < body && ok; off += sizeof buf) {
    size_t n = body - off < sizeof buf ? body - off : sizeof buf;
    ok = esp_partition_read(p, off, buf, n) == ESP_OK;
    if (ok) mbedtls_sha256_update(&ctx, buf, n);
  }
  uint8_t h[32], stored[32];
  mbedtls_sha256_finish(&ctx, h);
  mbedtls_sha256_free(&ctx);
  if (!ok || esp_partition_read(p, body, stored, 32) != ESP_OK) return false;
  if (std::memcmp(h, stored, 32) != 0) return false;
  std::memcpy(out, stored, 32);
  return true;
}

bool EspFlashOps::beginWrite(int slot, size_t imageSize) {
  const esp_partition_t* p = slotPartition(slot);
  if (!p || slot == runningSlot() || imageSize > p->size) return false;  // never the running slot
  if (mode_ == Mode::Verified) {
    open_ = esp_ota_begin(p, imageSize, &handle_) == ESP_OK;
    return open_;
  }
  part_ = p;
  offset_ = erased_ = 0;
  size_ = imageSize;
  open_ = true;
  return true;
}

bool EspFlashOps::write(const uint8_t* data, size_t n) {
  if (!open_) return false;
  if (mode_ == Mode::Verified) return esp_ota_write(handle_, data, n) == ESP_OK;
  if (offset_ + n > size_) return false;
  while (erased_ < offset_ + n) {  // erase just ahead of the writes
    size_t len = part_->size - erased_ < kEraseBlock ? part_->size - erased_ : kEraseBlock;
    if (esp_partition_erase_range(part_, erased_, len) != ESP_OK) return false;
    erased_ += len;
  }
  if (esp_partition_write(part_, offset_, data, n) != ESP_OK) return false;
  offset_ += n;
  return true;
}

bool EspFlashOps::endWrite() {
  if (!open_) return false;
  open_ = false;
  if (mode_ == Mode::Verified) return esp_ota_end(handle_) == ESP_OK;
  return offset_ == size_;  // the launcher re-reads the slot and checks its SHA-256 next
}

void EspFlashOps::abortWrite() {
  if (open_ && mode_ == Mode::Verified) esp_ota_abort(handle_);
  if (open_ && mode_ == Mode::Raw && part_) esp_partition_erase_range(part_, 0, SPI_FLASH_SEC_SIZE);  // kill the header
  open_ = false;
}

bool EspFlashOps::setBootSlot(int slot) {
  const esp_partition_t* p = slotPartition(slot);
  if (!p) return false;
  if (mode_ == Mode::Verified) return esp_ota_set_boot_partition(p) == ESP_OK;
  return rawSwitchTo(slot);
}

void EspFlashOps::markRunningValid() {
  esp_ota_img_states_t st;
  const esp_partition_t* p = esp_ota_get_running_partition();
  if (p && esp_ota_get_state_partition(p, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY)
    esp_ota_mark_app_valid_cancel_rollback();
}

NvsKv::NvsKv() { open_ = nvs_open("tglaunch", NVS_READWRITE, &h_) == ESP_OK; }
NvsKv::~NvsKv() {
  if (open_) nvs_close(h_);
}
bool NvsKv::getU8(const char* key, uint8_t& out) { return open_ && nvs_get_u8(h_, key, &out) == ESP_OK; }
bool NvsKv::setU8(const char* key, uint8_t v) { return open_ && nvs_set_u8(h_, key, v) == ESP_OK; }
bool NvsKv::commit() { return open_ && nvs_commit(h_) == ESP_OK; }

}  // namespace tglaunch
#endif
