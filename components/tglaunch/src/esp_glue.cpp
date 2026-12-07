#if defined(ESP_PLATFORM)
#include "tglaunch/esp_glue.h"

#include <esp_partition.h>

namespace tglaunch {
namespace {

const esp_partition_t* slotPartition(int slot) {
  if (slot != 0 && slot != 1) return nullptr;
  return esp_partition_find_first(ESP_PARTITION_TYPE_APP,
                                  slot == 0 ? ESP_PARTITION_SUBTYPE_APP_OTA_0 : ESP_PARTITION_SUBTYPE_APP_OTA_1,
                                  nullptr);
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

bool EspFlashOps::slotDigest(int slot, uint8_t out[32]) {
  const esp_partition_t* p = slotPartition(slot);
  // For app partitions this validates the image and returns its appended SHA-256.
  return p && esp_partition_get_sha256(p, out) == ESP_OK;
}

bool EspFlashOps::beginWrite(int slot, size_t imageSize) {
  const esp_partition_t* p = slotPartition(slot);
  if (!p || slot == runningSlot()) return false;  // never the running slot
  open_ = esp_ota_begin(p, imageSize, &handle_) == ESP_OK;
  return open_;
}

bool EspFlashOps::write(const uint8_t* data, size_t n) { return open_ && esp_ota_write(handle_, data, n) == ESP_OK; }

bool EspFlashOps::endWrite() {
  if (!open_) return false;
  open_ = false;
  return esp_ota_end(handle_) == ESP_OK;  // runs esp_image_verify
}

void EspFlashOps::abortWrite() {
  if (open_) esp_ota_abort(handle_);
  open_ = false;
}

bool EspFlashOps::setBootSlot(int slot) {
  const esp_partition_t* p = slotPartition(slot);
  return p && esp_ota_set_boot_partition(p) == ESP_OK;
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
