// otadata planning for switching the boot slot without esp_image_verify.
// CrossPoint does the same on X3/X4 (src/network/OtaBootSwitch.*): the
// running IDF's image verification can misread eFuse block revisions there.
// Layout matches esp_ota_select_entry_t (esp_flash_partitions.h).
#pragma once

#include <cstdint>

namespace tglaunch {

struct OtaSelectEntry {
  uint32_t seq;
  uint8_t label[20];
  uint32_t state;
  uint32_t crc;
};
static_assert(sizeof(OtaSelectEntry) == 32, "esp_ota_select_entry_t layout");

constexpr uint32_t kOtaStateNew = 0;
constexpr uint32_t kOtaStateInvalid = 3;
constexpr uint32_t kOtaStateAborted = 4;

// CRC over the 4-byte sequence number, as the bootloader computes it
// (esp_rom_crc32_le(UINT32_MAX, &seq, 4)).
uint32_t otaSeqCrc(uint32_t seq);

// Index (0/1) of the valid entry with the highest sequence, or -1.
int activeEntry(const OtaSelectEntry cur[2]);
// OTA slot the bootloader will boot, or -1 (factory / none).
int bootSlotOf(const OtaSelectEntry cur[2], int numOta);

// Plans a new entry selecting OTA slot `dest`: the smallest sequence above the
// active one that maps to `dest`, written into the other sector.
bool planOtaSwitch(const OtaSelectEntry cur[2], int dest, int numOta, int& sector, OtaSelectEntry& out);

}  // namespace tglaunch
