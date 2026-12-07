#include "tglaunch/ota_select.h"

#include <cstring>

#if defined(ESP_PLATFORM)
#include <esp_rom_crc.h>
#endif

namespace tglaunch {

uint32_t otaSeqCrc(uint32_t seq) {
  uint8_t b[4] = {uint8_t(seq), uint8_t(seq >> 8), uint8_t(seq >> 16), uint8_t(seq >> 24)};
#if defined(ESP_PLATFORM)
  return esp_rom_crc32_le(UINT32_MAX, b, 4);
#else
  // Software model of the ROM routine (zlib-style crc32 with pre/post
  // inversion, called with UINT32_MAX).
  uint32_t c = ~UINT32_MAX;
  for (uint8_t x : b) {
    c ^= x;
    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
#endif
}

int activeEntry(const OtaSelectEntry cur[2]) {
  int idx = -1;
  for (int i = 0; i < 2; ++i) {
    const OtaSelectEntry& e = cur[i];
    if (e.seq == 0xFFFFFFFFu || e.seq == 0) continue;
    if (e.crc != otaSeqCrc(e.seq)) continue;
    if (e.state == kOtaStateInvalid || e.state == kOtaStateAborted) continue;
    if (idx < 0 || e.seq > cur[idx].seq) idx = i;
  }
  return idx;
}

int bootSlotOf(const OtaSelectEntry cur[2], int numOta) {
  int a = activeEntry(cur);
  if (a < 0 || numOta <= 0) return -1;
  return int((cur[a].seq - 1) % uint32_t(numOta));
}

bool planOtaSwitch(const OtaSelectEntry cur[2], int dest, int numOta, int& sector, OtaSelectEntry& out) {
  if (numOta <= 0 || dest < 0 || dest >= numOta) return false;
  int a = activeEntry(cur);
  uint32_t seq = a < 0 ? 1 : cur[a].seq + 1;
  while ((seq - 1) % uint32_t(numOta) != uint32_t(dest)) ++seq;
  std::memset(&out, 0xFF, sizeof out);
  out.seq = seq;
  out.state = kOtaStateNew;
  out.crc = otaSeqCrc(seq);
  sector = a == 0 ? 1 : 0;
  return true;
}

}  // namespace tglaunch
