// Xteink X4 Classic board glue (pins from freeink-sdk docs/xteink-x4c-support.md):
// e-ink through FreeInk, eight active-low buttons, native SDMMC 1-bit card.
#pragma once

#include <cstdint>

#include "tgapp/app.h"

namespace x4c {

constexpr const char* kSdMount = "/sdcard";

bool powerOnAndDisplay();          // power rails, panel init
uint8_t* frameBuffer();            // 800x480 1-bit, bit set = white
void present(bool full);
void displaySleep();

void buttonsInit();
tgapp::Button pollButton();        // edge-triggered, debounced; None if no press
bool anyButtonHeld();

bool mountSd();                    // never formats the card
void unmountSd();
bool sdMounted();

void readMac(uint8_t mac[6]);      // default eFuse MAC (CrossPoint's obfuscation key)
[[noreturn]] void deepSleepUntilPower();

}  // namespace x4c
