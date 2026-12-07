#pragma once

// CrossPoint activity behind the "Telegram" menu item (spec 2.5, checks L1-L5).
// Verifies /apps/telegram.bin (signature first, flash untouched on failure),
// copies it into the OTA slot CrossPoint is not running from unless that slot
// already holds the same image, records the return slot and reboots into it.
// Uses only components/tglaunch; no dependency on the reader library.

#include <cstddef>
#include <string>

#include "activities/Activity.h"
#include "tglaunch/launch.h"

class TelegramLauncherActivity final : public Activity, private tglaunch::Progress {
 public:
  enum class State { VERIFYING, COPYING, LAUNCHING, FAILED };

  TelegramLauncherActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("TelegramLauncher", renderer, mappedInput) {}

  void onEnter() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return state != State::FAILED; }
  bool skipLoopDelay() override { return state != State::FAILED; }

 private:
  void onProgress(tglaunch::Phase phase, size_t done, size_t total) override;
  void run();

  State state = State::VERIFYING;
  size_t done = 0;
  size_t total = 0;
  unsigned lastPercent = 101;
  std::string errorMessage;
};
