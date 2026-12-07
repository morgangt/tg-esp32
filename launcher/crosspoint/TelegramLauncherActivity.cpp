#include "TelegramLauncherActivity.h"

#include <Arduino.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <Logging.h>

#include "MappedInputManager.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "telegram_image_key.h"  // generated: tools/sign/imgsign.py pubkey KEY.pem -o telegram_image_key.h
#include "tglaunch/esp_glue.h"

namespace {
constexpr const char* kImagePath = "/apps/telegram.bin";

const char* messageFor(const tglaunch::LaunchResult& r) {
  using tglaunch::ImageError;
  using tglaunch::LaunchStatus;
  switch (r.status) {
    case LaunchStatus::ImageMissing: return "Put telegram.bin into /apps on the SD card";
    case LaunchStatus::ImageRejected:
      switch (r.image) {
        case ImageError::UnknownKey:
        case ImageError::BadSignature: return "telegram.bin is not signed with the trusted key";
        case ImageError::Truncated:
        case ImageError::HashMismatch: return "telegram.bin is damaged or incomplete";
        case ImageError::TooLarge: return "telegram.bin does not fit the app slot";
        default: return "telegram.bin is not a valid app image";
      }
    case LaunchStatus::ChangedDuringCopy: return "The SD card changed during the copy, try again";
    case LaunchStatus::NoTargetSlot: return "No free app slot";
    case LaunchStatus::NvsError:
    case LaunchStatus::FlashError: return "Could not write the app slot";
    case LaunchStatus::ReadyToReboot: return "";
  }
  return "";
}
}  // namespace

void TelegramLauncherActivity::onEnter() {
  Activity::onEnter();
  state = State::VERIFYING;
  done = total = 0;
  lastPercent = 101;
  requestUpdateAndWait();
  run();
}

void TelegramLauncherActivity::onProgress(tglaunch::Phase phase, size_t d, size_t t) {
  state = phase == tglaunch::Phase::Copying ? State::COPYING : State::VERIFYING;
  done = d;
  total = t;
  requestUpdate(true);  // tight synchronous loop: wake the render task directly
}

void TelegramLauncherActivity::run() {
  HalFile file;
  tglaunch::LaunchResult result;
  if (Storage.openFileForRead("TG", kImagePath, file) && file) {
    tglaunch::FileObjectSource<HalFile> src(file);
    tglaunch::EspFlashOps flash;  // raw writes + direct otadata switch, like CrossPoint's updater
    tglaunch::NvsKv kv;
    result = tglaunch::prepareLaunch(src, flash, kv, kTelegramImageKeys,
                                     sizeof kTelegramImageKeys / sizeof kTelegramImageKeys[0], this, 16 * 1024);
    file.close();
  }
  LOG_INF("TG", "launch: %s / %s, copied=%d slot=%d", tglaunch::launchStatusName(result.status),
          tglaunch::imageErrorName(result.image), result.copied ? 1 : 0, result.targetSlot);
  if (result.status != tglaunch::LaunchStatus::ReadyToReboot) {
    RenderLock lock(*this);
    errorMessage = messageFor(result);
    state = State::FAILED;
    requestUpdate();
    return;
  }
  {
    RenderLock lock(*this);
    state = State::LAUNCHING;
  }
  requestUpdateAndWait();
  delay(200);
  ESP.restart();
}

void TelegramLauncherActivity::loop() {
  if (state != State::FAILED) return;
  if (mappedInput.wasPressed(MappedInputManager::Button::Back) ||
      mappedInput.wasPressed(MappedInputManager::Button::Confirm))
    finish();
}

void TelegramLauncherActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const auto pageWidth = renderer.getScreenWidth();
  const auto pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Telegram");
  const auto lineHeight = renderer.getLineHeight(UI_10_FONT_ID);
  const auto top = (pageHeight - lineHeight) / 2;

  if (state == State::VERIFYING || state == State::COPYING) {
    const unsigned pct = total ? static_cast<unsigned>(done * 100 / total) : 0;
    if (pct == lastPercent && done != 0) return;  // throttle e-ink redraws
    lastPercent = pct;
    renderer.drawCenteredText(UI_10_FONT_ID, top, state == State::COPYING ? "Installing Telegram..." : "Checking telegram.bin...",
                              true, EpdFontFamily::BOLD);
    const int y = top + lineHeight + metrics.verticalSpacing;
    GUI.drawProgressBar(
        renderer, Rect{metrics.contentSidePadding, y, pageWidth - metrics.contentSidePadding * 2, metrics.progressBarHeight},
        static_cast<int>(pct), 100);
    if (state == State::COPYING)
      renderer.drawCenteredText(UI_10_FONT_ID, y + metrics.progressBarHeight + 2 * metrics.verticalSpacing + lineHeight,
                                "Do not power off");
  } else if (state == State::LAUNCHING) {
    renderer.drawCenteredText(UI_10_FONT_ID, top, "Starting Telegram...", true, EpdFontFamily::BOLD);
  } else {
    renderer.drawCenteredText(UI_10_FONT_ID, top, "Telegram cannot start", true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(UI_10_FONT_ID, top + lineHeight + metrics.verticalSpacing, errorMessage.c_str());
    const auto labels = mappedInput.mapLabels("Back", "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  }
  renderer.displayBuffer(HalDisplay::FAST_REFRESH);
}
