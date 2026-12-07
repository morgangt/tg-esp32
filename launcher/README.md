# Telegram launcher for CrossPoint

CrossPoint gets a small "Telegram" menu item. It starts the separate Telegram app from `/apps/telegram.bin` on the SD card (spec §2.5–2.6). The launcher does not depend on the reader library: it needs only [`components/tglaunch`](../components/tglaunch) and mbedTLS, which CrossPoint's SDK already ships.

What it does:

1. Reads the 176-byte trailer of `/apps/telegram.bin` and checks the ECDSA P-256 signature against the embedded public key. If the image is unsigned, signed with another key or truncated, it refuses. Flash is not touched (L2).
2. Picks the OTA slot CrossPoint is **not** running from. It never writes the running slot (L5).
3. If that slot already holds the same image (the SHA-256 digest is signed in the trailer), it skips the copy and goes straight to reboot (L1).
4. Otherwise it hashes the whole file once, then copies it while hashing again. A card swapped mid-copy is caught. It then reads the slot back and checks the digest. A power cut during the copy leaves the boot slot unchanged, so CrossPoint boots (L3).
5. Writes the return slot and the attempt counter to NVS (namespace `tglaunch`), switches `otadata` and reboots.

On Xteink units the running ESP-IDF's `esp_image_verify` can misread eFuse block revisions. So, like CrossPoint's own SD and OTA updater (`src/network/FirmwareFlasher.cpp`, `OtaBootSwitch.cpp`), `EspFlashOps` writes the slot with raw `esp_partition_*` calls by default. It verifies the image with its own read-back SHA-256 check and switches the boot slot by writing an `otadata` entry directly. `EspFlashOps(Mode::Verified)` uses the stock `esp_ota_*` path instead.

The Telegram app guards its own start (`BootGuard`). Each start increments the counter, and after three failed starts the app returns to CrossPoint (L4). A successful first screen resets it. "Back", errors and sleep always select the CrossPoint slot again (L6).

## Integrating into CrossPoint

This has not been compiled against CrossPoint yet. The activity follows the patterns of `SdFirmwareUpdateActivity` (CrossPoint `develop`, December 2026).

1. Add the library. In `platformio.ini`, for the `x4c` environment:

   ```ini
   lib_deps =
     ${base.lib_deps}
     tglaunch=symlink://../tg-esp32/components/tglaunch
   ```

2. Copy `launcher/crosspoint/TelegramLauncherActivity.{h,cpp}` to `src/activities/apps/`.

3. Generate the public key header next to them. Keep the private key out of every repository:

   ```bash
   python3 tools/sign/imgsign.py keygen ~/keys/telegram-image.pem
   python3 tools/sign/imgsign.py pubkey ~/keys/telegram-image.pem -o src/activities/apps/telegram_image_key.h
   ```

4. Add the menu item in `src/activities/home/HomeActivity.{h,cpp}`:
   - add `TELEGRAM` to the `HomeMenuItem` enum;
   - add it in `getMenuItemCount()`;
   - add `"Telegram"`, or a new `STR_TELEGRAM` i18n key, to `menuItems`;
   - dispatch it in `loop()` to `activityManager.pushActivity(std::make_unique<TelegramLauncherActivity>(renderer, mappedInput))`, or to the manager's equivalent helper.

5. The strings in the activity are English literals. Move them to CrossPoint's i18n files (`scripts/gen_i18n.py`) if you want them translated.

## Building and signing the Telegram app

```bash
export FREEINK_SDK_PATH=/path/to/freeink-sdk      # github.com/Free-Ink/freeink-sdk
export TGR_API_ID=... TGR_API_HASH=...            # from my.telegram.org, never committed
cd app && idf.py set-target esp32s3 build
python3 ../tools/sign/imgsign.py sign ~/keys/telegram-image.pem build/tgreader_app.bin telegram.bin
python3 ../tools/sign/imgsign.py verify ~/keys/telegram-image.pem telegram.bin
```

Copy `telegram.bin` to `/apps/telegram.bin` on the card. Release the image and the public key in the launcher together (spec §10). A self-built CrossPoint needs its own key.
