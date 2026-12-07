# esp32-tgreader

Читалка Telegram для e-ink ридера Xteink X4 Classic (ESP32-S3) по спецификации v0.7. Есть вход по QR с облачным паролем, зашифрованная сессия на SD, список чатов с архивом и история сообщений. Отправки нет. Код на C++17. Разработка и тесты идут на Linux, тем же ядром, что работает на устройстве.

| Каталог | Что внутри |
|---|---|
| [`components/tgreader`](components/tgreader) | Библиотека: своё ядро MTProto 2.0 (abridged, обмен ключами, AES-IGE, соли, контейнеры, `gzip_packed`), TL-декодер по схеме слоя 236, SRP для 2FA, зашифрованное хранилище сессии, фасад `TgClient`, модель сообщений. Порты для Linux и ESP32-S3 |
| [`components/tgapp`](components/tgapp) | Интерфейс приложения Telegram, не зависящий от платформы: QR, ввод пароля кнопками, подтверждение аккаунта, вкладки «Чаты», «Архив» и «Аккаунт», история. Ещё здесь растровые шрифты с кириллицей и чтение настроек Wi-Fi CrossPoint |
| [`components/tglaunch`](components/tglaunch) | Формат подписанного `telegram.bin` (ECDSA P-256), логика лаунчера (копирование или пропуск, слот возврата), `BootGuard` и запись `otadata` без `esp_image_verify` |
| [`components/qrcode`](components/qrcode) | Кодировщик QR без зависимостей |
| [`app`](app) | Прошивка приложения Telegram для X4C (ESP-IDF, драйвер e-ink из FreeInk SDK) |
| [`launcher`](launcher) | Пункт «Telegram» для CrossPoint и инструкция по встраиванию |
| [`tools`](tools) | Генератор TL (`tlgen.py`), шрифтов (`fontgen.py`), подпись образа (`sign/imgsign.py`), CLI для Linux |
| [`tests`](tests), [`fuzz`](fuzz) | Модульные и сквозные тесты. В тестах используется независимый фейковый сервер Telegram на Python. Цели фаззинга F1 |
| [`docs`](docs) | [Решения этапа 0](docs/decisions/stage0.md), [состояние MVP](docs/status.md) |

## Сборка и тесты на Linux

Нужны CMake ≥ 3.16, компилятор C++17, zlib и Python 3 с `cryptography` (на нём работает фейковый сервер). mbedTLS 3.6 скачивается при конфигурации, хеш архива проверяется.

```bash
cmake -S . -B build && cmake --build build -j
ctest --test-dir build --output-on-failure
```

Сборка с ASan и UBSan, в ней же цели фаззинга. Без clang они собираются с собственным драйвером мутаций:

```bash
cmake -S . -B build-asan -DTGR_SANITIZE=ON -DTGR_FUZZ=ON && cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
./build-asan/fuzz/fuzz_tl -runs=10000000 fuzz/corpus/tl
```

## Попробовать на живом Telegram с Linux

Нужны свои `api_id` и `api_hash` с [my.telegram.org](https://my.telegram.org). В репозиторий они не попадают. Испытания с новым `api_id` лучше вести на неосновном аккаунте.

```bash
TGR_API_ID=... TGR_API_HASH=... ./build/tools/cli/tgr_cli
```

QR появится прямо в терминале. Если у аккаунта есть облачный пароль, его спросят без эха. Сессия хранится зашифрованной в `~/.local/share/tgr-cli`. Выход из аккаунта: `--logout`.

## Устройство

1. Соберите приложение и подпишите образ. Подробности в [`launcher/README.md`](launcher/README.md):

   ```bash
   export FREEINK_SDK_PATH=/path/to/freeink-sdk TGR_API_ID=... TGR_API_HASH=...
   cd app && idf.py set-target esp32s3 build
   python3 ../tools/sign/imgsign.py sign ~/keys/telegram-image.pem build/tgreader_app.bin telegram.bin
   ```

2. Положите `telegram.bin` на карту в `/apps/`.
3. Встройте лаунчер в CrossPoint с открытым ключом из того же ключа.

Wi-Fi приложение берёт из настроек CrossPoint (`/.crosspoint/wifi.json`). «Назад» на главном экране, ошибка или сон возвращают в CrossPoint.

## Секреты

- `api_id`/`api_hash` и ключи подписи не коммитятся. Их исключают `.gitignore` и `secrets.cmake`.
- В журналы не пишутся ключи, пароль, QR-ссылка, текст сообщений и `access_hash`. Пароль хранится в памяти, которая обнуляется.
- Файл сессии на SD всегда зашифрован (AES-256-GCM, ключ из `devkey` в NVS). Отдельной незашифрованной записи нет. «Забыть аккаунт» уничтожает `devkey`, поэтому старая копия карты не восстанавливается.

## Сторонний код

mbedTLS (Apache-2.0) и zlib подключаются при сборке. Шрифты DejaVu ([лицензия](components/tgapp/src/fonts/LICENSE-DejaVu.txt)) встроены в виде растров. FreeInk SDK (MIT) подключается снаружи при сборке приложения. Схемы TL взяты из Telegram Desktop.
