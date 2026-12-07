# esp32-tgreader

Библиотека для чтения Telegram на ESP32-S3 по спецификации v0.7. Есть вход по QR с облачным паролем, зашифрованная сессия на SD, список чатов с архивом и история сообщений. Отправки нет. Код на C++17. Разработка и тесты идут на Linux, тем же ядром, что работает на устройстве.

Приложение для Xteink X4 Classic (интерфейс, прошивка, лаунчер для CrossPoint) живёт в отдельном репозитории `tg-esp32-app` и подключает эту библиотеку.

| Каталог | Что внутри |
|---|---|
| [`components/tgreader`](components/tgreader) | Библиотека: своё ядро MTProto 2.0 (abridged, обмен ключами, AES-IGE, соли, контейнеры, `gzip_packed`), TL-декодер по схеме слоя 236, SRP для 2FA, зашифрованное хранилище сессии, фасад `TgClient`, модель сообщений. Порты для Linux и ESP32-S3 |
| [`components/qrcode`](components/qrcode) | Кодировщик QR без зависимостей |
| [`examples/esp32_minimal`](examples/esp32_minimal) | Минимальный пример для ESP32-S3: Wi-Fi, вход по QR в консоли, первая страница чатов |
| [`tools`](tools) | Генератор TL (`tlgen.py`), CLI для Linux |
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

## ESP32-S3

Библиотека — компонент ESP-IDF (`components/tgreader`, нужен ESP-IDF ≥ 5.1). Пример собирается так:

```bash
export TGR_API_ID=... TGR_API_HASH=...
cd examples/esp32_minimal
idf.py set-target esp32s3 menuconfig   # Example: SSID и пароль Wi-Fi
idf.py build flash monitor
```

QR рисуется прямо в мониторе порта, облачный пароль вводится там же без эха. Сессия хранится зашифрованной на FAT-разделе во внутренней флеш-памяти.

В своём проекте добавьте `components/tgreader` и `components/qrcode` в `EXTRA_COMPONENT_DIRS`, создайте `Esp32Port` с точкой монтирования SD и вызовите `setEntropySourceActive(true)` после `esp_wifi_start()`.

## Секреты

- `api_id`/`api_hash` не коммитятся. Их исключают `.gitignore` и `secrets.cmake`.
- В журналы не пишутся ключи, пароль, QR-ссылка, текст сообщений и `access_hash`. Пароль хранится в памяти, которая обнуляется.
- Файл сессии на SD всегда зашифрован (AES-256-GCM, ключ из `devkey` в NVS). Отдельной незашифрованной записи нет. «Забыть аккаунт» уничтожает `devkey`, поэтому старая копия карты не восстанавливается.

## Сторонний код

mbedTLS (Apache-2.0) и zlib подключаются при сборке. Схемы TL взяты из Telegram Desktop.
