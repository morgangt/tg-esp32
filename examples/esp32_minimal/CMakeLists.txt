# Minimal ESP32-S3 example for the tgreader library: Wi-Fi, QR login (with the
# cloud password typed in the serial console), then the first page of chats.
# The session is kept encrypted on a FAT partition in the internal flash.
#
#   export TGR_API_ID=... TGR_API_HASH=...   (from my.telegram.org, never committed)
#   idf.py set-target esp32s3 menuconfig     (Example: Wi-Fi SSID and password)
#   idf.py build flash monitor
cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../../components/tgreader"
    "${CMAKE_CURRENT_LIST_DIR}/../../components/qrcode")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(tgreader_minimal)
