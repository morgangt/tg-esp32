# Telegram app for the Xteink X4 Classic (spec 2.4-2.5): a separate ESP-IDF
# firmware that CrossPoint's launcher copies from /apps/telegram.bin into its
# inactive OTA slot. Uses the same partition table as CrossPoint.
#
#   export FREEINK_SDK_PATH=/path/to/freeink-sdk   (github.com/Free-Ink/freeink-sdk, MIT)
#   export TGR_API_ID=... TGR_API_HASH=...         (or app/secrets.cmake, never committed)
#   idf.py set-target esp32s3 build
cmake_minimum_required(VERSION 3.16)

if(NOT DEFINED FREEINK_SDK_PATH)
  set(FREEINK_SDK_PATH "$ENV{FREEINK_SDK_PATH}")
endif()
if(NOT FREEINK_SDK_PATH OR NOT EXISTS "${FREEINK_SDK_PATH}/CMakeLists.txt")
  message(FATAL_ERROR "Set FREEINK_SDK_PATH to a checkout of https://github.com/Free-Ink/freeink-sdk "
                      "(tested at fe8d01fd4ceaa18fa60f9eed5d2577f25d7103d8)")
endif()

set(EXTRA_COMPONENT_DIRS
    "${CMAKE_CURRENT_LIST_DIR}/../components/tgreader"
    "${CMAKE_CURRENT_LIST_DIR}/../components/tgapp"
    "${CMAKE_CURRENT_LIST_DIR}/../components/qrcode"
    "${CMAKE_CURRENT_LIST_DIR}/../components/tglaunch"
    "${FREEINK_SDK_PATH}")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(COMPILE_DEFINITIONS "FREEINK_DEVICE_X4CLASSIC=1" APPEND)
idf_build_set_property(CXX_COMPILE_OPTIONS "-std=gnu++2a" APPEND)
project(tgreader_app)
