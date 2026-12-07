# Host (Linux) build of esp32-tgreader: library, Linux port, tests, fuzzers, CLI.
# The ESP32-S3 build uses components/tgreader as an ESP-IDF component instead.
#
# Another project can pull this in with add_subdirectory() or FetchContent: it
# gets the targets tgreader, tgreader_port_linux, tgreader_internal, qrcode and
# mbedcrypto. Tests and the CLI are then off by default; the fake Telegram server
# stays usable from ${tgreader_SOURCE_DIR}/tests.
cmake_minimum_required(VERSION 3.16)
project(tgreader LANGUAGES C CXX)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(TGR_TOP_LEVEL ON)
else()
  set(TGR_TOP_LEVEL OFF)
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TGR_SANITIZE "Build with ASan and UBSan" OFF)
option(TGR_FUZZ "Build fuzz targets (libFuzzer with clang, standalone driver otherwise)" OFF)
option(TGR_TESTS "Build tests" ${TGR_TOP_LEVEL})
option(TGR_TOOLS "Build the Linux CLI tools" ${TGR_TOP_LEVEL})
set(TGR_MBEDTLS_URL
    "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.5/mbedtls-3.6.5.tar.bz2"
    CACHE STRING "mbedTLS release tarball (a local file path also works)")

if(TGR_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined)
  add_link_options(-fsanitize=address,undefined)
endif()
if(TGR_FUZZ AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  add_compile_options(-fsanitize=fuzzer-no-link)
  if(NOT TGR_SANITIZE)
    add_compile_options(-fsanitize=address,undefined)
    add_link_options(-fsanitize=address,undefined)
  endif()
endif()

# ---- mbedTLS (same 3.6 LTS line as ESP-IDF 5.x) ----
include(FetchContent)
set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)
set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
FetchContent_Declare(mbedtls
  URL ${TGR_MBEDTLS_URL}
  URL_HASH SHA256=4a11f1777bb95bf4ad96721cac945a26e04bf19f57d905f241fe77ebeddf46d8
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(mbedtls)

find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

add_subdirectory(components/qrcode)
add_subdirectory(components/tgreader)

if(TGR_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
if(TGR_FUZZ)
  add_subdirectory(fuzz)
endif()
if(TGR_TOOLS)
  add_subdirectory(tools/cli)
endif()
