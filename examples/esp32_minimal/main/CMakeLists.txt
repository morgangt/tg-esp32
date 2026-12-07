# API keys come from the environment or examples/esp32_minimal/secrets.cmake
# (git-ignored):  set(TGR_API_ID 12345)  set(TGR_API_HASH "0123...")
if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/../secrets.cmake")
  include("${CMAKE_CURRENT_LIST_DIR}/../secrets.cmake")
endif()
if(NOT DEFINED TGR_API_ID)
  set(TGR_API_ID "$ENV{TGR_API_ID}")
endif()
if(NOT DEFINED TGR_API_HASH)
  set(TGR_API_HASH "$ENV{TGR_API_HASH}")
endif()
if(NOT TGR_API_ID)
  set(TGR_API_ID 0)
  message(WARNING "TGR_API_ID/TGR_API_HASH not set: the example will stop at start")
endif()

idf_component_register(
  SRCS main.cpp
  REQUIRES tgreader qrcode esp_wifi esp_netif esp_event nvs_flash fatfs wear_levelling
           esp_driver_uart)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
  TGR_API_ID=${TGR_API_ID} TGR_API_HASH="${TGR_API_HASH}")
