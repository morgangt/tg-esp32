# API keys come from the environment or app/secrets.cmake (git-ignored):
#   set(TGR_API_ID 12345) set(TGR_API_HASH "0123...")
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
  message(WARNING "TGR_API_ID/TGR_API_HASH not set: the app will show a 'no API keys' screen")
endif()

idf_component_register(
  SRCS main.cpp x4c_board.cpp
  INCLUDE_DIRS .
  REQUIRES tgreader tgapp tglaunch qrcode freeink-sdk
           esp_wifi esp_netif esp_event nvs_flash fatfs sdmmc esp_driver_sdmmc esp_driver_gpio
           esp_timer app_update esp_hw_support lwip)
target_compile_definitions(${COMPONENT_LIB} PRIVATE
  TGR_API_ID=${TGR_API_ID} TGR_API_HASH="${TGR_API_HASH}")
