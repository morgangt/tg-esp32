# Launcher core: signed image format, launch logic, boot guard (spec 2.5-2.6).
# No dependency on the tgreader library.
if(ESP_PLATFORM)
  idf_component_register(SRCS src/image.cpp src/launch.cpp src/ota_select.cpp src/esp_glue.cpp
                         INCLUDE_DIRS include
                         REQUIRES mbedtls app_update nvs_flash spi_flash esp_partition esp_rom)
else()
  add_library(tglaunch STATIC src/image.cpp src/launch.cpp src/ota_select.cpp)
  target_include_directories(tglaunch PUBLIC include)
  target_link_libraries(tglaunch PUBLIC mbedcrypto)
  target_compile_features(tglaunch PUBLIC cxx_std_17)
  target_compile_options(tglaunch PRIVATE -Wall -Wextra)
endif()
