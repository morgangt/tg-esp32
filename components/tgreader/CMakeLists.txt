set(TGR_CORE_SRCS
  src/core/bytes.cpp
  src/core/memory.cpp
  src/core/errors.cpp
  src/mtproto/builtin.cpp
  src/mtproto/transport.cpp
  src/mtproto/session.cpp
  src/mtproto/inflate.cpp
  src/mtproto/handshake.cpp
  src/api/requests.cpp
  src/storage/session_store.cpp
  src/auth/srp.cpp
  src/client/net.cpp
  src/client/client_impl.cpp
  src/client/client_read.cpp
  src/read/peer_cache.cpp
  src/read/text.cpp
  src/read/model.cpp
  src/crypto/crypto.cpp
  src/tl/decoder.cpp
  src/tl/gen/tl_gen.cpp
)

if(ESP_PLATFORM)
  idf_component_register(
    SRCS ${TGR_CORE_SRCS} port/esp32/esp32_port.cpp
    INCLUDE_DIRS include port/esp32/include
    PRIV_INCLUDE_DIRS src
    REQUIRES mbedtls
    PRIV_REQUIRES nvs_flash esp_timer esp_hw_support heap lwip freertos zlib)
  target_compile_options(${COMPONENT_LIB} PRIVATE -fno-exceptions -Wall -Wextra)
else()
  add_library(tgreader STATIC ${TGR_CORE_SRCS})
  target_include_directories(tgreader PUBLIC include PRIVATE src)
  target_link_libraries(tgreader PRIVATE mbedcrypto ZLIB::ZLIB Threads::Threads)
  target_compile_options(tgreader PRIVATE -Wall -Wextra -Wno-unused-parameter)
  target_compile_definitions(tgreader PRIVATE TGR_TL_NAMES=1)

  # Internal headers for white-box tests.
  add_library(tgreader_internal INTERFACE)
  target_include_directories(tgreader_internal INTERFACE src)
  target_link_libraries(tgreader_internal INTERFACE tgreader mbedcrypto ZLIB::ZLIB)

  add_library(tgreader_port_linux STATIC port/linux/linux_port.cpp)
  target_include_directories(tgreader_port_linux PUBLIC include port/linux/include)
  target_link_libraries(tgreader_port_linux PUBLIC tgreader Threads::Threads)
  target_compile_options(tgreader_port_linux PRIVATE -Wall -Wextra)
endif()
