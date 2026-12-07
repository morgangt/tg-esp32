# Fuzz targets (spec F1). With clang they link libFuzzer; with other compilers
# they link a standalone replay/mutation driver (run under TGR_SANITIZE).
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(TGR_FUZZ_LIBFUZZER ON)
else()
  set(TGR_FUZZ_LIBFUZZER OFF)
endif()

function(tgr_fuzz name)
  if(TGR_FUZZ_LIBFUZZER)
    add_executable(${name} ${name}.cpp)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
  else()
    add_executable(${name} ${name}.cpp driver.cpp)
  endif()
  target_link_libraries(${name} PRIVATE tgreader_internal)
  if(TGR_TESTS AND NOT TGR_FUZZ_LIBFUZZER)
    add_test(NAME ${name} COMMAND ${name} -runs=20000 ${CMAKE_CURRENT_SOURCE_DIR}/corpus/${ARGV1})
  endif()
endfunction()

tgr_fuzz(fuzz_tl tl)
tgr_fuzz(fuzz_inflate inflate)
tgr_fuzz(fuzz_entities entities)
