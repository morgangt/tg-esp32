function(tgr_test name)
  add_executable(${name} ${name}.cpp ${ARGN})
  target_link_libraries(${name} PRIVATE tgreader_internal tgreader_port_linux)
  target_compile_options(${name} PRIVATE -Wall -Wextra -Wno-unused-parameter)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

tgr_test(test_crypto)
tgr_test(test_storage)
