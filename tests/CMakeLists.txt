add_executable(securedrop_tests
    test_proto.cpp
    test_crypto.cpp
    test_transfer.cpp
    test_server.cpp
    test_ffi.cpp
)
target_link_libraries(securedrop_tests
    PRIVATE
        securedrop_core
        securedrop_server_lib
        doctest::doctest_with_main
)
securedrop_configure_target(securedrop_tests)

add_test(NAME securedrop_unit_and_integration COMMAND securedrop_tests)
