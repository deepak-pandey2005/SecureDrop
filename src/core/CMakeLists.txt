add_library(securedrop_core SHARED
    crypto.cpp
    discovery.cpp
    transport.cpp
    transfer.cpp
    client.cpp
    ffi.cpp
)
if(JNI_FOUND)
    target_sources(securedrop_core PRIVATE jni.cpp)
    target_include_directories(securedrop_core PRIVATE ${JNI_INCLUDE_DIRS})
endif()
target_include_directories(securedrop_core PUBLIC "${CMAKE_SOURCE_DIR}/include")
target_link_libraries(securedrop_core
    PUBLIC
        securedrop_proto
        asio_headers
    PRIVATE
        PkgConfig::SODIUM
        PkgConfig::OPENSSL
        PkgConfig::NGTCP2
)
securedrop_configure_target(securedrop_core)
