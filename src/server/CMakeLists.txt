add_library(securedrop_server_lib STATIC
    storage.cpp
    server.cpp
)
target_include_directories(securedrop_server_lib PUBLIC "${CMAKE_SOURCE_DIR}/include")
target_link_libraries(securedrop_server_lib
    PUBLIC
        securedrop_core
        PkgConfig::SQLITE3
    PRIVATE
        PkgConfig::SODIUM
)
securedrop_configure_target(securedrop_server_lib)

add_executable(securedrop-server
    main.cpp
)
target_link_libraries(securedrop-server PRIVATE securedrop_server_lib)
securedrop_configure_target(securedrop-server)
