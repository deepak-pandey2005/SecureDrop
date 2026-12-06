add_executable(securedrop-cli
    main.cpp
)
target_link_libraries(securedrop-cli PRIVATE securedrop_core)
securedrop_configure_target(securedrop-cli)
