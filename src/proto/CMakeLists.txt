add_library(securedrop_proto STATIC
    proto.cpp
)
target_include_directories(securedrop_proto PUBLIC "${CMAKE_SOURCE_DIR}/include")
securedrop_configure_target(securedrop_proto)
