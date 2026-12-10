set(CMAKE_AUTOMOC ON)

qt_add_executable(securedrop-gui
    main.cpp
    controller.hpp
    controller.cpp
)

qt_add_qml_module(securedrop-gui
    URI SecureDropGui
    VERSION 1.0
    QML_FILES
        qml/Main.qml
)

target_link_libraries(securedrop-gui
    PRIVATE
        securedrop_core
        Qt6::Quick
        Qt6::QuickControls2
)

securedrop_configure_target(securedrop-gui)

if(ANDROID)
    set_target_properties(securedrop-gui PROPERTIES
        QT_ANDROID_PACKAGE_NAME "com.securedrop.app"
    )
endif()
