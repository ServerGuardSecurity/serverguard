
cmake_minimum_required(VERSION 3.21)

project(Server VERSION 1.3.0 LANGUAGES CXX RC)

# ==================================================
# GENERAL SETTINGS
# ==================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# ==================================================
# VCPKG
# ==================================================

set(VCPKG_ROOT
    "D:/Server/vcpkg"
)

set(VCPKG_INSTALLED_DIR
    "${VCPKG_ROOT}/installed/x64-mingw-dynamic"
)

if(NOT IS_DIRECTORY "${VCPKG_INSTALLED_DIR}")

    message(FATAL_ERROR
        "vcpkg directory not found: ${VCPKG_INSTALLED_DIR}"
    )

endif()

set(VCPKG_BIN_DIR
    "${VCPKG_INSTALLED_DIR}/bin"
)

if(NOT IS_DIRECTORY "${VCPKG_BIN_DIR}")

    message(FATAL_ERROR
        "vcpkg bin directory not found: ${VCPKG_BIN_DIR}"
    )

endif()

# ==================================================
# QT
# ==================================================

find_package(Qt6 6.12 REQUIRED COMPONENTS
    Core
    Gui
    Widgets
    Network
)

qt_standard_project_setup()

# ==================================================
# OPENSSL
# ==================================================

set(OPENSSL_ROOT_DIR
    "${VCPKG_INSTALLED_DIR}"
)

set(OPENSSL_INCLUDE_DIR
    "${VCPKG_INSTALLED_DIR}/include"
)

set(OPENSSL_CRYPTO_LIBRARY
    "${VCPKG_INSTALLED_DIR}/lib/libcrypto.dll.a"
)

set(OPENSSL_SSL_LIBRARY
    "${VCPKG_INSTALLED_DIR}/lib/libssl.dll.a"
)

find_package(OpenSSL REQUIRED)

# ==================================================
# LIBSSH
# ==================================================

set(libssh_DIR
    "${VCPKG_INSTALLED_DIR}/share/libssh"
)

find_package(libssh CONFIG REQUIRED)

# ==================================================
# APPLICATION SOURCES
# ==================================================

qt_add_executable(Server WIN32

    main.cpp

    # --------------------------------------------------
    # Administrator: main window
    # --------------------------------------------------

    super_admin/window/mainwindow.cpp
    super_admin/window/mainwindow.h
    super_admin/window/mainwindow.ui
    super_admin/window/overviewcontroller.cpp
    super_admin/window/overviewcontroller.h

    # --------------------------------------------------
    # Administrator: Overview page
    # --------------------------------------------------

    super_admin/overview/dashboardview.cpp
    super_admin/overview/dashboardview.h
    super_admin/overview/mainserverdialog.cpp
    super_admin/overview/mainserverdialog.h
    super_admin/overview/servercard.cpp
    super_admin/overview/servercard.h
    super_admin/overview/servercardwidget.cpp
    super_admin/overview/servercardwidget.h
    super_admin/overview/servergaugewidgets.h

    # --------------------------------------------------
    # Administrator: Events page
    # --------------------------------------------------

    super_admin/events/eventsview.cpp
    super_admin/events/eventsview.h

    # --------------------------------------------------
    # Administrator: Assets page (servers, networks, agent)
    # --------------------------------------------------

    super_admin/assets/DataCenterDialog.ui
    super_admin/assets/InfrastructureManager.cpp
    super_admin/assets/InfrastructureManager.h
    super_admin/assets/ManagedServerDialog.ui
    super_admin/assets/NetworkDialog.ui
    super_admin/assets/PickDialog.ui
    super_admin/assets/ServerGroupDialog.ui
    super_admin/assets/SshBusyDialog.ui
    super_admin/assets/SshPasswordDialog.ui
    super_admin/assets/agentcontrolpanel.cpp
    super_admin/assets/agentcontrolpanel.h
    super_admin/assets/assetsview.cpp
    super_admin/assets/assetsview.h
    super_admin/assets/installagent.cpp
    super_admin/assets/installagent.h
    super_admin/assets/serverdetaildialog.cpp
    super_admin/assets/serverdetaildialog.h

    # --------------------------------------------------
    # Administrator: Map page
    # --------------------------------------------------

    super_admin/map/connectionmapview.cpp
    super_admin/map/connectionmapview.h
    super_admin/map/mapcanvas.h

    # --------------------------------------------------
    # Administrator: Access page
    # --------------------------------------------------

    super_admin/access/administratormanager.cpp
    super_admin/access/administratormanager.h
    super_admin/access/administratorsview.cpp
    super_admin/access/administratorsview.h

    # --------------------------------------------------
    # Administrator: Operations page (protected operations, security keys)
    # --------------------------------------------------

    super_admin/operations/operationsview.cpp
    super_admin/operations/operationsview.h
    super_admin/operations/operationtexts.h
    super_admin/operations/protectedoperationdialog.cpp
    super_admin/operations/protectedoperationdialog.h
    super_admin/operations/securitykeysview.cpp
    super_admin/operations/securitykeysview.h

    # --------------------------------------------------
    # Administrator: Updates page
    # --------------------------------------------------

    super_admin/updates/updatesview.cpp
    super_admin/updates/updatesview.h
    super_admin/updates/updatetexts.h

    # --------------------------------------------------
    # Viewer
    # --------------------------------------------------

    viewer/viewerwindow.cpp
    viewer/viewerwindow.h

    # --------------------------------------------------
    # Start window
    # --------------------------------------------------

    auth/startup/startwindow.cpp
    auth/startup/startwindow.h
    auth/startup/startwindow.ui

    # --------------------------------------------------
    # Login
    # --------------------------------------------------

    auth/login/loginwindow.cpp
    auth/login/loginwindow.h
    auth/login/loginwindow.ui

    # --------------------------------------------------
    # First registration
    # --------------------------------------------------

    auth/registration/administratorwindow.cpp
    auth/registration/administratorwindow.h
    auth/registration/administratorwindow.ui
    auth/registration/registrationwindow.cpp
    auth/registration/registrationwindow.h
    auth/registration/registrationwindow.ui

    # --------------------------------------------------
    # Invitation and password change
    # --------------------------------------------------

    auth/invitation/changepassworddialog.cpp
    auth/invitation/changepassworddialog.h
    auth/invitation/changepassworddialog.ui
    auth/invitation/invitationwindow.cpp
    auth/invitation/invitationwindow.h
    auth/invitation/invitationwindow.ui

    # --------------------------------------------------
    # Shared by all windows
    # --------------------------------------------------

    common/apiclient.cpp
    common/apiclient.h
    common/authsession.cpp
    common/authsession.h
    common/certificatepinning.h
    common/connectionstate.h
    common/consolewindow.cpp
    common/consolewindow.h
    common/installerpath.h
    common/secureconfig.cpp
    common/secureconfig.h
    common/securitykey.cpp
    common/securitykey.h
    common/securitykeydevice.cpp
    common/serverdata.h
    common/sessionsview.cpp
    common/sessionsview.h
    common/sshhostkey.cpp
    common/sshhostkey.h
    common/uistrings.h

    # Updates of this program
    common/updates/desktopupdater.cpp
    common/updates/desktopupdater.h
    common/updates/updatelink.cpp
    common/updates/updatelink.h

    # Notification center
    common/notifications/notificationcenter.cpp
    common/notifications/notificationcenter.h
    common/notifications/notificationsettings.cpp
    common/notifications/notificationsettings.h
    common/notifications/notificationsview.cpp
    common/notifications/notificationsview.h
    common/notifications/notificationtexts.h

)

# Version in the properties of Server.exe. Not for the tests, which take over the other sources.
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/server.rc.in" "${CMAKE_CURRENT_BINARY_DIR}/server.rc" @ONLY)
target_sources(Server PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/server.rc")

# ==================================================
# INCLUDE DIRECTORIES
# ==================================================

target_include_directories(Server PRIVATE

    "${CMAKE_CURRENT_SOURCE_DIR}"

    "${VCPKG_INSTALLED_DIR}/include"
)

# ==================================================
# LINK LIBRARIES
# ==================================================

target_link_libraries(Server PRIVATE

    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Network

    ssh

    OpenSSL::SSL
    OpenSSL::Crypto

    Crypt32

)

# ==================================================
# COMPILER SETTINGS
# ==================================================

target_compile_definitions(Server PRIVATE
    QT_DEPRECATED_WARNINGS
    SERVERGUARD_VERSION="${PROJECT_VERSION}"
)

if(MINGW)

    target_compile_options(Server PRIVATE
        -Wall
        -Wextra
    )

endif()

# ==================================================
# TESTS (off by default, see tests/operations_test.cpp)
# ==================================================

option(SERVERGUARD_TESTS "Build the tests of the windows" OFF)

if(SERVERGUARD_TESTS)

    # The same program with another main() and without a real security key.
    get_target_property(SERVERGUARD_TEST_SOURCES Server SOURCES)
    list(FILTER SERVERGUARD_TEST_SOURCES EXCLUDE REGEX "(^|/)(main|securitykeydevice)\\.cpp$|\\.rc$")

    qt_add_executable(operations_test tests/operations_test.cpp ${SERVERGUARD_TEST_SOURCES})
    target_include_directories(operations_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}" "${VCPKG_INSTALLED_DIR}/include")
    target_link_libraries(operations_test PRIVATE
        Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network ssh OpenSSL::SSL OpenSSL::Crypto Crypt32)
    target_compile_definitions(operations_test PRIVATE SERVERGUARD_VERSION="${PROJECT_VERSION}")

endif()

# ==================================================
# VCPKG RUNTIME DLLS
# ==================================================

file(GLOB SERVERGUARD_VCPKG_RUNTIME_DLLS
    CONFIGURE_DEPENDS
    "${VCPKG_BIN_DIR}/*.dll"
)

if(NOT SERVERGUARD_VCPKG_RUNTIME_DLLS)

    message(FATAL_ERROR
        "No vcpkg runtime DLLs found in: ${VCPKG_BIN_DIR}"
    )

endif()

# Required libraries must exist.

set(SERVERGUARD_REQUIRED_DLLS

    "${VCPKG_BIN_DIR}/libssh.dll"
    "${VCPKG_BIN_DIR}/libcrypto-3-x64.dll"
    "${VCPKG_BIN_DIR}/libssl-3-x64.dll"
    "${VCPKG_BIN_DIR}/legacy.dll"

)

foreach(DLL_FILE IN LISTS SERVERGUARD_REQUIRED_DLLS)

    if(NOT EXISTS "${DLL_FILE}")

        message(FATAL_ERROR
            "Required runtime DLL is missing: ${DLL_FILE}"
        )

    endif()

endforeach()

# ==================================================
# MINGW RUNTIME DLLS
# ==================================================

if(MINGW)

    get_filename_component(
        MINGW_BIN_DIR
        "${CMAKE_CXX_COMPILER}"
        DIRECTORY
    )

    set(SERVERGUARD_MINGW_RUNTIME_DLLS

        "${MINGW_BIN_DIR}/libgcc_s_seh-1.dll"
        "${MINGW_BIN_DIR}/libstdc++-6.dll"
        "${MINGW_BIN_DIR}/libwinpthread-1.dll"

    )

    foreach(DLL_FILE IN LISTS SERVERGUARD_MINGW_RUNTIME_DLLS)

        if(NOT EXISTS "${DLL_FILE}")

            message(FATAL_ERROR
                "MinGW runtime DLL not found: ${DLL_FILE}"
            )

        endif()

    endforeach()

endif()

# ==================================================
# POST BUILD DLL DEPLOYMENT
# ==================================================

add_custom_command(TARGET Server POST_BUILD

    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${SERVERGUARD_VCPKG_RUNTIME_DLLS}
        "$<TARGET_FILE_DIR:Server>"

    COMMENT "Copying vcpkg runtime DLLs next to Server.exe..."

    VERBATIM

)

if(MINGW)

    add_custom_command(TARGET Server POST_BUILD

        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            ${SERVERGUARD_MINGW_RUNTIME_DLLS}
            "$<TARGET_FILE_DIR:Server>"

        COMMENT "Copying MinGW runtime DLLs next to Server.exe..."

        VERBATIM

    )

endif()

# ==================================================
# INSTALLER SOURCE DIRECTORY
# ==================================================

set(SERVERGUARD_INSTALLER_SOURCE
    "${CMAKE_CURRENT_SOURCE_DIR}/installer"
)

if(NOT IS_DIRECTORY "${SERVERGUARD_INSTALLER_SOURCE}")

    message(FATAL_ERROR
        "Installer directory not found: ${SERVERGUARD_INSTALLER_SOURCE}"
    )

endif()

# The program takes these files from the directory next to it. Copied on every
# build: an outdated copy would install an outdated Central or agent.

add_custom_target(installer_files ALL

    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${SERVERGUARD_INSTALLER_SOURCE}"
        "$<TARGET_FILE_DIR:Server>/installer"

    COMMENT "Copying installer files next to Server.exe..."

    VERBATIM

)

# ==================================================
# INSTALLATION
# ==================================================

include(GNUInstallDirs)

install(TARGETS Server

    BUNDLE DESTINATION .
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"

)

# ==================================================
# INSTALLER FILES
# ==================================================

install(DIRECTORY

    "${SERVERGUARD_INSTALLER_SOURCE}/"

    DESTINATION "${CMAKE_INSTALL_BINDIR}/installer"

    PATTERN ".venv" EXCLUDE
    PATTERN "venv" EXCLUDE
    PATTERN "__pycache__" EXCLUDE
    PATTERN "tests" EXCLUDE
    PATTERN ".git" EXCLUDE
    PATTERN "build" EXCLUDE
    PATTERN "dist" EXCLUDE

)

# ==================================================
# INSTALL VCPKG DLLS
# ==================================================

install(

    FILES ${SERVERGUARD_VCPKG_RUNTIME_DLLS}

    DESTINATION "${CMAKE_INSTALL_BINDIR}"

)

# ==================================================
# QT DEPLOYMENT
# ==================================================

qt_generate_deploy_app_script(

    TARGET Server

    OUTPUT_SCRIPT deploy_script

    NO_TRANSLATIONS
    NO_UNSUPPORTED_PLATFORM_ERROR

)

install(SCRIPT "${deploy_script}")

# ==================================================
# INSTALL MINGW RUNTIME
# ==================================================

if(MINGW)

    install(

        FILES ${SERVERGUARD_MINGW_RUNTIME_DLLS}

        DESTINATION "${CMAKE_INSTALL_BINDIR}"

    )

endif()

# ==================================================
# BUILD INFORMATION
# ==================================================

message(STATUS "")
message(STATUS "======================================")
message(STATUS " SERVERGUARD BUILD CONFIGURATION")
message(STATUS "======================================")

message(STATUS "Project: ${PROJECT_NAME}")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "C++: ${CMAKE_CXX_STANDARD}")
message(STATUS "Qt: ${Qt6_VERSION}")

message(STATUS "vcpkg: ${VCPKG_INSTALLED_DIR}")
message(STATUS "vcpkg DLL: ${VCPKG_BIN_DIR}")

message(STATUS "vcpkg runtime DLL count: ${SERVERGUARD_VCPKG_RUNTIME_DLLS}")

message(STATUS "Executable: Server.exe")
message(STATUS "Install directory: ${CMAKE_INSTALL_BINDIR}")

message(STATUS "======================================")
message(STATUS "")
