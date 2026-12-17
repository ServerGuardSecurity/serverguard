
cmake_minimum_required(VERSION 3.21)

project(Server VERSION 1.0 LANGUAGES CXX)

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
# PROJECT DIRECTORIES
# ==================================================

set(SERVERGUARD_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

set(SERVERGUARD_AUTOUIC_DIRECTORIES
    "${SERVERGUARD_ROOT}"
    "${SERVERGUARD_ROOT}/Infrastructure"
    "${SERVERGUARD_ROOT}/registration"
    "${SERVERGUARD_ROOT}/administration"
    "${SERVERGUARD_ROOT}/login"
    "${SERVERGUARD_ROOT}/startup"
    "${SERVERGUARD_ROOT}/invitation"
    "${SERVERGUARD_ROOT}/invitationwindow"
    "${SERVERGUARD_ROOT}/viewer"
    "${SERVERGUARD_ROOT}/dashboard"
    "${SERVERGUARD_ROOT}/events"
    "${SERVERGUARD_ROOT}/console"
)

set(CMAKE_AUTOUIC_SEARCH_PATHS
    ${SERVERGUARD_AUTOUIC_DIRECTORIES}
)

# ==================================================
# UI FILE RESOLVER
# ==================================================

# Searches for a UI file in the project directories.
# Supports files in the project root and Infrastructure.

function(serverguard_resolve_ui OUTPUT_VARIABLE UI_FILENAME)

    set(FOUND_UI "")

    foreach(SEARCH_DIRECTORY IN LISTS SERVERGUARD_AUTOUIC_DIRECTORIES)

        set(CANDIDATE
            "${SEARCH_DIRECTORY}/${UI_FILENAME}"
        )

        if(EXISTS "${CANDIDATE}")
            set(FOUND_UI "${CANDIDATE}")
            break()
        endif()

    endforeach()

    if(FOUND_UI STREQUAL "")

        message(FATAL_ERROR
            "ServerGuard UI file not found: ${UI_FILENAME}\n"
            "Searched directories:\n"
            "  ${SERVERGUARD_AUTOUIC_DIRECTORIES}"
        )

    endif()

    message(STATUS "Found UI: ${FOUND_UI}")

    set(${OUTPUT_VARIABLE}
        "${FOUND_UI}"
        PARENT_SCOPE
    )

endfunction()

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
# ADDITIONAL UI FILES
# ==================================================

# These files can be located either in the project root
# or in Infrastructure (or another configured UI directory).

serverguard_resolve_ui(
    SERVERGUARD_DATA_CENTER_UI
    "DataCenterDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_MANAGED_SERVER_UI
    "ManagedServerDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_NETWORK_UI
    "NetworkDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_PICK_UI
    "PickDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_SERVER_GROUP_UI
    "ServerGroupDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_SSH_BUSY_UI
    "SshBusyDialog.ui"
)

serverguard_resolve_ui(
    SERVERGUARD_SSH_PASSWORD_UI
    "SshPasswordDialog.ui"
)

# InvitationWindow UI is stored separately.

serverguard_resolve_ui(
    SERVERGUARD_INVITATION_UI
    "invitationwindow.ui"
)

# ==================================================
# APPLICATION SOURCES
# ==================================================

qt_add_executable(Server WIN32

    main.cpp

    # --------------------------------------------------
    # Registration
    # --------------------------------------------------

    registration/registrationwindow.cpp
    registration/registrationwindow.h
    registration/registrationwindow.ui

    # --------------------------------------------------
    # Administration
    # --------------------------------------------------

    administration/administratorwindow.cpp
    administration/administratorwindow.h
    administration/administratorwindow.ui

    administration/administratormanager.cpp
    administration/administratormanager.h

    # --------------------------------------------------
    # Login
    # --------------------------------------------------

    login/loginwindow.cpp
    login/loginwindow.h
    login/loginwindow.ui

    # --------------------------------------------------
    # Startup
    # --------------------------------------------------

    startup/startwindow.cpp
    startup/startwindow.h
    startup/startwindow.ui

    # --------------------------------------------------
    # Invitation
    # --------------------------------------------------

    invitation/invitationwindow.cpp
    invitation/invitationwindow.h

    ${SERVERGUARD_INVITATION_UI}

    # --------------------------------------------------
    # Viewer
    # --------------------------------------------------

    viewer/viewerwindow.cpp
    viewer/viewerwindow.h

    # --------------------------------------------------
    # Main window
    # --------------------------------------------------

    mainwindow.cpp
    mainwindow.h
    mainwindow.ui

    # --------------------------------------------------
    # Console
    # --------------------------------------------------

    console/consolewindow.cpp
    console/consolewindow.h

    # --------------------------------------------------
    # Security
    # --------------------------------------------------

    certificatepinning.h

    # --------------------------------------------------
    # Infrastructure
    # --------------------------------------------------

    Infrastructure/InfrastructureManager.cpp
    Infrastructure/InfrastructureManager.h

    Infrastructure/installagent.cpp
    Infrastructure/installagent.h

    # --------------------------------------------------
    # Servers
    # --------------------------------------------------

    serverdetaildialog.cpp
    serverdetaildialog.h

    mainserverdialog.cpp
    mainserverdialog.h

    # --------------------------------------------------
    # Dashboard
    # --------------------------------------------------

    dashboard/servercardwidget.cpp
    dashboard/servercardwidget.h

    dashboard/servercard.cpp
    dashboard/servercard.h

    dashboard/dashboardview.cpp
    dashboard/dashboardview.h

    # --------------------------------------------------
    # Dashboard gauges
    # --------------------------------------------------

    servergaugewidgets.h

    # --------------------------------------------------
    # Overview
    # --------------------------------------------------

    overviewcontroller.cpp
    overviewcontroller.h

    # --------------------------------------------------
    # Common
    # --------------------------------------------------

    serverdata.h
    uistrings.h

    secureconfig.h
    secureconfig.cpp

    # --------------------------------------------------
    # Events and notifications
    # --------------------------------------------------

    events/eventsview.cpp
    events/eventsview.h

    notificationcenter.cpp
    notificationcenter.h

    notificationsview.h
    notificationsview.cpp

    # --------------------------------------------------
    # Change password
    # --------------------------------------------------

    changepassworddialog.cpp
    changepassworddialog.h
    changepassworddialog.ui

    # --------------------------------------------------
    # Infrastructure dialogs
    # --------------------------------------------------

    ${SERVERGUARD_DATA_CENTER_UI}
    ${SERVERGUARD_MANAGED_SERVER_UI}
    ${SERVERGUARD_NETWORK_UI}
    ${SERVERGUARD_PICK_UI}
    ${SERVERGUARD_SERVER_GROUP_UI}
    ${SERVERGUARD_SSH_BUSY_UI}
    ${SERVERGUARD_SSH_PASSWORD_UI}

)

# ==================================================
# INCLUDE DIRECTORIES
# ==================================================

target_include_directories(Server PRIVATE

    "${CMAKE_CURRENT_SOURCE_DIR}"

    "${CMAKE_CURRENT_SOURCE_DIR}/registration"
    "${CMAKE_CURRENT_SOURCE_DIR}/administration"
    "${CMAKE_CURRENT_SOURCE_DIR}/login"
    "${CMAKE_CURRENT_SOURCE_DIR}/startup"

    "${CMAKE_CURRENT_SOURCE_DIR}/invitation"
    "${CMAKE_CURRENT_SOURCE_DIR}/invitationwindow"

    "${CMAKE_CURRENT_SOURCE_DIR}/viewer"

    "${CMAKE_CURRENT_SOURCE_DIR}/Infrastructure"
    "${CMAKE_CURRENT_SOURCE_DIR}/dashboard"
    "${CMAKE_CURRENT_SOURCE_DIR}/events"
    "${CMAKE_CURRENT_SOURCE_DIR}/console"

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
)

if(MINGW)

    target_compile_options(Server PRIVATE
        -Wall
        -Wextra
    )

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

message(STATUS "AUTOUIC search directories:")

foreach(UI_DIRECTORY IN LISTS CMAKE_AUTOUIC_SEARCH_PATHS)
    message(STATUS "  ${UI_DIRECTORY}")
endforeach()

message(STATUS "vcpkg runtime DLL count: ${SERVERGUARD_VCPKG_RUNTIME_DLLS}")

message(STATUS "Executable: Server.exe")
message(STATUS "Install directory: ${CMAKE_INSTALL_BINDIR}")

message(STATUS "======================================")
message(STATUS "")
