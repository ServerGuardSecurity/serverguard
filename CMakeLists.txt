
cmake_minimum_required(VERSION 3.21)

project(Server VERSION 1.8.0 LANGUAGES CXX)

# ==================================================
# GENERAL SETTINGS
# ==================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Private repository whose GitHub Releases contain new versions, see release.ps1.
set(SERVERGUARD_RELEASES "ServerGuardSecurity/serverguard")

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

# ==================================================
# VCPKG (Windows)
# ==================================================

# Windows: libssh and OpenSSL come from vcpkg (see README).
# Linux: from the system (libssh-dev, libssl-dev) or from CMAKE_PREFIX_PATH.

set(SERVERGUARD_EXTRA_INCLUDE_DIRS)

if(WIN32)

    set(VCPKG_ROOT
        "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg"
        CACHE PATH "vcpkg clone with the installed packages (see README)"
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

    list(APPEND SERVERGUARD_EXTRA_INCLUDE_DIRS "${VCPKG_INSTALLED_DIR}/include")

endif()

# ==================================================
# QT
# ==================================================

find_package(Qt6 6.12 REQUIRED COMPONENTS
    Core
    Gui
    Widgets
    Network
    LinguistTools
)

qt_standard_project_setup()

# ==================================================
# OPENSSL
# ==================================================

if(WIN32)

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

endif()

find_package(OpenSSL 3.0 REQUIRED)

# ==================================================
# LIBSSH
# ==================================================

if(WIN32)

    set(libssh_DIR
        "${VCPKG_INSTALLED_DIR}/share/libssh"
    )

    find_package(libssh CONFIG REQUIRED)

else()

    # Not every distribution ships the CMake files of libssh; pkg-config is
    # always there with libssh-dev.
    find_package(libssh CONFIG QUIET)

    if(NOT TARGET ssh)
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(LIBSSH REQUIRED IMPORTED_TARGET GLOBAL libssh>=0.10)
        add_library(ssh ALIAS PkgConfig::LIBSSH)
    endif()

endif()

# ==================================================
# LIBVTERM (the screen of the SSH terminal, MIT licence)
# ==================================================

# Linked statically: the program needs no extra library at run time.
#   Linux:   apt install libvterm-dev (tools/build_linux.sh does it), or the
#            unpacked package in ~/.cache/serverguard-build/libvterm/root
#   Windows: vcpkg install libvterm:x64-mingw-dynamic (or an overlay port)
# SERVERGUARD_VTERM_ROOT names another folder with include/vterm.h and the library.
set(SERVERGUARD_VTERM_ROOT "" CACHE PATH "Folder with include/vterm.h and lib/libvterm.a")
set(SERVERGUARD_VTERM_HINTS ${SERVERGUARD_VTERM_ROOT} "$ENV{HOME}/.cache/serverguard-build/libvterm/root/usr")
if(WIN32)
    list(APPEND SERVERGUARD_VTERM_HINTS "${VCPKG_INSTALLED_DIR}")
endif()
find_path(VTERM_INCLUDE_DIR vterm.h HINTS ${SERVERGUARD_VTERM_HINTS} PATH_SUFFIXES include)
find_library(VTERM_LIBRARY NAMES libvterm.a vterm HINTS ${SERVERGUARD_VTERM_HINTS}
             PATH_SUFFIXES lib lib/x86_64-linux-gnu)
if(NOT VTERM_INCLUDE_DIR OR NOT VTERM_LIBRARY)
    message(FATAL_ERROR "libvterm was not found: install libvterm-dev (Linux) or the vcpkg port libvterm "
                        "(Windows), or set SERVERGUARD_VTERM_ROOT.")
endif()
add_library(vterm_static UNKNOWN IMPORTED)
set_target_properties(vterm_static PROPERTIES IMPORTED_LOCATION "${VTERM_LIBRARY}"
                      INTERFACE_INCLUDE_DIRECTORIES "${VTERM_INCLUDE_DIR}")

# ==================================================
# PLATFORM
# ==================================================

# Parts that differ by system: security keys (FIDO2) and protection of the
# keys of encrypted files, see docs/CROSS_PLATFORM_PLAN.md.
if(WIN32)
    set(SERVERGUARD_PLATFORM_SOURCES
        common/keyprotector_windows.cpp
        common/securitykeydevice.cpp
    )
    set(SERVERGUARD_PLATFORM_LIBS Crypt32)
else()
    # The keyring of the user (Secret Service). QtKeychain has to be built
    # against the same Qt as the program, see README.md.
    find_package(Qt6Keychain CONFIG REQUIRED)
    set(SERVERGUARD_PLATFORM_SOURCES
        common/keyprotector_unix.cpp
        common/securitykeydevice_unsupported.cpp
    )
    set(SERVERGUARD_PLATFORM_LIBS Qt6Keychain::Qt6Keychain)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    set(SERVERGUARD_WARNINGS -Wall -Wextra)
else()
    set(SERVERGUARD_WARNINGS)
endif()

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
    super_admin/assets/agentcontrolpanel.cpp
    super_admin/assets/agentcontrolpanel.h
    super_admin/assets/assetsview.cpp
    super_admin/assets/assetsview.h
    super_admin/assets/installagent.cpp
    super_admin/assets/installagent.h
    super_admin/assets/portsview.cpp
    super_admin/assets/portsview.h
    super_admin/assets/porttexts.cpp
    super_admin/assets/porttexts.h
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
    super_admin/access/administratorwizard.cpp
    super_admin/access/administratorwizard.h
    super_admin/access/bindingsview.cpp
    super_admin/access/bindingsview.h
    super_admin/access/customrolesview.cpp
    super_admin/access/customrolesview.h
    super_admin/window/navigationmanager.cpp
    super_admin/window/navigationmanager.h
    super_admin/access/bastionsview.cpp
    super_admin/access/bastionsview.h
    super_admin/access/accessrequestsview.cpp
    super_admin/access/accessrequestsview.h
    super_admin/access/databasesview.cpp
    super_admin/access/databasesview.h
    super_admin/access/operationsjournalview.cpp
    super_admin/access/operationsjournalview.h
    super_admin/assets/serveroperationsdialog.cpp
    super_admin/assets/serveroperationsdialog.h
    super_admin/access/sshsessionsview.cpp
    super_admin/access/sshsessionsview.h
    common/ssh/rootshell.h
    common/ssh/sshcertificate.cpp
    common/ssh/sshcertificate.h
    common/ssh/sshjump.cpp
    common/ssh/sshjump.h
    common/ssh/sshptychannel.cpp
    common/ssh/sshptychannel.h
    common/ssh/sshsessionmanager.cpp
    common/ssh/sshsessionmanager.h
    common/terminal/terminalwidget.cpp
    common/terminal/terminalwidget.h
    common/access/accesscontext.cpp
    common/access/accesscontext.h
    common/access/permissionmanager.cpp
    common/access/permissionmanager.h
    common/access/scopetree.cpp
    common/access/scopetree.h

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
    # Administrator: updates of the program, Central and agents
    # --------------------------------------------------

    super_admin/updates/programupdate.cpp
    super_admin/updates/programupdate.h
    super_admin/updates/centralaccessdialog.cpp
    super_admin/updates/centralaccessdialog.h
    super_admin/updates/updatesdialog.cpp
    super_admin/updates/updatesdialog.h

    # Settings
    super_admin/settings/emailsettingsview.cpp
    super_admin/settings/emailsettingsview.h

    # --------------------------------------------------
    # Role workspaces: incidents, policies, maintenance,
    # audit, reports, roles
    # --------------------------------------------------

    super_admin/relay/relayview.cpp
    super_admin/relay/relayview.h
    super_admin/workspace/auditview.cpp
    super_admin/workspace/auditview.h
    super_admin/workspace/incidentsview.cpp
    super_admin/workspace/incidentsview.h
    super_admin/workspace/maintenanceview.cpp
    super_admin/workspace/maintenanceview.h
    super_admin/workspace/policiesview.cpp
    super_admin/workspace/policiesview.h
    super_admin/workspace/reportsview.cpp
    super_admin/workspace/reportsview.h
    super_admin/workspace/rolesview.cpp
    super_admin/workspace/rolesview.h
    super_admin/workspace/workparts.cpp
    super_admin/workspace/workparts.h

    # --------------------------------------------------
    # Viewer
    # --------------------------------------------------

    viewer/infrastructureview.cpp
    viewer/infrastructureview.h
    viewer/responsibleview.cpp
    viewer/responsibleview.h
    viewer/eventspage.cpp
    viewer/eventspage.h
    viewer/monitoringpage.cpp
    viewer/monitoringpage.h
    viewer/viewerformat.h
    viewer/viewerpage.cpp
    viewer/viewerpage.h
    viewer/viewerpages.cpp
    viewer/viewerpages.h
    viewer/viewerwindow.cpp
    viewer/viewerwindow.h

    # --------------------------------------------------
    # Start window
    # --------------------------------------------------

    auth/backbutton.h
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
    auth/registration/sshlogin.cpp
    auth/registration/sshlogin.h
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
    common/apppaths.h
    common/authsession.cpp
    common/authsession.h
    common/centralbuild.h
    common/certificatepinning.h
    common/connectionstate.h
    common/consolewindow.cpp
    common/consolewindow.h
    common/installerpath.h
    common/aesgcm.cpp
    common/aesgcm.h
    common/keyprotector.cpp
    common/keyprotector.h
    common/masterkeyprotector.cpp
    common/masterkeyprotector.h
    common/secureconfig.cpp
    common/secureconfig.h
    common/securitykey.cpp
    common/securitykey.h
    ${SERVERGUARD_PLATFORM_SOURCES}
    common/serverdata.h
    common/sessionsview.cpp
    common/sessionsview.h
    common/sshchannel.cpp
    common/sshchannel.h
    common/sshclient.cpp
    common/sshclient.h
    common/sshaccess.cpp
    common/sshaccess.h
    common/sshidentity.cpp
    common/sshidentity.h
    common/sshkeyview.cpp
    common/sshkeyview.h
    common/sshhostkey.cpp
    common/sshhostkey.h
    common/uistrings.h
    common/workspace.cpp
    common/workspace.h

    # Colours and controls of all windows
    common/theme/theme.cpp
    common/theme/theme.h
    common/theme/theme.qrc

    # Languages, see translations/
    common/i18n/centraltexts.cpp
    common/i18n/centraltexts.h
    common/i18n/language.cpp
    common/i18n/language.h

    # Notification center
    common/notifications/notificationcenter.cpp
    common/notifications/notificationcenter.h
    common/notifications/notificationsettings.cpp
    common/notifications/notificationsettings.h
    common/notifications/notificationsview.cpp
    common/notifications/notificationsview.h
    common/notifications/notificationtexts.h

)

# ==================================================
# INCLUDE DIRECTORIES
# ==================================================

target_include_directories(Server PRIVATE

    "${CMAKE_CURRENT_SOURCE_DIR}"

    ${SERVERGUARD_EXTRA_INCLUDE_DIRS}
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
    vterm_static

    OpenSSL::SSL
    OpenSSL::Crypto

    ${SERVERGUARD_PLATFORM_LIBS}

)

# ==================================================
# COMPILER SETTINGS
# ==================================================

target_compile_definitions(Server PRIVATE
    QT_DEPRECATED_WARNINGS
    SERVERGUARD_VERSION="${PROJECT_VERSION}"
    SERVERGUARD_RELEASES="${SERVERGUARD_RELEASES}"
)

target_compile_options(Server PRIVATE ${SERVERGUARD_WARNINGS})

# Installed on Linux, the program finds the Qt libraries that
# qt_generate_deploy_app_script puts next to it (bin/../lib).
if(UNIX AND NOT APPLE)
    set_target_properties(Server PROPERTIES INSTALL_RPATH "$ORIGIN/../lib")
endif()

# ==================================================
# TESTS (off by default, see tests/operations_test.cpp)
# ==================================================

option(SERVERGUARD_TESTS "Build the tests of the windows" OFF)

if(SERVERGUARD_TESTS)

    # The same program with another main() and without a real security key.
    get_target_property(SERVERGUARD_TEST_SOURCES Server SOURCES)
    list(FILTER SERVERGUARD_TEST_SOURCES EXCLUDE REGEX "(^|/)(main|securitykeydevice|securitykeydevice_unsupported)\\.cpp$")

    qt_add_executable(operations_test tests/operations_test.cpp ${SERVERGUARD_TEST_SOURCES})
    target_include_directories(operations_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}" ${SERVERGUARD_EXTRA_INCLUDE_DIRS})
    target_link_libraries(operations_test PRIVATE
        Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network ssh vterm_static OpenSSL::SSL OpenSSL::Crypto
        ${SERVERGUARD_PLATFORM_LIBS})
    target_compile_definitions(operations_test PRIVATE SERVERGUARD_VERSION="${PROJECT_VERSION}"
        SERVERGUARD_RELEASES="${SERVERGUARD_RELEASES}" SERVERGUARD_TEST_PROTECTOR)

    # The windows of access control against the test Central (tests/access_window_test.cpp).
    qt_add_executable(access_window_test tests/access_window_test.cpp ${SERVERGUARD_TEST_SOURCES})
    target_include_directories(access_window_test PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}" ${SERVERGUARD_EXTRA_INCLUDE_DIRS})
    target_link_libraries(access_window_test PRIVATE
        Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network ssh vterm_static OpenSSL::SSL OpenSSL::Crypto
        ${SERVERGUARD_PLATFORM_LIBS})
    target_compile_definitions(access_window_test PRIVATE SERVERGUARD_VERSION="${PROJECT_VERSION}"
        SERVERGUARD_RELEASES="${SERVERGUARD_RELEASES}" SERVERGUARD_TEST_PROTECTOR)

    # Encrypted files of the tests: KeyProtector of the system, or Kind::Test
    # where the system has none yet (see keyprotector.h).
    set(SERVERGUARD_SECURECONFIG_SOURCES
        common/aesgcm.cpp common/aesgcm.h
        common/apppaths.h
        common/keyprotector.cpp common/keyprotector.h
        common/masterkeyprotector.cpp common/masterkeyprotector.h
        common/secureconfig.cpp common/secureconfig.h)
    list(FILTER SERVERGUARD_PLATFORM_SOURCES INCLUDE REGEX "keyprotector_")
    list(APPEND SERVERGUARD_SECURECONFIG_SOURCES ${SERVERGUARD_PLATFORM_SOURCES})

    # The SSH key of this computer; runs on its own (ctest, or sshidentity_test.exe).
    find_package(Qt6 6.12 REQUIRED COMPONENTS Test)
    qt_add_executable(sshidentity_test
        tests/sshidentity_test.cpp
        common/sshaccess.cpp common/sshaccess.h
        common/sshidentity.cpp common/sshidentity.h
        ${SERVERGUARD_SECURECONFIG_SOURCES})

    # Format of the encrypted files, KeyProtector, the master key of the keyring
    # (with a store in memory) and the folder of the settings.
    qt_add_executable(secureconfig_test
        tests/secureconfig_test.cpp
        ${SERVERGUARD_SECURECONFIG_SOURCES})

    enable_testing()

    # Access control of the Desktop (1.13.0): registry, roles, bindings, wizard.
    qt_add_executable(access_test
        tests/access_test.cpp
        common/access/accesscontext.cpp common/access/accesscontext.h
        super_admin/window/navigationmanager.cpp super_admin/window/navigationmanager.h
        common/access/permissionmanager.cpp common/access/permissionmanager.h
        common/access/scopetree.cpp common/access/scopetree.h
        super_admin/access/administratorwizard.cpp super_admin/access/administratorwizard.h
        super_admin/access/bindingsview.cpp super_admin/access/bindingsview.h
        super_admin/access/customrolesview.cpp super_admin/access/customrolesview.h
        super_admin/access/bastionsview.cpp super_admin/access/bastionsview.h
        super_admin/access/databasesview.cpp super_admin/access/databasesview.h
        super_admin/workspace/workparts.cpp super_admin/workspace/workparts.h
        common/workspace.cpp common/workspace.h
        common/apiclient.cpp common/apiclient.h
        common/authsession.cpp common/authsession.h
        common/i18n/centraltexts.cpp
        ${SERVERGUARD_SECURECONFIG_SOURCES})
    target_link_libraries(access_test PRIVATE Qt6::Widgets)
    target_compile_definitions(access_test PRIVATE SERVERGUARD_VERSION="${PROJECT_VERSION}")

    # The Viewer window (1.19.0): event filters and charts, without Central.
    qt_add_executable(viewer_test
        tests/viewer_test.cpp
        viewer/viewerpage.cpp viewer/viewerpage.h
        viewer/eventspage.cpp viewer/eventspage.h
        viewer/monitoringpage.cpp viewer/monitoringpage.h
        viewer/viewerformat.h
        common/apiclient.cpp common/apiclient.h
        common/authsession.cpp common/authsession.h
        common/i18n/centraltexts.cpp
        ${SERVERGUARD_SECURECONFIG_SOURCES})
    target_link_libraries(viewer_test PRIVATE Qt6::Widgets)
    target_compile_definitions(viewer_test PRIVATE SERVERGUARD_VERSION="${PROJECT_VERSION}")

    # The SSH terminal: libvterm screen and the PTY channel (stage 6).
    qt_add_executable(terminal_test
        tests/terminal_test.cpp
        common/terminal/terminalwidget.cpp common/terminal/terminalwidget.h
        common/ssh/sshptychannel.cpp common/ssh/sshptychannel.h
        common/ssh/sshjump.cpp common/ssh/sshjump.h
        common/ssh/sshcertificate.cpp common/ssh/sshcertificate.h)
    target_link_libraries(terminal_test PRIVATE Qt6::Widgets vterm_static)

    foreach(QT_TEST IN ITEMS sshidentity secureconfig access viewer terminal)
        set_target_properties(${QT_TEST}_test PROPERTIES WIN32_EXECUTABLE OFF)
        target_include_directories(${QT_TEST}_test PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}" ${SERVERGUARD_EXTRA_INCLUDE_DIRS})
        target_link_libraries(${QT_TEST}_test PRIVATE
            Qt6::Core Qt6::Gui Qt6::Network Qt6::Test ssh OpenSSL::Crypto ${SERVERGUARD_PLATFORM_LIBS})
        target_compile_definitions(${QT_TEST}_test PRIVATE SERVERGUARD_TEST_PROTECTOR)
        target_compile_options(${QT_TEST}_test PRIVATE ${SERVERGUARD_WARNINGS})
        add_test(NAME ${QT_TEST} COMMAND ${QT_TEST}_test)
        if(WIN32)
            set_tests_properties(${QT_TEST} PROPERTIES ENVIRONMENT
                "PATH=${VCPKG_BIN_DIR}\\;${Qt6_DIR}/../../../bin\\;$ENV{PATH}")
        else()
            set_tests_properties(${QT_TEST} PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
        endif()
    endforeach()

endif()

# ==================================================
# LANGUAGES
# ==================================================

# Every translations/serverguard_<code>.ts becomes a language of the program.
# New file or new texts in the code: language.cmd, see README.md.

file(GLOB SERVERGUARD_TS_FILES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/translations/serverguard_*.ts")

set(SERVERGUARD_TRANSLATED_TARGETS Server)
if(SERVERGUARD_TESTS)
    list(APPEND SERVERGUARD_TRANSLATED_TARGETS operations_test access_window_test)
endif()

qt_add_translations(
    TARGETS ${SERVERGUARD_TRANSLATED_TARGETS}
    TS_FILES ${SERVERGUARD_TS_FILES}
    RESOURCE_PREFIX "/i18n"
    NO_GENERATE_PLURALS_TS_FILE
)

# Buttons of the standard dialogs (Yes, Cancel) are translated by Qt itself.
set(SERVERGUARD_QT_TRANSLATIONS)
foreach(TS_FILE IN LISTS SERVERGUARD_TS_FILES)
    string(REGEX REPLACE "^.*serverguard_(.+)\\.ts$" "\\1" LANGUAGE_CODE "${TS_FILE}")
    string(REGEX REPLACE "_.*$" "" LANGUAGE_BASE "${LANGUAGE_CODE}")
    foreach(QT_CODE IN ITEMS "${LANGUAGE_CODE}" "${LANGUAGE_BASE}")
        set(QT_QM "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_TRANSLATIONS}/qtbase_${QT_CODE}.qm")
        if(EXISTS "${QT_QM}")
            set(QT_QM_COPY "${CMAKE_CURRENT_BINARY_DIR}/qtbase_${LANGUAGE_CODE}.qm")
            configure_file("${QT_QM}" "${QT_QM_COPY}" COPYONLY)
            list(APPEND SERVERGUARD_QT_TRANSLATIONS "${QT_QM_COPY}")
            break()
        endif()
    endforeach()
endforeach()

if(SERVERGUARD_QT_TRANSLATIONS)
    foreach(TRANSLATED_TARGET IN LISTS SERVERGUARD_TRANSLATED_TARGETS)
        qt_add_resources(${TRANSLATED_TARGET} "qt_translations"
            PREFIX "/i18n"
            BASE "${CMAKE_CURRENT_BINARY_DIR}"
            FILES ${SERVERGUARD_QT_TRANSLATIONS}
        )
    endforeach()
endif()

# ==================================================
# VCPKG RUNTIME DLLS (Windows)
# ==================================================

if(WIN32)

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

endif() # WIN32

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

    COMMENT "Copying installer files next to the program..."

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

if(WIN32)

    install(

        FILES ${SERVERGUARD_VCPKG_RUNTIME_DLLS}

        DESTINATION "${CMAKE_INSTALL_BINDIR}"

    )

endif()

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

if(WIN32)
    message(STATUS "vcpkg: ${VCPKG_INSTALLED_DIR}")
    message(STATUS "vcpkg DLL: ${VCPKG_BIN_DIR}")
    message(STATUS "vcpkg runtime DLL count: ${SERVERGUARD_VCPKG_RUNTIME_DLLS}")
endif()

message(STATUS "Executable: Server${CMAKE_EXECUTABLE_SUFFIX}")
message(STATUS "Install directory: ${CMAKE_INSTALL_BINDIR}")

message(STATUS "======================================")
message(STATUS "")
