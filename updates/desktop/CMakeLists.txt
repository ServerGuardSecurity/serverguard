# ServerGuardUpdater.exe, ServerGuardSetup.exe and ServerGuardLauncher.exe.
# They depend on nothing but Windows itself: no Qt, no DLL next to them.
#
#   vcpkg install openssl:x64-mingw-static-release miniz:x64-mingw-static-release
#   cmake -S updates/desktop -B build/updater -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
#
# Releases are built by updates/build/build_release.py desktop.updater.

cmake_minimum_required(VERSION 3.21)
project(ServerGuardUpdater LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SERVERGUARD_LIBRARIES "${CMAKE_CURRENT_SOURCE_DIR}/../../vcpkg/installed/x64-mingw-static-release" CACHE PATH "static libraries")
set(SERVERGUARD_ROOT_JSON "${CMAKE_CURRENT_SOURCE_DIR}/../../installer/sg_trust/root.json" CACHE FILEPATH "root metadata to build in")
set(SERVERGUARD_UPDATER_VERSION "0.0.0" CACHE STRING "version of the updater")
set(SERVERGUARD_BUILD_TIME "2026-01-01T00:00:00Z" CACHE STRING "time of the commit")
option(SERVERGUARD_UPDATER_TESTS "Build the test programs" OFF)

if(NOT EXISTS "${SERVERGUARD_ROOT_JSON}")
    message(FATAL_ERROR "The root metadata is missing: ${SERVERGUARD_ROOT_JSON}. It is created once, see updates/signing/KEY_CEREMONY.md.")
endif()

file(READ "${SERVERGUARD_ROOT_JSON}" SG_ROOT)
string(CONFIGURE [[// Written by CMake.
extern const char SG_ROOT_JSON[], SG_VERSION[], SG_BUILD_TIME[];
const char SG_ROOT_JSON[] = R"sgroot(@SG_ROOT@)sgroot";
const char SG_VERSION[] = "@SERVERGUARD_UPDATER_VERSION@";
const char SG_BUILD_TIME[] = "@SERVERGUARD_BUILD_TIME@";
]] SG_BUILTIN @ONLY)
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/builtin.cpp" CONTENT "${SG_BUILTIN}" @ONLY)

string(REGEX MATCH "^([0-9]+)\\.([0-9]+)\\.([0-9]+)" SG_NUMBERS "${SERVERGUARD_UPDATER_VERSION}")
configure_file(resources.rc.in resources.rc @ONLY)

add_library(sgcore STATIC core.cpp platform.cpp)
target_include_directories(sgcore PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" PRIVATE "${SERVERGUARD_LIBRARIES}/include" "${SERVERGUARD_LIBRARIES}/include/miniz")
target_compile_definitions(sgcore PUBLIC UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A000006)
target_compile_options(sgcore PUBLIC -Wall -Wextra)
target_link_libraries(sgcore PUBLIC "${SERVERGUARD_LIBRARIES}/lib/libminiz.a" "${SERVERGUARD_LIBRARIES}/lib/libcrypto.a"
    winhttp ole32 shell32 advapi32 ws2_32 crypt32 bcrypt user32)

# High-entropy addresses, no executable data, everything linked in.
set(SG_LINK -static -municode -Wl,--dynamicbase,--high-entropy-va,--nxcompat)

add_executable(ServerGuardUpdater WIN32 updater.cpp "${CMAKE_CURRENT_BINARY_DIR}/builtin.cpp" "${CMAKE_CURRENT_BINARY_DIR}/resources.rc")
target_link_libraries(ServerGuardUpdater PRIVATE sgcore comctl32 uuid)
target_link_options(ServerGuardUpdater PRIVATE ${SG_LINK})

add_executable(ServerGuardLauncher WIN32 launcher.cpp "${CMAKE_CURRENT_BINARY_DIR}/resources.rc")
target_compile_definitions(ServerGuardLauncher PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00)
target_link_options(ServerGuardLauncher PRIVATE ${SG_LINK})

install(TARGETS ServerGuardUpdater ServerGuardLauncher RUNTIME DESTINATION .)
install(PROGRAMS "$<TARGET_FILE:ServerGuardUpdater>" DESTINATION . RENAME ServerGuardSetup.exe)

if(SERVERGUARD_UPDATER_TESTS)
    add_executable(tool tool.cpp)
    target_link_libraries(tool PRIVATE sgcore)
    target_link_options(tool PRIVATE -static -municode)

    # The same program, but with a chosen directory, server and time, and without administrator rights.
    add_executable(updater_test WIN32 updater.cpp "${CMAKE_CURRENT_BINARY_DIR}/builtin.cpp" "${CMAKE_CURRENT_BINARY_DIR}/resources.rc")
    target_compile_definitions(updater_test PRIVATE SG_TESTING)
    target_link_libraries(updater_test PRIVATE sgcore comctl32 uuid)
    target_link_options(updater_test PRIVATE ${SG_LINK})

    # Stands for Server.exe in the tests.
    add_executable(fake_desktop WIN32 ../tests/fake_desktop.cpp)
    target_compile_definitions(fake_desktop PRIVATE UNICODE _UNICODE)
    target_link_options(fake_desktop PRIVATE -static -municode)
endif()
