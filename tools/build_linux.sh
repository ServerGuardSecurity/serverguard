#!/usr/bin/env bash
# Builds the desktop client (Server) on Ubuntu 24.04 / Debian 12+ and packs it.
#
#   tools/build_linux.sh            all steps, asks for sudo once for apt
#   tools/build_linux.sh --no-apt   packages already there (or no sudo)
#   tools/build_linux.sh --no-tests
#
# Steps:
#   1. apt packages for building and for running the Qt windows (xcb)
#   2. Qt 6.12 gcc_64 in ~/Qt through aqtinstall (Ubuntu has only Qt 6.4)
#   3. QtKeychain, built against that Qt and installed into it
#   4. cmake --preset linux-gcc, build, ctest
#   5. dist/ServerGuard-linux-x64/ and dist/ServerGuard-linux-x64.tar.gz
#
# Variables: QT_VERSION (6.12.0), QT_ROOT (~/Qt), QTKEYCHAIN_VERSION (0.15.0).

set -euo pipefail

QT_VERSION="${QT_VERSION:-6.12.0}"
QT_ROOT="${QT_ROOT:-$HOME/Qt}"
QT_DIR="$QT_ROOT/$QT_VERSION/gcc_64"
QTKEYCHAIN_VERSION="${QTKEYCHAIN_VERSION:-0.15.0}"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/serverguard-build"

APT=1
TESTS=1
for arg in "$@"; do
    case "$arg" in
        --no-apt) APT=0 ;;
        --no-tests) TESTS=0 ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done

SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SOURCE"

step() { printf '\n==== %s ====\n' "$*"; }

# --------------------------------------------------------------------------
step "1. Packages"
PACKAGES=(
    build-essential cmake ninja-build pkg-config git python3-venv
    libssl-dev libssh-dev libsecret-1-dev libvterm-dev
    libgl-dev libegl-dev libxkbcommon-dev libfontconfig1-dev
    # what the Qt windows need at run time (platform plugin xcb)
    libxkbcommon-x11-0 libxcb-cursor0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1
    libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-util1 libxcb-xinerama0 libxcb-xkb1 libegl1
)
if [ "$APT" = 1 ]; then
    sudo apt-get update
    sudo apt-get install -y --no-install-recommends "${PACKAGES[@]}"
else
    missing=()
    for p in "${PACKAGES[@]}"; do dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p"); done
    if [ "${#missing[@]}" -gt 0 ]; then
        echo "Not installed (apt skipped): ${missing[*]}"
    fi
fi

# --------------------------------------------------------------------------
step "2. Qt $QT_VERSION in $QT_DIR"
if [ ! -f "$QT_DIR/lib/cmake/Qt6/Qt6Config.cmake" ]; then
    python3 -m venv "$CACHE/aqt"
    "$CACHE/aqt/bin/pip" install --quiet --upgrade aqtinstall
    arch="$("$CACHE/aqt/bin/aqt" list-qt linux desktop --arch "$QT_VERSION" | tr ' ' '\n' | grep -E '^(linux_)?gcc_64$' | head -1)"
    if [ -z "$arch" ]; then
        echo "aqtinstall does not offer Qt $QT_VERSION gcc_64 for Linux." >&2
        exit 1
    fi
    "$CACHE/aqt/bin/aqt" install-qt linux desktop "$QT_VERSION" "$arch" --outputdir "$QT_ROOT"
else
    echo "already there"
fi

# --------------------------------------------------------------------------
step "3. QtKeychain $QTKEYCHAIN_VERSION"
if ! ls "$QT_DIR"/lib*/cmake/Qt6Keychain/Qt6KeychainConfig.cmake >/dev/null 2>&1; then
    rm -rf "$CACHE/qtkeychain"
    git clone --quiet --branch "$QTKEYCHAIN_VERSION" --depth 1 \
        https://github.com/frankosterfeld/qtkeychain.git "$CACHE/qtkeychain"
    cmake -S "$CACHE/qtkeychain" -B "$CACHE/qtkeychain/build" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_WITH_QT6=ON \
        -DBUILD_TRANSLATIONS=OFF \
        -DBUILD_TEST_APPLICATION=OFF \
        ${QTKEYCHAIN_OPTIONS:-} \
        -DCMAKE_PREFIX_PATH="$QT_DIR" \
        -DCMAKE_INSTALL_PREFIX="$QT_DIR" \
        -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_RPATH='$ORIGIN'
    cmake --build "$CACHE/qtkeychain/build"
    cmake --install "$CACHE/qtkeychain/build"
else
    echo "already there"
fi

# --------------------------------------------------------------------------
step "4. ServerGuard"
cmake --preset linux-gcc -DCMAKE_PREFIX_PATH="$QT_DIR${EXTRA_PREFIX_PATH:+;$EXTRA_PREFIX_PATH}"
cmake --build --preset linux-gcc
if [ "$TESTS" = 1 ]; then
    ctest --preset linux-gcc
fi

# --------------------------------------------------------------------------
step "5. Package"
DIST="$SOURCE/dist/ServerGuard-linux-x64"
rm -rf "$DIST"
cmake --install build/linux-gcc --prefix "$DIST"
tar -C "$SOURCE/dist" -czf "$SOURCE/dist/ServerGuard-linux-x64.tar.gz" ServerGuard-linux-x64

cat <<EOF

Done.
  Program:  $DIST/bin/Server
  Archive:  $SOURCE/dist/ServerGuard-linux-x64.tar.gz

Run it in the desktop session of the user (the keyring of the user,
GNOME Keyring or KWallet, has to be there to save the settings):
  $DIST/bin/Server
EOF
