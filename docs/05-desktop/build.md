# Сборка Desktop

Сборка, комплект для администраторов и пресеты CMake. Зависимости и выпуск версий — в конце.

## Windows

Нужны Qt 6.12 (MinGW 64-bit), CMake 3.21+ и vcpkg.

`CMakeLists.txt` ожидает vcpkg в `D:/Server/vcpkg`. Если проект лежит в другом месте, измените там `VCPKG_ROOT`.

```powershell
git clone https://github.com/microsoft/vcpkg.git D:/Server/vcpkg
D:/Server/vcpkg/bootstrap-vcpkg.bat
D:/Server/vcpkg/vcpkg.exe install libssh openssl --triplet x64-mingw-dynamic
```

Затем откройте `CMakeLists.txt` в Qt Creator и соберите проект с комплектом MinGW.

## Комплект для администраторов

```powershell
cmake --build <папка сборки Release>
cmake --install <папка сборки Release> --prefix <папка комплекта>
```

Администраторам передаётся вся папка комплекта: рядом с `Server.exe` должна лежать `installer/`.

## Сборка через пресеты

```powershell
cmake --preset windows-mingw          # build/windows-mingw, с тестами
cmake --build --preset windows-mingw
ctest --preset windows-mingw          # secureconfig_test, sshidentity_test
```

## Linux (предварительно)

Нужны Qt 6.12 `gcc_64` (онлайн-установщик Qt или `aqtinstall` в `~/Qt/6.12.0/gcc_64`: в Ubuntu 24.04 есть только Qt 6.4), CMake 3.21+, Ninja и пакеты `libssh-dev libssl-dev pkg-config libsecret-1-dev`.

Проще всего — `tools/build_linux.sh` (Ubuntu 24.04, Debian 12+): ставит пакеты через apt (спросит пароль sudo), Qt 6.12 через `aqtinstall` в `~/Qt`, собирает QtKeychain, программу и тесты и складывает всё в `dist/ServerGuard-linux-x64/` и `dist/ServerGuard-linux-x64.tar.gz`. Запуск: `dist/ServerGuard-linux-x64/bin/Server`. Ниже — то же вручную.

QtKeychain (связка ключей пользователя) нужно собрать с тем же Qt, пакет `qtkeychain-qt6-dev` из Ubuntu собран с Qt 6.4 и не подходит:

```sh
git clone --branch 0.15.0 --depth 1 https://github.com/frankosterfeld/qtkeychain.git
cmake -S qtkeychain -B qtkeychain/build -G Ninja -DBUILD_WITH_QT6=ON -DBUILD_TRANSLATIONS=OFF \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=$HOME/Qt/6.12.0/gcc_64 -DCMAKE_INSTALL_PREFIX=$HOME/Qt/6.12.0/gcc_64
cmake --build qtkeychain/build && cmake --install qtkeychain/build
```

Затем:

```sh
cmake --preset linux-gcc
cmake --build --preset linux-gcc
ctest --preset linux-gcc
```

Настройки хранятся в `~/.config/ServerGuard/Central` (каталог 0700, файлы 0600). Ключ каждого зашифрованного файла защищён мастер-ключом из связки ключей пользователя (Secret Service: GNOME Keyring или KWallet, запись `ServerGuard` / `config-master-key-v1`); мастер-ключ создаётся при первом сохранении. Без связки ключей (сеанс SSH, нет графического окружения) настройки не сохраняются: программа сообщает, что связка недоступна. Удалив запись из связки, вы теряете доступ ко всем зашифрованным файлам программы.

Пока не работают (план — `docs/CROSS_PLATFORM_PLAN.md`): ключи безопасности FIDO2 и самообновление.

## Зависимости

| Библиотека | Зачем |
|---|---|
| Qt 6.12: Core, Gui, Widgets, Network (Test — тесты) | Интерфейс, HTTPS |
| OpenSSL ≥ 3.0 | AES-256-GCM, хеши |
| libssh ≥ 0.10 | SSH, SFTP |
| QtKeychain (Linux) | Secret Service |
| Windows: `crypt32` (DPAPI), `webauthn` | Защита ключей, FIDO2 |

Выпуск новой версии — [10-development/release.md](../10-development/release.md).
