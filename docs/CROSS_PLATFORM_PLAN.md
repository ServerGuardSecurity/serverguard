# Перенос клиента ServerGuard на Linux

Состояние на 2026-12-25 (версия 1.8.0). Central и агент уже работают только на Linux; этот план касается программы администратора (`Server.exe`, Qt/C++) и общего подхода к секретам на обеих сторонах.

## 1. Что сейчас привязано к Windows

| Место | Что использует | Что будет на Linux |
| --- | --- | --- |
| `common/secureconfig.cpp` | DPAPI (`CryptProtectData`) оборачивает ключ AES каждого файла | Secret Service (GNOME Keyring / KWallet) через QtKeychain, см. раздел 2 |
| `secureconfig.cpp: centralConfigPath()` | `%APPDATA%\ServerGuard\Central` | `$XDG_CONFIG_HOME/ServerGuard/Central` (обычно `~/.config/...`), каталог 0700, файлы 0600 |
| `common/securitykeydevice.cpp` | `webauthn.dll`: Windows сама говорит с ключом FIDO2 и спрашивает PIN | libfido2 (CTAP2 напрямую), PIN спрашивает программа; на первом этапе — заглушка «не поддерживается» |
| `super_admin/updates/programupdate.cpp` | `CREATE_NO_WINDOW`, `tar.exe`, PowerShell-скрипт замены, `C:/Program Files/GitHub CLI/gh.exe`, `bin/Server.exe` | `tar` и `gh` из PATH, скрипт замены на `sh`; на первом этапе самообновление на Linux выключено |
| `CMakeLists.txt` | триплет `x64-mingw-dynamic`, пути к `*.dll.a`, `Crypt32`, копирование DLL с `FATAL_ERROR` | `CMakePresets.json` + `vcpkg.json`, платформенные блоки `if(WIN32)` |
| Тексты (`tr`) | «Windows account», «Run in PowerShell», «APPDATA directory», `bin\Server.exe` | Нейтральные формулировки или подстановка из одной функции платформы |
| `run_tests.ps1`, `tools/dev_env.ps1`, `tools/check_quality.ps1`, `release.ps1`, `language.cmd` | Windows PowerShell 5.1, `.venv\Scripts\python.exe`, `tar.exe` | PowerShell 7 (`pwsh`) на обеих системах с ветками по `$IsWindows`, либо отдельные `.sh` |

Остальной код (Qt Widgets, Network, libssh, OpenSSL, `installerpath.h`, `sshclient.cpp`) платформенно нейтрален.

## 2. Единый подход к секретам

### Модель

Одна схема для всех файлов и обеих сторон, отличается только хранилище корневого ключа:

```
файл .dat  = AES-256-GCM(DEK, данные), заголовок в AAD          (как сейчас)
DEK        = случайный ключ файла, обёрнут "протектором"
протектор  = механизм ОС, который отдаёт ключ только владельцу
```

| Область | Windows | Linux | Где применяется |
| --- | --- | --- | --- |
| Пользователь | DPAPI, `CurrentUser` (как сейчас) | Secret Service: случайный 32-байтный мастер-ключ в связке ключей пользователя, DEK оборачивается им (AES-256-GCM) | `central_config.dat`, `ssh_identity.dat`, `ssh_hosts.dat`, `ssh_access.dat` |
| Машина / служба | DPAPI `LOCAL_MACHINE` или TPM | `systemd-creds` (TPM2 + ключ хоста), `LoadCredentialEncrypted=` в юните | `/etc/serverguard/database.env`, ключ TLS Central (этап 5) |

Свойства, которые должны совпадать на обеих системах (это и есть «аналог DPAPI»):

1. Копия файла на другой компьютер или другому пользователю не расшифровывается.
2. Ключ разблокируется входом пользователя в систему, без отдельного пароля в программе.
3. Подмена любой части файла (включая заголовок и тип протектора) даёт ошибку расшифровки.
4. Нет тихого отката в открытый вид: если протектор недоступен, программа сообщает об этом и ничего не пишет.

### Интерфейс в коде

```cpp
// common/keyprotector.h
namespace KeyProtector
{
enum class Kind : quint8 { Dpapi = 1, SecretService = 2 };

Kind platformDefault();                       // Dpapi на Windows, SecretService на Linux
bool available(Kind kind, QString& error);    // например, нет D-Bus / связка заблокирована
bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error);
bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error);
}
```

Реализации в отдельных файлах, которые CMake подключает по платформе: `keyprotector_windows.cpp` (перенос текущего DPAPI-кода без изменений), `keyprotector_unix.cpp` (QtKeychain). Обёртка мастер-ключом (`masterkeyprotector.cpp`) от системы не зависит: связка ключей скрыта за интерфейсом `Store`, поэтому логика проверяется тестами и на Windows. AES-GCM общий — `aesgcm.cpp`. `secureconfig.cpp` перестаёт содержать `#ifdef Q_OS_WIN`.

### Формат файла

```
"SGCFG2"  6 байт
kind      1 байт   (1 = DPAPI, 2 = Secret Service)
длина     4 байта  big-endian
wrapped   DPAPI-блоб | версия(1) + nonce(12) + tag(16) + AES-GCM(мастер-ключ, DEK)
nonce     12 байт
тег GCM   16 байт
шифротекст
```

Заголовок до nonce включительно — AAD, как в SGCFG1, поэтому подмена `kind` тоже ломает тег.
`SGCFG1` продолжает читаться как DPAPI; при следующем сохранении файл записывается как `SGCFG2`. Прежняя версия программы файл SGCFG2 не прочтёт — это допустимо, но откат версии должен сообщать «файл создан более новой версией», а не «повреждён».

### Secret Service на Linux

- Библиотека: **QtKeychain** (`qtkeychain-qt6` в vcpkg, `qtkeychain-qt6-dev` в Debian/Ubuntu). Работает и с GNOME Keyring, и с KWallet через `org.freedesktop.secrets`; на Windows её не используем, чтобы не трогать существующие файлы.
- Запись: сервис `ServerGuard`, ключ `config-master-key-v1`, значение — 32 случайных байта (`RAND_bytes`). Создаётся только при сохранении, никогда при чтении. После записи значение читается обратно: если две копии программы создали ключ одновременно, обе пользуются тем, что осталось в связке.
- Обёрнутый ключ: байт версии (1), nonce, тег, 32 байта шифротекста; AAD — метка `ServerGuard master key wrap` и байт версии.
- Мастер-ключ живёт в памяти только на время `wrap/unwrap` и стирается `OPENSSL_cleanse`.
- QtKeychain асинхронный; в `KeyProtector` он вызывается синхронно через `QEventLoop` с таймаутом (связка может показать окно разблокировки).
- Нет Secret Service (сервер без графики, сессия SSH, WSL без D-Bus): ошибка с понятным текстом. Ниже — запасной вариант, который включается только явно.

### Запасной вариант без связки ключей (опционально, этап 4)

`Kind::Passphrase = 3`: мастер-ключ выводится из парольной фразы через scrypt (`EVP_PBE_scrypt`, OpenSSL 3.0+; N=2^17, r=8, p=1), соль хранится в `wrapped`. Парольная фраза спрашивается при запуске и не сохраняется. Выбирается пользователем в окне ошибки, не автоматически.

Отклонённые варианты:
- **Ключ в файле рядом с 0600** — копия домашней папки (бэкап) отдаёт всё; DPAPI от этого защищает, значит, это не аналог.
- **Ядерная связка `keyctl`** — живёт до перезагрузки или конца сессии, не хранит ключ постоянно.
- **`systemd-creds --user`** — требует systemd 256+ и не везде доступен в пользовательских сессиях; хорош для служб, а не для GUI-программы.

### Права файлов

На Linux `QSaveFile` создаёт файл по umask. В `saveEncrypted` после `open()` выставлять `setPermissions(ReadOwner | WriteOwner)`, каталог создавать с 0700 и проверять при загрузке: если файл или каталог доступен группе или другим — предупреждать (как делает OpenSSH).

### Сторона Central (машинная область)

Сейчас пароль базы лежит открытым текстом в `/etc/serverguard/database.env` (0600, `EnvironmentFile=`). Аналог DPAPI `LOCAL_MACHINE` на Linux — `systemd-creds`:

```ini
# serverguard.service
LoadCredentialEncrypted=database.env:/etc/serverguard/creds/database.env.cred
```

Код читает `$CREDENTIALS_DIRECTORY/database.env`, а при его отсутствии — прежний `/etc/serverguard/database.env` (переходный период). Установщик шифрует файл `systemd-creds encrypt --with-key=auto` (TPM2, если есть, иначе ключ хоста `/var/lib/systemd/credential.secret`). Требует systemd 250+ (Ubuntu 22.04+, Debian 12+); на более старых системах остаётся файл 0600. Это отдельный этап, он не нужен для сборки клиента на Linux.

## 3. План переноса

Каждый этап — отдельный коммит, после каждого Windows-сборка и тесты должны оставаться зелёными.

### Этап 0. Сборка на Linux «как есть»

1. `CMakePresets.json` с пресетами `windows-mingw` и `linux-gcc`; `vcpkg.json` (manifest) с `libssh`, `openssl`, позже `qtkeychain-qt6`, `libfido2`.
2. В `CMakeLists.txt`: убрать жёсткий `x64-mingw-dynamic` и пути к `*.dll.a` (использовать toolchain vcpkg или системные пакеты), `Crypt32` и копирование DLL — под `if(WIN32)`, сообщение `Server.exe` — через `$<TARGET_FILE_NAME:Server>`.
3. `securitykeydevice.cpp` подключать только на Windows; на Linux — `securitykeydevice_unsupported.cpp` с `SecurityKey::ask()`, возвращающим ошибку «ключи безопасности пока не поддерживаются в этой системе» (Central продолжает принимать пароль там, где он достаточен).
4. `programupdate.cpp`: `hideConsole` — пустая на Linux; `install()` возвращает «обновите пакет вручную».
5. Qt: в Ubuntu 24.04 есть только Qt 6.4, а проект требует 6.12. Ставить Qt 6.12 `gcc_64` через онлайн-установщик Qt или `aqtinstall` в `~/Qt`, либо проверить, можно ли понизить требование (что именно из 6.12 используется).
6. Версию libssh сверить: в Ubuntu 24.04 — 0.10.6; если код опирается на 0.11, брать libssh из vcpkg.

Готово, когда `cmake --preset linux-gcc && cmake --build` проходит без предупреждений, программа запускается и показывает окно входа (секреты ещё не работают — сообщение об ошибке).

### Этап 1. Протектор и пути

1. Вынести DPAPI в `keyprotector_windows.cpp`, ввести `KeyProtector` и формат SGCFG2 с чтением SGCFG1.
2. `AppPaths::configDirectory()` вместо `qEnvironmentVariable("APPDATA")` в `secureconfig.cpp`, `sshidentity.cpp`, `sshhostkey.cpp`, `sshaccess.cpp`; на Windows путь не меняется.
3. Права 0600/0700 на Linux.
4. Нейтральные тексты сообщений, обновить `translations/serverguard_ru.ts`.

### Этап 2. Secret Service

`keyprotector_unix.cpp` на QtKeychain, синхронная обёртка, понятные ошибки «связка ключей недоступна / заблокирована / отказ пользователя».

Сделано: `MasterKeyProtector` (обёртка, не зависит от системы), `keyprotector_unix.cpp` (QtKeychain, ожидание до 2 минут на разблокировку), `find_package(Qt6Keychain)` на Linux. Тесты с хранилищем в памяти идут на Windows и Linux: файлы с `Kind::SecretService`, подмена любого байта файла и обёрнутого ключа, чужой мастер-ключ, чтение не создаёт мастер-ключ, повреждённая запись, ошибки связки, одновременное создание. Не проверено: сборка на Linux, работа с настоящим Secret Service (`dbus-run-session` + `gnome-keyring-daemon --unlock`) и вызов из рабочего потока SSH.

### Этап 3. Скрипты разработки и выпуск

1. `tools/dev_env.ps1`, `run_tests.ps1`, `check_quality.ps1` — совместимость с `pwsh` 7 на Linux (`bin/python` вместо `Scripts\python.exe`, разделители путей).
2. `release.ps1` → архив `ServerGuard-linux-x64.tar.gz`: `cmake --install` + `qt_generate_deploy_app_script` (на Linux поддерживается с Qt 6.5) + `installer/`. AppImage — по желанию позже.
3. `language.cmd` → кроссплатформенный вызов `lupdate` (или цель CMake `update_translations`, которую создаёт `qt_add_translations`).

### Этап 4. Ключи FIDO2 и самообновление на Linux

1. `securitykeydevice_fido2.cpp` на libfido2: `fido_dev_make_cred` / `fido_dev_get_assert`, `clientDataJSON` строится так же, как сейчас. PIN спрашивает программа (`QInputDialog` в режиме пароля), стирается после вызова. В `securitykey.h` уточнить комментарий «программа не видит PIN» — на Linux это не так. Доступ к `/dev/hidraw*` даёт udev-правило из пакета `libfido2-1` (`70-u2f.rules`); без него — подсказка в ошибке.
2. Самообновление: `tar` из PATH, скрипт замены на `sh`, перезапуск через `QProcess::startDetached`.
3. Запасной протектор с парольной фразой (раздел 2), если нужен.

### Этап 5. Central: `systemd-creds`

Шифрование `database.env` и ключа TLS при установке/обновлении Central, чтение из `$CREDENTIALS_DIRECTORY` с откатом на файл, миграция в `migrate.py`/`install-serverguard.sh`.

## 4. Проверка сборки и поведения

### Автоматически

| Проверка | Windows | Linux |
| --- | --- | --- |
| Сборка без предупреждений (`-Wall -Wextra`) | MinGW, пресет `windows-mingw` | GCC, пресет `linux-gcc` |
| `operations_test`, `sshidentity_test` (`ctest`) | да | да, под `xvfb-run` или `QT_QPA_PLATFORM=offscreen` |
| Новый `secureconfig_test` | да | да, с поддельным протектором и с настоящим Secret Service (`dbus-run-session` + `gnome-keyring-daemon --unlock`) |
| Python-тесты Central и агента | как сейчас | как сейчас (WSL, PostgreSQL на 5433) |

`secureconfig_test` проверяет:
1. Запись и чтение для каждого протектора.
2. Изменённый байт в любом месте (магия, `kind`, wrapped, nonce, тег, шифротекст) → ошибка, а не мусор.
3. Подмена `kind` с 2 на 1 и обратно → ошибка.
4. Файл SGCFG1 из `tests/data/` (создан текущей версией) читается на Windows и пересохраняется в SGCFG2.
5. Протектор недоступен → `saveEncrypted` возвращает ошибку и не создаёт файл.
6. Linux: права созданного файла 0600, каталога 0700.

CI: матрица GitHub Actions `windows-latest` (MinGW из `aqtinstall`) + `ubuntu-24.04`, кэш vcpkg (`VCPKG_BINARY_SOURCES`).

### Вручную перед выпуском

1. Windows: обновить программу поверх 1.8.0, убедиться, что вход в Central и SSH-ключ работают без повторной регистрации (файлы SGCFG1 прочитаны).
2. Linux GNOME и KDE: первая регистрация, перезапуск, вход; блокировка связки ключей → понятная просьба разблокировать.
3. Linux: скопировать `~/.config/ServerGuard` другому пользователю → не открывается.
4. Linux без графической сессии (SSH) → сообщение, что нужна связка ключей, без падения и без записи открытого файла.
5. Установка агента и обновление Central с Linux-клиента по SSH-ключу.

## 5. Риски

- **Qt 6.12 на Linux** не из пакетов дистрибутива — сборка зависит от установщика Qt; зафиксировать версию в `CMakePresets.json`/CI.
- **Удалённые сеансы Linux без Secret Service** — частый случай у администраторов; без этапа 4 (парольная фраза) клиент там не сохранит конфигурацию.
- **PIN ключа FIDO2 на Linux проходит через программу** — меняется модель угроз; описать в `docs/SECURITY_AUDIT.md`.
- **Откат на старую версию** после перехода на SGCFG2 потребует повторной загрузки `central_config.dat`.
