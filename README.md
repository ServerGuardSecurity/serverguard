# ServerGuard

Управление серверами: десктопный клиент для Windows (C++17, Qt 6) и серверная часть для Linux (Python, FastAPI, PostgreSQL, WireGuard).

## Структура

| Папка | Содержимое |
| --- | --- |
| корень, `dashboard/`, `events/`, `viewer/`, `console/` | Главное окно и экраны клиента |
| `login/`, `registration/`, `startup/`, `invitation/`, `invitationwindow/` | Вход, регистрация, приглашения |
| `administration/` | Управление администраторами |
| `Infrastructure/` | Серверы, сети, установка агента |
| `installer/fastapi/` | Центральный API и скрипт его установки |
| `installer/modules/` | Настройка системы, PostgreSQL и WireGuard |
| `installer/serverguard_agent.py` | Агент для управляемых серверов |

## Сборка клиента (Windows)

Нужны Qt 6.12 (MinGW 64-bit), CMake 3.21+ и vcpkg.

`CMakeLists.txt` ожидает vcpkg в `D:/Server/vcpkg`. Если проект лежит в другом месте, измените там `VCPKG_ROOT`.

```powershell
git clone https://github.com/microsoft/vcpkg.git D:/Server/vcpkg
D:/Server/vcpkg/bootstrap-vcpkg.bat
D:/Server/vcpkg/vcpkg.exe install libssh openssl --triplet x64-mingw-dynamic
```

Затем откройте `CMakeLists.txt` в Qt Creator и соберите проект с комплектом MinGW.

## Секреты

Пароли, ключи, сертификаты и файлы `.env` в репозиторий не добавляются.
