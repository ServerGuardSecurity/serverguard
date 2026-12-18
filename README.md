# ServerGuard

Управление серверами: десктопный клиент для Windows (C++17, Qt 6) и серверная часть для Linux (Python, FastAPI, PostgreSQL, WireGuard).

## Структура

| Папка | Содержимое |
| --- | --- |
| `super_admin/` | Окно администратора. Открывается для всех ролей, кроме Viewer |
| `super_admin/window/` | Само окно, меню и загрузка данных |
| `super_admin/overview/` | Страница Overview: карточки серверов |
| `super_admin/events/` | Страница Events: журнал событий |
| `super_admin/assets/` | Страница Assets: серверы, сети, установка и управление агентом |
| `super_admin/map/` | Страница Map: карта соединений |
| `super_admin/access/` | Страница Access: управление администраторами |
| `super_admin/notifications/` | Сообщения |
| `viewer/` | Окно роли Viewer |
| `auth/` | Стартовое окно, вход, первая регистрация, приглашения |
| `common/` | Код, общий для всех окон |
| `installer/fastapi/` | Центральный API и скрипт его установки |
| `installer/modules/` | Настройка системы, PostgreSQL и WireGuard |
| `installer/serverguard_agent.py` | Агент для управляемых серверов (запускаемый файл) |
| `installer/sg_agent/` | Ядро агента и его модули |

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

## Connection Security и карта

Central сам распределяет серверы по контроллерам: до 5 напрямую у Central, до 3 у каждого контроллера. Лимиты и интервалы меняются на странице Map, кнопка «Настройки карты». Логика и API: `installer/fastapi/connection_map.py`, страница: `super_admin/map/`.

Мониторинг только пассивный: сигналы агентов и один ping на сервер за интервал. Если контроллер молчит дольше заданного времени, его серверы временно передаются резервному.

При обновлении Central скопируйте `connection_map.py` вместе с `infrastructure_api.py`: без него API не запустится.

## Модули агента

Каждый модуль лежит отдельным файлом в `installer/sg_agent/modules/` и подключается автоматически. Папка — это группа: отключение `security` останавливает всё внутри неё.

| Переключатель | Что делает |
| --- | --- |
| `telemetry` | Память, диск, система |
| `security` | Вся безопасность |
| `security.users` | Изменения учётных записей Linux |
| `security.ssh_keys` | Изменения `authorized_keys` |
| `security.ssh_logins` | Входы по SSH |
| `security.ssh_logins.successful` | Только удачные входы |
| `security.ssh_logins.failed` | Только неудачные входы |
| `connections` | Ping подконтрольных серверов, если сервер назначен контроллером |

На управляемом сервере:

```bash
sudo python3 /usr/local/lib/serverguard_agent.py modules
sudo python3 /usr/local/lib/serverguard_agent.py disable security.ssh_logins.successful
sudo python3 /usr/local/lib/serverguard_agent.py enable security.ssh_logins.successful
```

Перезапуск не нужен. Состояние хранится в `/etc/serverguard-agent/modules.json` и сохраняется при переустановке агента. То, что изменилось, пока модуль был выключен, в события не попадает.

Тесты (Linux): `cd installer && python3 -m unittest discover -s tests -t .`
