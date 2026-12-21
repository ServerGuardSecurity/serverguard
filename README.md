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
| `super_admin/updates/` | Окно Updates: обновление программы, Central и агентов |
| `super_admin/operations/` | Страница Operations: защищённые операции и ключи безопасности |
| `viewer/` | Окно роли Viewer |
| `auth/` | Стартовое окно, вход, первая регистрация, приглашения |
| `common/` | Код, общий для всех окон: запросы к Central, сеанс, защищённая конфигурация, проверка сертификата и ключей SSH |
| `common/notifications/` | Центр уведомлений: список, настройки, сообщения Windows |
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

### Комплект для администраторов

```powershell
cmake --build <папка сборки Release>
cmake --install <папка сборки Release> --prefix <папка комплекта>
```

Администраторам передаётся вся папка комплекта: рядом с `Server.exe` должна лежать `installer/`.

## Языки

Тексты в коде английские, русский перевод лежит в `translations/serverguard_ru.ts`. Язык выбирается кнопкой 🌐 в стартовом окне, в настройках и в окне просмотра; сначала берётся язык Windows. При смене программа перезапускается.

Новый язык, например немецкий:

1. `.\language.cmd de` создаёт `translations/serverguard_de.ts` (для вариантов языка: `pt_BR`, `zh_CN`).
2. Переведите файл в Qt Linguist (`C:\Qt\6.12.0\mingw_64\bin\linguist.exe`). В контексте `Language` вместо `English` напишите название языка на нём самом: `Deutsch`.
3. Соберите программу. Язык сам появится в списке, код менять не нужно.

Что не переведено, показывается по-английски. Для языков с письмом справа налево окна разворачиваются сами.

Новый текст в коде пишите по-английски: `QObject::tr("Save")`, затем `.\language.cmd` добавит его во все файлы переводов. Central и агент хранят заголовки событий на русском, их переводит программа: новый заголовок добавьте в `common/i18n/centraltexts.cpp`.

## Новая версия

У программы, Central и агента один номер версии. Выпустить следующую:

```powershell
.\release.cmd "Что нового"
```

Команда увеличивает номер, собирает программу и кладёт `ServerGuard.zip` в GitHub Releases закрытого репозитория. Один раз нужен вход: `gh auth login`.

Получить её: в программе кнопка **Updates**, затем по порядку:

1. **Обновить программу**: загружает архив через `gh`, проверяет SHA-256, закрывается и открывается новой. Если новая не запустилась, возвращается прежняя. Предыдущая версия остаётся рядом, в папке с окончанием `.old`.
2. **Обновить Central**: по SSH, с пробой на настоящей базе и её копией в `/var/backups/serverguard`.
3. **Обновить отмеченные**: агенты вместе с модулями, по SSH.

Программа, запущенная из папки сборки, сама себя не обновляет. Код: `release.ps1`, `super_admin/updates/`, `InstallAgent::updateCentral`.

## Установка Central на новый сервер

Нужен чистый сервер с Ubuntu Server 24.04 или 26.04, вход по SSH для root с паролем и открытый у провайдера TCP-порт 8000.

1. В программе нажмите «Create an account», введите адрес сервера и пароль root.
2. Дождитесь окончания. Программа сама обновит систему, поставит PostgreSQL, nginx и API, создаст базу, сертификат и службы.
3. В открывшемся окне создайте первого Super Administrator. Настройки подключения программа сохранит сама.

Если новый сервер ещё ставит свои обновления, установка ждёт до 20 минут. Если она прервалась, запустите её ещё раз с теми же данными: сделанное сохраняется, готовая база не меняется. Адрес, введённый в окне, получают агенты и приглашения, поэтому вводите тот, по которому сервер доступен всем.

## Секреты

Пароли, ключи, сертификаты и файлы `.env` в репозиторий не добавляются.

## Connection Security и карта

Central сам распределяет серверы по контроллерам: до 5 напрямую у Central, до 3 у каждого контроллера. Лимиты и интервалы меняются на странице Map, кнопка «Настройки карты». Логика и API: `installer/fastapi/connection_map.py`, страница: `super_admin/map/`.

Мониторинг только пассивный: сигналы агентов и один ping на сервер за интервал. Если контроллер молчит дольше заданного времени, его серверы временно передаются резервному.

При обновлении Central скопируйте `connection_map.py` вместе с `infrastructure_api.py`: без него API не запустится.

## Уведомления

Центр уведомлений открывается кнопкой Messages у администраторов и у Viewer. Central сохраняет каждое событие, объединяет повторы и решает, кому его показать; программа показывает Push в Windows, пока она запущена. Личные настройки — кнопка «Настройки» в центре уведомлений, вкладка «Общие правила» видна только Super Administrator. Код: `installer/fastapi/notifications.py` и `common/notifications/`.

## Безопасность соединений

Полный отчёт и схема: [docs/SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md). Коротко:

- Desktop и агент говорят только с тем Central, отпечаток сертификата которого им известен. Отпечаток проверяется до отправки пароля или токена.
- Токен доступа живёт 15 минут и продлевается сам, сеанс — не больше 12 часов. Токены есть только в памяти программы. Свои сеансы: страница Settings, у Viewer — кнопка Sessions. Сеансы другого администратора: Access, карточка администратора, Sessions.
- Приглашения, изменение прав, настройка агента, настройки карты и общие правила уведомлений требуют пароля, введённого за последние 10 минут. Вход в программу подтверждением не считается.
- Удаление объектов и администраторов, глобальный доступ и роль Super Administrator — только через защищённые операции (ниже). Их, как и отзыв агента, выполняет только Super Administrator.
- При первом SSH-подключении программа показывает отпечаток ключа сервера. Если ключ изменился, пароль не отправляется.

### Обновление до 1.6.0

Порядок важен: **Central → Desktop → агенты**.

1. **Central.** Скопируйте все `*.py` и `*.sql` из `installer/fastapi/` в отдельную папку `/opt/serverguard/installer/fastapi_src`, затем:

   ```bash
   cd /opt/serverguard/installer/fastapi_src
   PY=/opt/serverguard/installer/fastapi/.venv/bin/python
   sudo $PY migrate.py --check      # проверка на настоящей базе, ничего не сохраняет
   sudo $PY migrate.py              # резервная копия и обновление
   sudo python3 setup_https.py      # код API, лимиты nginx, запуск API не от root
   ```

   Если `--check` завершился с `FAILED`, не продолжайте: база не изменена. Резервные копии лежат в `/var/backups/serverguard`. Существующий сертификат сохраняется.

   API работает от пользователя `serverguard`, которого создаёт `modules/user_setup.py`. Если его нет, установщик предупредит и оставит root.

2. **Desktop.** Соберите и замените программу. Всем нужно войти заново: прежние токены не действуют. Старый Desktop продолжит работать, но без продления сеанса и без запроса пароля на критические действия.

3. **Агенты.** Откройте сервер в Desktop и нажмите «Загрузить и запустить новый агент». До этого установленный агент работает по-старому, без проверки сертификата.

### Защищённые операции (1.7.0)

Central выполняет операцию сам, когда закончится период ожидания. Аварийная остановка всех операций, от root на Central:

```bash
sudo runuser -u postgres -- psql -d serverguard_central -c "UPDATE protected_settings SET execution_enabled=FALSE;"
```

Запросы при этом сохраняются, но не выполняются. Включить обратно: то же с `TRUE`, после чего сразу выполнятся операции, у которых ожидание уже закончилось.

| Действие | Что нужно |
| --- | --- |
| Отзыв агента | Super Administrator, пароль; выполняется сразу |
| HIGH: удаление объектов и администраторов, полный доступ | Super Administrator, пароль, ожидание 5 минут |
| CRITICAL: больше 10 объектов, создание и удаление Super Administrator | то же от двух разных Super Administrator, ожидание 24 часа |

Пароль вводится заново для каждого подтверждения. Если второго Super Administrator нет, операции CRITICAL заблокированы. Назначает его root на Central: `security_admin.py appoint ИМЯ`. Подтверждать он может через 24 часа после назначения.

**Ключи FIDO2 сейчас не требуются** (`protected_settings.keys_required`). Пока это так, двух людей отличают только пароли: кто знает пароль второго Super Administrator, может подтвердить за него.

Правила проверяют функции PostgreSQL из `migration_1.7.0_protected_operations.sql`. API работает от роли `serverguard_app`, которая ничем не владеет и не может удалять объекты или менять журнал. Код: `protected_operations.py`, `protected_operations_api.py`, `operation_policy.py`, ключи — `security_keys.py`, `security_keys_api.py`. Архитектура и ограничения: [docs/PROTECTED_OPERATIONS_PLAN.md](docs/PROTECTED_OPERATIONS_PLAN.md).

В Desktop 1.2.0 удаление, полный доступ и роль Super Administrator запрашиваются из прежних мест, а подтверждаются и отменяются на странице Operations. Прежний Desktop с Central 1.7.0 работает, но удалять не может.

Чтобы позже перейти на ключи, root разрешает модель, после этого в Desktop появляется вкладка «Ключи безопасности». Когда ключи зарегистрированы и подтверждены, root включает требование. Код менять не нужно, а открытые операции, подтверждённые паролем, после этого не выполнятся. PIN спрашивает сама Windows (10 1903 или новее), программа его не видит.

```bash
cd /opt/serverguard/installer/fastapi
PY=.venv/bin/python
# blob.jwt — подписанный список FIDO Alliance: https://mds3.fidoalliance.org/
sudo $PY security_admin.py find-model --mds blob.jwt yubikey   # найти модель
sudo $PY security_admin.py allow-model --mds blob.jwt AAGUID   # разрешить её
sudo $PY security_admin.py keys                                # ключи и их отпечатки
sudo $PY security_admin.py confirm-key ID                      # первый ключ, восстановление, второй администратор
sudo $PY security_admin.py require-keys on                     # одного пароля больше недостаточно
sudo $PY security_admin.py verify                              # перепроверить все сохранённые подписи
```

Перед `confirm-key` сверьте отпечаток с владельцем лично или по телефону. Нового пакета `fido2` нет в прежнем окружении, поэтому до `migrate.py` выполните `sudo $PY -m pip install fido2==2.3.0`.

`migrate.py` теперь подключается к базе как `postgres` через локальный сокет. Откат: `migrate.py --rollback`, затем установка API 1.6.0. История операций сохраняется в `/var/backups/serverguard`. Зарегистрированные ключи при откате теряются: имя Central (`rp_id`), к которому они привязаны, будет создано заново.

### Плановая замена сертификата Central

```bash
cd /opt/serverguard/installer/fastapi
sudo .venv/bin/python certificate.py status
sudo .venv/bin/python certificate.py prepare    # создать и объявить новый, работает ещё старый
sudo .venv/bin/python certificate.py activate   # перейти на новый
```

Между `prepare` и `activate` все пользователи должны хотя бы раз войти, а агенты — выйти на связь. Кто пропустил объявление, после замены не подключится: пользователю понадобится новый `central_config.dat` или приглашение, агенту — переустановка. `certificate.py cancel` отменяет подготовку.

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

## SSH-ключ программы

Установка агента, обновление Central и проверка SSH при добавлении сервера входят на серверы по SSH-ключу этого компьютера (Ed25519), а не по паролю:

1. Сначала проверяется ключ самого сервера (`ssh_hosts.dat`): ни ключ, ни пароль не отправляются серверу, ключ которого не подтверждён.
2. Затем программа пробует войти по своему ключу. Пароль спрашивается только если сервер ключ не принял.
3. После входа по паролю программа предлагает добавить ключ в `~/.ssh/authorized_keys` этого пользователя. Ключ добавляется с `no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc`: украденным ключом нельзя пробросить порты в сеть за сервером.
4. Если пользователь не root, а `sudo` без пароля не разрешён (`sudo -n`), пароль для sudo спрашивается один раз на подключение и после него стирается из памяти.

Закрытый ключ хранится только в `%APPDATA%\ServerGuard\Central\ssh_identity.dat`, зашифрованным AES-256-GCM с ключом под защитой Windows DPAPI (только для текущего пользователя Windows). Управление — «Настройки > SSH-ключ»: отпечаток и открытый ключ, «Удалить с сервера...», замена ключа, удаление с компьютера. Если компьютер мог быть скомпрометирован, сначала удалите ключ с серверов, затем замените его. Первая установка Central (окна регистрации) пока входит по паролю; ключ добавляется при первом обновлении Central или установке агента.

## Тесты и проверки качества

Из корня проекта в Windows (Python 3.12+; при первом запуске создаётся `.venv` из `requirements-dev.txt`):

```powershell
.\run_tests.bat                       # все тесты
.\run_tests.ps1 -Marker unit          # без PostgreSQL и Linux
.\run_tests.ps1 -Marker security      # только безопасность; маркеры: unit, integration, security, regression
.\check_quality.bat                   # Ruff, формат, зависимости, mypy, сборка C++ без предупреждений, тесты
```

Каждый запуск сохраняется в `test-reports/<дата_время>_tests/`: `test-run.log` (подробный журнал с трассировками), `junit.xml`, `report.html`, `summary.txt` и `summary.json`. Старые отчёты не перезаписываются. Код выхода: 0 — всё прошло, иначе код pytest (1 — есть упавшие тесты); `check_quality.bat` возвращает 1, если не прошла хотя бы одна обязательная проверка (mypy пока только отчитывается).

Что нужно тестам:

- **integration** (API, база): `SERVERGUARD_TEST_DSN` — адрес **тестового** PostgreSQL, где можно создавать базы. Каждый класс тестов создаёт свою базу `sg_test_*` и удаляет её. Если DSN указывает на базу из `/etc/serverguard/database.env`, запуск прерывается.
- **агент**: Linux и команда `openssl`. В Windows эти тесты пропускаются с указанием причины; в WSL: `cd installer && python3 -m pytest tests/test_agent.py tests/test_agent_tls.py`.
- Без этих условий тесты не падают, а помечаются пропущенными с причиной.

Тесты можно запускать и без pytest: `cd installer && python3 -m unittest discover -s tests -t .` (кроме `test_logging.py`).

Журналы: Central пишет в `/var/log/serverguard/<дата_время>/` (`system.log`, `*.jsonl`), файлы до 20 МБ с 5 архивами, папки старше `SERVERGUARD_LOG_RETENTION_DAYS` (90 дней) удаляются. У каждой записи есть `request_id`; агент передаёт его в `X-Request-ID`, Central возвращает в ответе. Агент пишет в journald (`journalctl -u serverguard-agent`), уровень — `SERVERGUARD_AGENT_LOG_LEVEL`.

Тесты окон Desktop: соберите с `-DSERVERGUARD_TESTS=ON`, запустите в Linux `python3 -m tests.desktop_central` (нужен тот же `SERVERGUARD_TEST_DSN`), затем в Windows `operations_test <адрес> <отпечаток>`. С параметрами `58443 keys` тестовый Central требует ключи, и вместо физического отвечает программный.
