# Установка, обновление, резервное копирование и восстановление Central

## Коротко

Нужен чистый сервер с Ubuntu Server 24.04 или 26.04, вход по SSH для root с паролем и открытый у провайдера TCP-порт 8000.

1. В программе нажмите «Create an account», введите адрес сервера и пароль root.
2. Дождитесь окончания. Программа сама обновит систему, поставит PostgreSQL, nginx и API, создаст базу, сертификат и службы.
3. В открывшемся окне создайте первого Super Administrator. Настройки подключения программа сохранит сама.

Если новый сервер ещё ставит свои обновления, установка ждёт до 20 минут. Если она прервалась, запустите её ещё раз с теми же данными: сделанное сохраняется, готовая база не меняется. Адрес, введённый в окне, получают агенты и приглашения, поэтому вводите тот, по которому сервер доступен всем.

## Требования

| Что | Значение | Источник |
|---|---|---|
| ОС | Ubuntu Server **24.04** или **26.04** | `SUPPORTED_UBUNTU_RELEASES` в `installer/modules/updates_setup.py` |
| Python | 3.11+ (на 24.04 — 3.12.3) | комментарий к `PYTHON_PACKAGES` в `setup_https.py` |
| Доступ | SSH с правами root или sudo | Desktop выполняет установку по SSH |
| Порты | 22/tcp (установка, обновление), 8000/tcp (HTTPS для клиентов и агентов) | `HTTPS_PORT = 8000` |

## Установка из Desktop (основной способ) ✅

Стартовое окно → установка Central (`auth/registration/registrationwindow.cpp`). Программа подключается по SSH, загружает каталог `installer/` из папки рядом с `Server.exe` во временный каталог и по очереди запускает модули:

| Шаг | Файл | Что делает |
|---|---|---|
| 1 | `modules/system_check.py` | Проверка ОС, ресурсов, сети |
| 2 | `modules/updates_setup.py` | Обновление пакетов; ждёт `apt-daily`, `unattended-upgrades`, `cloud-init`; **не перезагружает** |
| 3 | `modules/time_setup.py` | Часовой пояс UTC и NTP; ставит `systemd-timesyncd`, только если NTP-службы нет; часы вручную не меняет |
| 4 | `modules/user_setup.py` | Системные пользователь и группа ServerGuard, каталоги и права |
| 5 | `modules/postgresql/01_postgresql_setup.py` | Установка PostgreSQL |
| 6 | `modules/postgresql/02_postgresql_service.py` | Служба PostgreSQL |
| 7 | `modules/postgresql/03_postgresql_security.py` | Прослушивание только localhost, локальная аутентификация, резервная копия конфигурации, откат при ошибке |
| 8 | `modules/postgresql/04_postgresql_database.py` | База `serverguard_central`, роли, `schema.sql` |
| 9 | `fastapi/setup_https.py` | venv и закреплённые пакеты, копирование `.py` в `/opt/serverguard/installer/fastapi`, сертификат, Nginx, служба `serverguard-auth-api` |
| 10 | `fastapi/server.py --register-stdin --api-host <адрес> --api-port 8000` | Первый Super Administrator (через `sg_bootstrap_super_admin`, работает только если его ещё не было) и `/opt/serverguard/central_config.dat` |

После шага 10 Desktop забирает `central_config.dat` и сохраняет его у себя зашифрованным.

Модули `installer/modules/wireguard/01..05` в этот порядок **не входят** (см. [расхождения](../09-audit/contradictions.md)).

## Ручная установка (альтернатива) 🟡

`installer/fastapi/install-serverguard.sh` — более старый скрипт: создаёт службу с жёсткими ограничениями systemd (`ProtectSystem=strict`, `ProtectHome`, `ProtectKernel*`) и Nginx на 8000 → 8001. Предполагает готовый venv в `$APP_DIR/venv`. Desktop его не использует; основной путь — `setup_https.py`.

## Что получается на сервере

| Путь | Что |
|---|---|
| `/opt/serverguard/installer/fastapi/` | Код API, `.venv/`, `build.txt` (отпечаток установленной сборки) |
| `/opt/serverguard/central_config.dat` | Адрес и отпечаток для клиента (0600) |
| `/etc/serverguard/database.env` | Конфигурация БД и секрет токенов — [configuration.md](configuration.md) |
| `/etc/serverguard/ssl/serverguard.crt`, `.key` | Самоподписанный сертификат (RSA 2048, 10 лет, SAN: 127.0.0.1, localhost, адрес API) |
| `/etc/nginx/sites-available/serverguard-auth-api` | Nginx: `listen 8000 ssl`, `limit_req`, прокси на 127.0.0.1:8001 |
| `/etc/systemd/system/serverguard-auth-api.service` | Uvicorn `auth_api:app` на 127.0.0.1:8001 |
| `/var/backups/serverguard/` | Резервные копии `migrate.py` (0700) |

## Обновление ✅

Из Desktop: **Updates → Обновить Central**. По SSH: загрузка файлов, `pip install -r packages`, предыдущая версия сохраняется в каталог `previous` (0700), запуск `setup_https.py`; при успехе `systemctl restart serverguard-auth-api`, при ошибке — возврат предыдущих файлов (`super_admin/assets/installagent.cpp`, строки около 500–540). После файлов — миграция БД:

```bash
cd /opt/serverguard/installer/fastapi
sudo .venv/bin/python migrate.py --check    # выполнить всё в транзакции и откатить
sudo .venv/bin/python migrate.py            # резервная копия, затем обновление
```

Диаграмма: [19 — процесс обновления](../02-architecture/diagrams/19-update.drawio).

## Резервное копирование ✅ частично

- `migrate.py` перед каждым обновлением и откатом делает `pg_dump` в `/var/backups/serverguard/<база>_<дата>.dump` (файл 0600, создаётся с `O_EXCL`).
- 📋 Регулярного резервного копирования по расписанию нет. 💡 Рекомендуется ежесуточный `pg_dump -Fc serverguard_central` с хранением вне сервера, плюс копия `/etc/serverguard/` (секрет токенов и ключ TLS) в зашифрованном виде.

## Восстановление 📋 не автоматизировано

Скрипта восстановления в репозитории нет. Порядок, следующий из кода (💡 проверить на стенде перед использованием):

1. Остановить API: `sudo systemctl stop serverguard-auth-api`.
2. Восстановить базу из копии `migrate.py`: `sudo runuser -u postgres -- pg_restore --clean --if-exists -d serverguard_central /var/backups/serverguard/<файл>.dump`.
3. Убедиться, что версия в `schema_versions` соответствует установленному коду; при необходимости запустить `migrate.py`.
4. Вернуть `/etc/serverguard/database.env` и `/etc/serverguard/ssl/` из копии — иначе перестанут работать выданные токены (другой `SERVERGUARD_AUTH_SECRET`) и отпечаток сертификата у клиентов и агентов.
5. Запустить API и проверить `GET /health`.

Откат схемы предусмотрен только с 1.7.0+ на 1.6.0: `migrate.py --rollback` (`rollback_1.7.0.sql`, перед откатом защищённые операции экспортируются в файл).
