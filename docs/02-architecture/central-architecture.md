# Архитектура ServerGuard Central

Диаграмма: [02 — архитектура Central](diagrams/02-central.png). Подробности API — [03-central/api-reference.md](../03-central/api-reference.md), БД — [03-central/database.md](../03-central/database.md).

## Технологии

| Слой | Технология | Версия (закреплена в `setup_https.py`) |
|---|---|---|
| Веб-фреймворк | FastAPI | 0.168.3 |
| ASGI-сервер | Uvicorn, 1 процесс | 0.58.0 |
| Драйвер БД | psycopg 3 (binary) | 3.3.10 |
| ORM | **нет**: SQL пишется вручную, `psycopg` без ORM. SQLAlchemy не используется | — |
| Хеш паролей | argon2-cffi (Argon2id, параметры по умолчанию библиотеки) | 25.1.0 |
| Валидация | Pydantic 2 | 2.14.4 |
| Ключи безопасности | python-fido2 | 2.3.0 |
| Криптография | cryptography | 51.0.1 |
| Обратный прокси | Nginx (TLS 1.2/1.3, `limit_req`) | из Ubuntu |
| СУБД | PostgreSQL | из Ubuntu |

## Процесс и запуск

`uvicorn auth_api:app --host 127.0.0.1 --port 8001` из `/opt/serverguard/installer/fastapi/.venv`. Служба `serverguard-auth-api.service` (создаётся `setup_https.py`), `Restart=always`, пользователь `serverguard`. Nginx слушает `8000 ssl` и проксирует на `127.0.0.1:8001`, передаёт `X-Real-IP` и `X-Forwarded-For` только с адресом, который видит сам.

Порядок сборки приложения (`auth_api.py`):

1. `FastAPI(title=..., version="1.8.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifecycle.lifespan)` — описания API наружу нет.
2. `request_guard.register_request_guard` — middleware: роль Viewer только читает, `Idempotency-Key` и подтверждение паролем для действий из `operation_policy.ROUTES`.
3. `install_refusal_handler` — перевод отказов функций БД (SQLSTATE `SG001`) в HTTP-коды.
4. `audit_http_middleware` — `X-Request-ID` (принимается от клиента, если 8–64 символа `[A-Za-z0-9._-]`), журнал доступа (кроме успешных `/health`, heartbeat, telemetry, connections).
5. Регистрация маршрутов модулей: `register_infrastructure_routes` (внутри — карта соединений, relay, порты), почта, Viewer, администраторы, уведомления, защищённые операции, ключи безопасности, сеансы.
6. Фоновые потоки через `lifecycle.on_startup`: обработчик уведомлений (каждые 3 с), исполнитель защищённых операций и очистка по срокам хранения (каждые 5 с / раз в час), монитор карты соединений.

## Модули

| Модуль | Назначение | Вход | Выход | Зависимости | Статус | Ограничения и риски |
|---|---|---|---|---|---|---|
| `auth_api.py` | Приложение, вход, смена пароля, приглашения, список администраторов, статистика сервера, `/health` | JSON запросов, `database.env` | JSON, токены | все модули ниже | ✅ | 2082 строки; часть логики приглашений и прав дублируется с `admin_management_api.py` |
| `sessions.py` | Сеансы, refresh, logout, подтверждение паролем, отзыв | refresh token, пароль | access/refresh token | `notifications.record_event` | ✅ | Один процесс Uvicorn: масштабирование не предусмотрено |
| `request_guard.py` | Viewer только читает; идемпотентность; подтверждение | заголовки | 400/403/409 | `operation_policy` | ✅ | Новый изменяющий маршрут для Viewer закрыт, пока не внесён в `VIEWER_ALLOWED` — это намеренно |
| `infrastructure_api.py` | Дата-центры, зоны, группы, серверы, enrollment, агенты (enroll, rotate, heartbeat, telemetry, security-events), журнал событий | JSON | JSON, строки БД | `connection_map`, `relay_v2_api`, `outage_reports`, `ports_api` | ✅ | Схема ролей в коде (`ROLE_PERMISSIONS`), а не в таблицах `permissions`/`role_permissions` |
| `connection_map.py` | Дерево «Central → контроллеры → серверы», назначение пинга, состояние связи | heartbeat, `/agents/connections` | `watch` в ответе heartbeat, карта | `system_settings` | ✅ | Пинг — признак сетевой доступности, не работы агента |
| `relay_v2_api.py` | Agent Relay v2: регистрация, приём конвертов, подписанная конфигурация, админ-API; `relay_status` → `central_unreachable` | mTLS между агентами, подписи | события, `outage-reports/` | `relay_keys.py`, `outage_reports.py` | ✅ выключено по умолчанию |
| `ports_api.py` | Снимки открытых портов от агента, выдача по праву `security` | `/agents/ports` | список портов | `infrastructure_api` | ✅ | Viewer портов не видит |
| `notifications.py` | security_events → уведомления, очередь доставки, предпочтения | `security_events` | `notifications`, `notification_deliveries` | поток-обработчик | ✅ | Единственный канал — Desktop (опрос) |
| `mail_api.py` | Настройки SMTP компании, проверка, тестовое письмо, ручная рассылка | SMTP-настройки | письма | `smtplib` | ✅ | Пароль приложения хранится зашифрованным; автоматической рассылки уведомлений нет |
| `protected_operations.py`, `protected_operations_api.py` | Удаление инфраструктуры, смена полномочий: запрос, одобрение, ожидание, исполнение | запрос оператора | изменения в БД | функции `sg_operation_*` | ✅ | Исполняется только Super Administrator |
| `security_keys.py`, `security_keys_api.py` | Регистрация и проверка FIDO2-ключей, отзыв агента | WebAuthn-ответы | подпись, `security_keys` | `fido2`, список FIDO MDS | ✅ | Нужен файл `blob.jwt` FIDO Alliance для проверки моделей |
| `security_admin.py` | Командная строка для суперпользователя: ключи и политики защиты | аргументы CLI | изменения `protected_settings` | root на Central | ✅ | |
| `certificate.py` | Плановая замена TLS-сертификата: status, prepare, activate, cancel | CLI | новые файлы сертификата, объявление pin | Nginx | ✅ | Пропустившие объявление клиенты и агенты после замены не подключатся |
| `audit_logger.py` | Журналы JSON Lines по запускам, ротация, срок 90 дней | события | `<log dir>/ГГГГ-ММ-ДД_ЧЧ-ММ-СС/*.log` | | ✅ | |
| `network_monitor.py` | Статистика сетевых интерфейсов Central | `/proc/net/dev` | JSON | | ✅ | |
| `viewer_api.py` | Только чтение для роли viewer | | JSON | | ✅ | |
| `admin_management_api.py` | Повтор приглашения, доступ, удаление администратора (через защищённую операцию) | | | `protected_operations.block` | ✅ | Дублирующие POST и PUT/DELETE для старых клиентов |
| `migrate.py` | Миграции, резервная копия, `--check`, откат 1.7.0 | `database.env` | `pg_dump` в `/var/backups/serverguard` | root, роль `postgres` | ✅ | |
| `setup_https.py` | Установка Python-пакетов, Nginx, службы, сертификата | | файлы в `/etc`, `/opt` | root | ✅ | Параллельно существует `install-serverguard.sh` с той же целью — см. [расхождения](../09-audit/contradictions.md) |
| `server.py` | Создание первого Super Administrator из stdin и `central_config.dat` | JSON из stdin | строка `users`, файл конфигурации | `sg_bootstrap_super_admin` | ✅ | Имя файла не отражает назначения |

## Роли базы данных

Миграция 1.7.0 разделила права: `serverguard_owner` владеет объектами, `serverguard_app` — роль API (без права менять защищённые колонки напрямую), `serverguard_audit` — чтение журнала. `migrate.py` подключается суперпользователем `postgres` через локальный сокет и требует, чтобы API работал под `serverguard_app`.

## Масштабирование и отказоустойчивость

✅ Сейчас: один сервер, один процесс Uvicorn, одна PostgreSQL. Фоновые работы — потоки внутри процесса. 📋 Кластер, реплики и балансировка не предусмотрены кодом; 💡 при росте потребуется вынести фоновые обработчики в отдельный процесс, чтобы несколько процессов API не выполняли их одновременно.
