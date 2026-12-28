# Конфигурация Central

## `/etc/serverguard/database.env`

Формат `КЛЮЧ=значение`, строки с `#` пропускаются. Читается при каждом подключении к БД и проверке токена (`auth_api.load_database_config`), поэтому изменения применяются без перезапуска (кроме того, что прочитано при старте).

| Ключ | Обязателен | Назначение |
|---|---|---|
| `SERVERGUARD_DB_HOST` | да | Адрес PostgreSQL (обычно `127.0.0.1`) |
| `SERVERGUARD_DB_PORT` | да | Порт (5432) |
| `SERVERGUARD_DB_NAME` | да | `serverguard_central` |
| `SERVERGUARD_DB_USER` | да | `serverguard_app` (`migrate.py` отказывается работать с другой ролью) |
| `SERVERGUARD_DB_PASSWORD` | да | Пароль роли |
| `SERVERGUARD_DB_SSLMODE` | нет | По умолчанию `disable` (соединение локальное) |
| `SERVERGUARD_AUTH_SECRET` | да | Секрет HMAC access-токенов, **не короче 32 символов**. Смена делает все выданные токены недействительными |
| `SERVERGUARD_PUBLIC_API_URL` | для приглашений | `https://...` — адрес для ссылок приглашения |
| `SERVERGUARD_TLS_CERT_FILE` | нет | Путь к сертификату для вычисления отпечатка (`certificate.py`) |

## Переменные окружения процесса

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `SERVERGUARD_LOG_DIR` | `/var/log/serverguard` | Где создавать папки запусков `<дата_время>/` (`system.log`, `*.jsonl`; файлы до 20 МБ, 5 архивов) |
| `SERVERGUARD_LOG_RETENTION_DAYS` | 90 | Через сколько дней удалять папки старых запусков |

## Настройки в базе

| Где | Что | Кто меняет |
|---|---|---|
| `system_settings` `notification_policy` | Глобальные правила уведомлений | `PUT /api/v1/notifications/policy` (подтверждение паролем) |
| `system_settings` `connection_map` | Пределы дерева контроллеров, интервалы, (relay v2 настраивается отдельно: `system_settings` `agent_relay`) | `PUT /api/v1/infrastructure/map/settings` |
| `notification_preferences` | Личные настройки уведомлений | сам пользователь |
| `organization_mail_settings` | SMTP компании | Super Administrator |
| `protected_settings` | Требовать ли ключи безопасности, периоды ожидания | только `security_admin.py` (root) |
| `retention_policies` | Сроки хранения | только суперпользователь PostgreSQL |
| `operation_policies` | Политики защищённых действий | миграция 1.7.0 |

## Константы в коде

Меняются только правкой кода и обновлением Central:

| Константа | Значение | Файл |
|---|---|---|
| `MAX_FAILED_ATTEMPTS` / `LOCK_DURATION_MINUTES` | 5 / 15 | `auth_api.py` |
| `MAX_FAILED_ATTEMPTS_PER_IP` / `..._PER_ACCOUNT` | 20 / 50 | `auth_api.py` |
| `ACCESS_TOKEN_SECONDS`, `LEGACY_TOKEN_SECONDS`, `SESSION_HOURS`, `CONFIRMATION_MINUTES` | 900, 3600, 12, 10 | `sessions.py` |
| `AGENT_ONLINE_SECONDS` | 90 | `infrastructure_api.py` |
| Срок enrollment token | 30 минут | `infrastructure_api.py` |
| `ROLE_PERMISSIONS` | таблица ролей | `infrastructure_api.py` |
| `INVITATION_EXPIRY_OPTIONS` | 5, 10, 15, 20, 25, 30, 60 мин | `auth_api.py` |
| `WORKER_SECONDS`, `HOLD_SECONDS`, `RETRY_MINUTES` уведомлений | 3, 30, (1, 5, 15, 60) | `notifications.py` |

## Nginx

`limit_req_zone ... zone=serverguard_auth rate=30r/m` для `/api/v1/auth/` (burst 20), `zone=serverguard_api rate=50r/s` для остального (burst 100), ответ 429, `client_max_body_size 20M`, `proxy_read_timeout 120s`, `X-Real-IP`/`X-Forwarded-For` = `$remote_addr`.
