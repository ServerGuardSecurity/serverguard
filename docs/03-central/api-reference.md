# Справочник API Central

Полный перечень **96 маршрутов** с моделями запросов — [api-routes-generated.md](api-routes-generated.md) (строится из кода). Здесь подробно описаны маршруты, которые нужны для работы клиента, агента и лаборатории.

## Общие правила

| Что | Правило |
|---|---|
| Базовый адрес | `https://<central>:8000`, все маршруты под `/api/v1/` (кроме `/health`) |
| Формат | JSON, `Content-Type: application/json` |
| Описание API | не публикуется (`/docs`, `/redoc`, `/openapi.json` выключены) |
| Авторизация администратора | `Authorization: Bearer <access token>` |
| Авторизация агента | `Authorization: Bearer <agent_token>` |
| Трассировка | `X-Request-ID` (8–64 символа `[A-Za-z0-9._-]`) принимается и возвращается; иначе выдаётся новый |
| Идемпотентность | `Idempotency-Key` (16–128 символов `[A-Za-z0-9_-]`): повтор того же ключа тем же пользователем → `409 duplicate_request`. Обязателен для маршрутов из `operation_policy.ROUTES` |
| Подтверждение | Критичные маршруты требуют `POST /api/v1/auth/confirm` не ранее 10 минут назад, иначе `403 confirmation_required` |
| Успех | `{"success": true, ...}` |
| Ошибка | `{"success": false, "message": "...", "code": "..."?}` |

### Коды ошибок

| HTTP | Когда | `code` (если есть) |
|---|---|---|
| 400 | Нет или неверен `Idempotency-Key`, неверный идентификатор | `idempotency_key_required`, `invalid_idempotency_key` |
| 401 | Нет токена, он просрочен, сеанс отозван, неверный логин/пароль, неверный токен агента | — |
| 403 | Роль не позволяет, нет доступа к объекту, Viewer пытается изменить, нужно подтверждение, приглашение закрыто, нужна защищённая операция | `not_permitted`, `confirmation_required`, `invitation_expired`, `protected_operation_required`, `security_key_required` |
| 404 | Объект не найден | `not_found` |
| 409 | Повтор запроса, у агента нет записи, агент не поддерживает удалённое управление | `duplicate_request` |
| 422 | Ошибка проверки Pydantic, неизвестный модуль, нет изменений | `reason_required`, `unknown_action` |
| 429 | Слишком много попыток входа/подтверждения; лимит Nginx | `too_many_attempts` |
| 500 | Ошибка проверки хеша пароля, необработанное исключение | — |
| 503 | БД недоступна, база не обновлена | `unavailable`, `database_outdated` |

## Служебное

### `GET /health`

Без авторизации. Проверяет чтение `database.env` и `SELECT 1`.

```json
{"success": true, "message": "Authentication API and database are operational."}
```

При ошибке — код ошибки и `success: false` (в журнал пишется исключение).

## Аутентификация

### `POST /api/v1/auth/login`

Без токена. Тело `LoginRequest`: `username` (1–64), `password` (1–256), `device?` (`name`, `operating_system`, `client_version`). Клиент с `device` получает короткий access token и refresh token.

```http
POST /api/v1/auth/login
Content-Type: application/json

{"username": "admin", "password": "••••••••••••", "device": {"name": "WS-01", "operating_system": "Windows 11", "client_version": "1.8.0"}}
```

```json
{
  "success": true, "message": "Authentication successful.",
  "token": "<base64url payload>.<base64url HMAC>", "token_type": "Bearer",
  "expires_at": 1798300000, "expires_in": 900,
  "refresh_token": "<64 символа>",
  "administrator": {"id": 1, "username": "admin", "email": "admin@example.org", "role": "super_admin", "is_super_admin": true, "must_change_password": false}
}
```

Ответы с ошибкой: `401` «Invalid username or password.» (одинаково для неверного пароля, неизвестного, заблокированного и отключённого пользователя), `429 too_many_attempts`, `403 invitation_expired`, `500` «Authentication service error.».

### `POST /api/v1/auth/refresh`

Тело `{"refresh_token": "..."}`. Ответ как у входа, с **новым** refresh token. Повторное использование старого → сеанс отзывается целиком.

### `POST /api/v1/auth/logout`

С access token или, если он только что истёк, с телом `{"refresh_token": "..."}`. Отзывает текущий сеанс.

### `POST /api/v1/auth/confirm`

Тело `{"password": "..."}`. Успех: `{"success": true, "valid_for_seconds": 600}`. Пять неверных паролей подряд блокируют учётную запись на 15 минут (`429`).

### `POST /api/v1/auth/change-password`

Тело `PasswordChangeRequest`: `current_password`, `new_password` (12–256), `confirm_new_password`. Единственный маршрут, доступный при `must_change_password`.

### Сеансы

`GET /api/v1/auth/sessions` — свои сеансы; `POST /api/v1/auth/sessions/{id}/revoke`; `POST /api/v1/auth/sessions/revoke-all` (`include_current`). Super Administrator — то же для других: `/api/v1/admin/administrators/{id}/sessions...`.

## Агентские маршруты

Все — `POST`, с `Authorization: Bearer <agent_token>` (кроме `enroll`). Неверный или отозванный токен → `401 "Agent token is invalid or revoked."`. Состояния агента `disabled` и `revoked` не принимаются.

### `POST /api/v1/agents/enroll`

Без заголовка. Тело `EnrollmentRequest`: `token` (20–512, enrollment token), `agent_version`, `hostname?`.

```json
{"token": "<enrollment token>", "agent_version": "1.8.0", "hostname": "agent-1"}
```

```json
{"success": true, "agent_token": "<64 символа>", "server_id": 12, "api_base_path": "/api/v1/agents"}
```

Ошибки: `401` «Enrollment token is invalid or expired.», `409` «Agent record does not exist for this server.». Побочные эффекты: токен помечен использованным, `server_agents.agent_status='active'`, `servers.status='online'`.

### `POST /api/v1/agents/heartbeat`

Тело `AgentHeartbeat`: `agent_version`, `hostname?`, `state?` (нет у агентов старше 1.2.0). Агент дополнительно шлёт `token: "agent-heartbeat-placeholder"` для Central старых версий; текущая модель это поле не объявляет, Pydantic его игнорирует:

```json
{
  "agent_version": "1.8.0", "hostname": "agent-1", "token": "agent-heartbeat-placeholder",
  "state": {
    "configuration_version": 1,
    "modules": [{"name": "security.ports", "title": "...", "enabled": true, "error": null}],
    "interval_seconds": 5, "security_scan_interval": 15
  }
}
```

Ответ:

```json
{
  "success": true, "received_at": 1798300000.1,
  "configuration": {"version": 2, "modules": {"security.ssh_logins.successful": false}, "interval_seconds": 10},
  "certificate": {"current": "<sha256>", "next": null},
  "watch": {"interval": 30, "targets": [{"id": "…", "address": "10.0.0.5"}]},
  "relay": {"...": "соседи и ключи, только при включённой пересылке"}
}
```

`configuration` есть, только если у администратора есть неприменённые изменения; агент применяет их и сразу шлёт повторный heartbeat. `configuration.restart = true` перезапускает агента. Каждый heartbeat пишет строку `server_agent_heartbeats` (хранится 7 дней).

### `POST /api/v1/agents/telemetry`

Тело `AgentPayload`: `agent_version`, `collected_at?`, `hostname` (обязательно), `operating_system`, `memory`, `storage`, `system_info` (словари). Записывает `server_telemetry_latest` (последнее значение) и `server_telemetry_history`; **также обновляет `last_heartbeat_at`** — телеметрия считается признаком жизни. Ответ `{"success": true, "received_at": ..., "server_id": ...}`.

### `POST /api/v1/agents/security-events`

Тело `AgentSecurityEvents`: `events` — 1–100 элементов `{event_id: UUID, event_type (1–128), detected_at (0..253402300799), details}`. Дубликаты по `event_id` пропускаются (`ON CONFLICT DO NOTHING`), а также удалённые по сроку — 90 дней помнится их идентификатор (`purged_event_ids`).

```json
{"success": true, "received": 3, "stored": 2}
```

Уровень и заголовок определяются по типу (`SECURITY_EVENT_TYPES`), неизвестный тип принимается как `info`. Подробно: [04-agent/security-events.md](../04-agent/security-events.md).

### Прочие

| Маршрут | Назначение |
|---|---|
| `POST /api/v1/agents/rotate-token` | Новый токен; старый действует, пока новый не использован |
| `POST /api/v1/agents/ports` | Снимок открытых портов (`security.ports`) |
| `POST /api/v1/agents/connections` | Результаты пинга подконтрольных серверов |
| `POST /api/v1/agents/relay` | Подписанный отчёт о потере связи, доставленный соседом (relay v1) |
| `POST /api/v1/agents/relay/register` | Relay v2: одноразовый токен + CSR → сертификат агента, CA, Signer, подписанная конфигурация |
| `POST /api/v1/agents/relay/events` | Relay v2: до 100 конвертов от носителя; ответ по каждому (`stored` / `duplicate` / `rejected:<причина>`) и квитанции, подписанные Central |

В ответе heartbeat агента с узлом relay v2 есть поле `relay2`: `{config, trust, ca}` — подписанные Relay Signer конфигурация узла и общий список доверия.

### Agent Relay v2 (администратор)

| Маршрут | Право | Назначение |
|---|---|---|
| `GET /api/v1/admin/relay/settings` · `PUT` | `agents.view` · `agents.configure` (вся инфраструктура) | Включение, порт, `max_hops`, сроки |
| `GET /api/v1/admin/relay/nodes` | `agents.view` | Реестр узлов с сертификатами |
| `PUT /api/v1/admin/relay/nodes/{server}` | `agents.configure` | Флаги узла, адреса, сети |
| `POST /api/v1/admin/relay/registrations` | `agents.enroll` | Одноразовый токен регистрации (1 ч) |
| `GET /api/v1/admin/relay/links` · `PUT` · `DELETE …/links/{from}/{to}` | `agents.view` · `agents.configure` | Разрешённые соседи и приоритеты |
| `GET /api/v1/admin/relay/status` · `undelivered` · `stats` · `errors` | `agents.view` (`errors` — `security.events.view`) | Граф, очереди и пропуски, счётчики, ошибки |
| `POST /api/v1/admin/relay/nodes/{server}/revoke` | `agents.revoke` | Отзыв сертификата(ов) relay |

## Инфраструктура (администратор)

| Маршрут | Право | Назначение |
|---|---|---|
| `GET /api/v1/infrastructure/catalog` | view | Справочник: типы зон, серверов, профили |
| `GET/POST /api/v1/infrastructure/data-centers` | view / manage | Дата-центры |
| `GET/POST /api/v1/infrastructure/networks` | view / manage | Сетевые зоны (`zone_type` IT/OT/DMZ/MANAGEMENT/OTHER) |
| `GET/POST /api/v1/infrastructure/server-groups` | view / manage | Группы серверов |
| `GET/POST /api/v1/infrastructure/servers` | view / manage | Серверы (`ServerCreateRequest`: имя, `management_url`, `management_username`, `management_port` 22, тип, критичность) |
| `GET /api/v1/infrastructure/servers/{id}/telemetry` | view | Последняя телеметрия |
| `POST /api/v1/infrastructure/servers/{id}/enrollment` | operate + подтверждение | Новый enrollment token на 30 минут (предыдущие неиспользованные отзываются) |
| `GET /api/v1/infrastructure/servers/{id}/agent` | view | Состояние агента: версия, online, модули, ожидающие изменения |
| `POST /api/v1/infrastructure/servers/{id}/agent` | manage + подтверждение | `AgentControlRequest`: `modules` (`{имя: bool}`), `interval_seconds` 2–3600, `security_scan_interval` 5–3600, `restart`. Отключение модуля `security.*` пишет событие уровня medium |
| `GET /api/v1/infrastructure/servers/{id}/ports` | security | Открытые порты |
| `POST .../agent/revoke/begin`, `.../agent/revoke` | Super Administrator + FIDO2 | Отзыв агента |
| `DELETE /api/v1/infrastructure/...` | manage | Всегда отказ `protected_operation_required`: удаление — только защищённой операцией `infrastructure.archive` |

## Журнал событий

`GET /api/v1/admin/events?page=1&page_size=50` (право view; `page_size` до 500). Только события серверов в области доступа (или все при полном доступе), сортировка по `occurred_at` по убыванию. Ответ: `events[]` (`public_id`, `event_type`, `severity`, `level`, `source_ip`, `title`, `details`, `occurred_at`, сервер, источник) и `pagination` (`total`, `page`, `page_size`, ...).

## Уведомления

`GET /api/v1/notifications`, `POST /api/v1/notifications/push` (очередь для показа), `POST /api/v1/notifications/push/confirm`, `GET/PUT /api/v1/notifications/preferences`, `PUT /api/v1/notifications/policy` (подтверждение), `POST .../read`, `.../read-all`, `.../ack`, `GET .../{id}`, `GET .../{id}/deliveries`. Старые адреса `/api/v1/admin/notifications...` сохранены для прежних клиентов. Подробно: [notifications.md](notifications.md).
