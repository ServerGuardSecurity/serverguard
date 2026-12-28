# Взаимодействие компонентов

Диаграммы: [06 — Desktop, Central, БД, агент](diagrams/06-desktop-central-db-agent.png), [13 — регистрация агента](diagrams/13-agent-enrollment.png), [14 — телеметрия](diagrams/14-telemetry.png), [15 — события безопасности](diagrams/15-security-events.png), [20 — потеря связи](diagrams/20-central-outage.png).

## Desktop → Central → PostgreSQL

1. `ApiClient` (`common/apiclient.cpp`) отправляет запрос на `api_base_url` из `central_config.dat` с заголовками `Authorization: Bearer <access token>`, `X-Request-ID`, для изменяющих действий — `Idempotency-Key`.
2. TLS-соединение принимается, только если отпечаток сертификата совпал с одним из сохранённых (`certificatepinning.h`).
3. Nginx применяет лимиты: `/api/v1/auth/` — 30 запросов в минуту с адреса (всплеск 20), остальное — 50 в секунду (всплеск 100), тело до 20 МБ.
4. `request_guard` отклоняет изменяющий запрос Viewer (403), требует `Idempotency-Key` и свежее подтверждение для критичных маршрутов, отклоняет повтор ключа (409).
5. Маршрут проверяет токен (`verify_token`: подпись HMAC, срок, сеанс активен в `sessions`, пользователь активен, не требуется смена пароля), затем право роли и область доступа (`authorize(..., "view"|"manage"|...)`).
6. SQL выполняется через psycopg под ролью `serverguard_app`; защищённые изменения — через функции `sg_*`.
7. Ответ — JSON вида `{"success": true, ...}` или `{"success": false, "code": "...", "message": "..."}`.
8. Access token живёт 15 минут; `AuthSession` заранее продлевает его через `POST /api/v1/auth/refresh`. Refresh token одноразовый.

## Агент → Central

Все вызовы — `POST` JSON на `central_api_url + путь`, таймаут 10 с, без прокси и без следования перенаправлениям (`NoRedirects`), `X-Request-ID` в каждом запросе.

| Вызов | Когда | Тело | Ответ |
|---|---|---|---|
| `/api/v1/agents/enroll` | один раз, нет `agent_token` | `token`, `agent_version`, `hostname` | `agent_token`, `server_id` |
| `/api/v1/agents/heartbeat` | не реже 30 с (`interval_seconds`, по умолчанию 5) | `agent_version`, `hostname`, `state` | `configuration?`, `certificate?`, `watch?`, `relay?` |
| `/api/v1/agents/rotate-token` | после heartbeat, если токену ≥ 30 дней | `{}` | новый `agent_token` |
| `/api/v1/agents/telemetry` | модуль `telemetry`, `interval_seconds` | ОС, память, диск, CPU count | `success` |
| `/api/v1/agents/security-events` | очередь не пуста, раз в 5 с | до 100 событий с `event_id` | `received`, `stored` |
| `/api/v1/agents/ports` | модуль `security.ports` при изменении снимка | снимок портов | `success` |
| `/api/v1/agents/connections` | модуль `connections` при изменении результатов | `results: [{id, ok}]` | `success` |
| `/api/v1/agents/relay/events` | модуль `agent_relay`: конверты (свои и соседей) | `envelopes` | результаты, квитанции |

### Обработка сетевых ошибок

- `OSError` (нет соединения, TLS, таймаут): счётчик `failures` +1, соединение сбрасывается (при следующем вызове сертификат проверяется заново), исключение уходит в `Runner.attempt`, который пишет предупреждение один раз, пока текст ошибки не изменится.
- `HTTPError` (Central ответил отказом): счётчик сбрасывается — Central доступен.
- События не теряются: остаются в очереди `outbox.sqlite3` (SQLite, переживает перезагрузку), повтор через 60 с. При переполнении вытесняются только рутинные события, потери учитываются и приходят в Central событием `agent_queue_overflow` ([agent-relay.md](agent-relay.md), 3.1).
- Три подряд неудачных heartbeat при включённом relay v2 → агент диагностирует обрыв (DNS, маршрут, порт, сертификат) и передаёт причину через соседей (`relay_status`); Central создаёт `central_unreachable`.

## Central → агент

Прямых вызовов Central → агент **нет**: агент не слушает порт (кроме 51821 у узла relay v2, принимающего транзит, — и там только конверты назначенных соседей по mTLS). Всё управление — в ответе на heartbeat, поэтому изменение из Desktop применяется с задержкой до 30 с.

## Desktop → серверы (SSH)

libssh, ключ хоста проверяется по сохранённому (`SshHostKey`), вход ключом программы Ed25519 или выбранным для сервера ключом/паролем (`SshAccess`). Подробно: [05-desktop/ssh.md](../05-desktop/ssh.md).
