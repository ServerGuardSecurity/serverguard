# Неполадки Central

| Признак | Где смотреть | Вероятная причина и решение |
|---|---|---|
| Клиент: «сертификат не принят» | Desktop журнал `%TEMP%/serverguard_client.log` | Сертификат Central заменён без `certificate.py prepare` → нужен новый `central_config.dat` или приглашение |
| `GET /health` не `success` | `journalctl -u serverguard-auth-api`, папка журналов запуска | Нет `database.env`, PostgreSQL остановлен, неверный пароль роли |
| `RuntimeError: SERVERGUARD_AUTH_SECRET must contain at least 32 characters` | журнал службы | Секрет короче 32 символов |
| 503 `database_outdated` | ответ API | Код обновлён, база нет → `migrate.py` |
| 429 при входе | `login_attempts` | Сработали пороги; подождать 15 минут или проверить, кто подбирает пароль |
| 401 у агента «Agent token is invalid or revoked» | `journalctl -u serverguard-agent` на сервере | Агент отозван, `server_agents.agent_status` `disabled`/`revoked`, или `config.json` с чужим токеном → переустановить агента |
| Агент «на связи», хотя служба остановлена | `server_agents.last_heartbeat_at` | Онлайн считается 90 с после последнего heartbeat **или телеметрии**; подождать 90 с. Если не меняется — проверьте, действительно ли остановлен процесс (`ps`) |
| 409 `duplicate_request` | ответ API | Тот же `Idempotency-Key` уже использован — ошибка клиента |
| 403 `confirmation_required` | ответ API | Нужно ввести пароль ещё раз (`/auth/confirm`) |
| Nginx 429 | `/var/log/nginx/` | `limit_req`: 30 в минуту на `/api/v1/auth/`, 50 в секунду на остальное |

## Журналы

- Служба: `journalctl -u serverguard-auth-api -f`.
- Журналы приложения: папка `ГГГГ-ММ-ДД_ЧЧ-ММ-СС` в `SERVERGUARD_LOG_DIR`, JSON Lines, связываются по `request_id` (= `X-Request-ID` клиента или агента).
- Отчёты пересылки: `<папка журналов>/outage-reports/ГГГГ-ММ-ДД.log`.
