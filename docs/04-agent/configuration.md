# Конфигурация агента

## `/etc/serverguard-agent/config.json`

Владелец root, права 0600, каталог 0750. Записывается атомарно (`storage.write_json`: временный файл + `os.replace`).

| Ключ | Кто пишет | Назначение |
|---|---|---|
| `central_api_url` | установщик | `https://<central>:<port>`; другие схемы → `ValueError` |
| `certificate_sha256` | установщик, затем агент | Отпечаток текущего сертификата Central (64 hex, `:` и пробелы допускаются) |
| `certificate_sha256_next` | установщик, агент | Объявленный следующий сертификат |
| `enrollment_token` | установщик | Удаляется после регистрации |
| `agent_token` | агент | Постоянный токен; секрет |
| `agent_token_since` | агент | Unix-время выдачи; через 30 дней — `rotate-token` |
| `interval_seconds` | установщик (5), Central | Heartbeat (не реже 30 с) и телеметрия; 2–3600 |
| `security_scan_interval` | Central | Интервал модулей безопасности; по умолчанию 15, 5–3600 |

Если отпечатков нет, агент принимает только сертификат, подписанный известным центром сертификации (`ssl.create_default_context()`).

## `/etc/serverguard-agent/modules.json`

```json
{"security.ssh_logins.successful": false}
```

Неуказанный переключатель включён. Переключатель работает, только если включены все родители: `security` выключает `security.*`. Значения — только `true/false`, иначе файл игнорируется с предупреждением. Агент перечитывает файл при изменении (время, размер, inode) — перезапуск не нужен.

```bash
sudo python3 /usr/local/lib/serverguard_agent.py modules
sudo python3 /usr/local/lib/serverguard_agent.py disable security.ssh_logins.successful
sudo python3 /usr/local/lib/serverguard_agent.py enable security.ssh_logins.successful
sudo python3 /usr/local/lib/serverguard_agent.py --version
```

## Изменение из Central ✅

Desktop → сервер → управление агентом → `POST /api/v1/infrastructure/servers/{id}/agent`: `modules`, `interval_seconds`, `security_scan_interval`, `restart`. Central увеличивает `configuration_version` и хранит изменения в `server_agents.metadata.changes`. Агент получает их в ответе heartbeat (задержка до 30 с), применяет (неизвестные модули и значения неверного типа игнорируются, интервалы ограничиваются), записывает версию в `/var/lib/serverguard-agent/agent.json` и сразу подтверждает повторным heartbeat.

## Переменные окружения

| Переменная | Значение |
|---|---|
| `SERVERGUARD_AGENT_LOG_LEVEL` | `DEBUG`, `INFO` (по умолчанию), `WARNING`, ... Неизвестное значение → INFO с предупреждением |

Задать: `sudo systemctl edit serverguard-agent` → `[Service]` `Environment=SERVERGUARD_AGENT_LOG_LEVEL=DEBUG`.
