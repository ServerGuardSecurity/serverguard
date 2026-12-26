# События безопасности

Диаграмма: [15 — обработка событий безопасности](../02-architecture/diagrams/15-security-events.drawio).

## Путь события

1. Модуль сравнивает текущее состояние с базовым и вызывает `events.add(category, [(event_type, details)])`.
2. `EventQueue` присваивает `event_id` (UUID4), `hostname`, `agent_version`, `detected_at` и **сразу записывает очередь на диск** (`/var/lib/serverguard-agent/events.json`, хранятся последние 5000).
3. Раз в 5 секунд `Runner` отправляет до 100 событий: `POST /api/v1/agents/security-events`. События удаляются из очереди **только после ответа `success`**. Ошибка → следующая попытка через 60 секунд.
4. Central (`agent_security_events`):
   - определяет `severity` и `title` по `SECURITY_EVENT_TYPES`;
   - переименовывает типы, которые может создавать только Central, в `agent.<тип>`;
   - повышает `ssh_login_failed` до medium при ≥ 10 попытках, понижает `port_opened` до low для локальных портов;
   - берёт `source_ip` из `details.source_ip`, время — из `details.occurred_at`/`last_at`, если оно не позже обнаружения;
   - вставляет строку `security_events` с `public_id = event_id` и `ON CONFLICT DO NOTHING` (повтор пачки не дублирует), пропуская удалённые по сроку (`purged_event_ids`);
   - отвечает `received` и `stored`.
5. Обработчик уведомлений превращает событие в уведомление ([03-central/notifications.md](../03-central/notifications.md)).
6. Desktop показывает журнал (`GET /api/v1/admin/events`) и уведомления.

## Типы событий агента

| Тип | Уровень | Модуль | `details` |
|---|---|---|---|
| `user_created` | medium | `security.users` | `username, uid, gid, home, shell` |
| `user_deleted` | medium | `security.users` | то же |
| `user_modified` | medium | `security.users` | `username, changes` |
| `ssh_key_added` | high | `security.ssh_keys` | `username, key_type, fingerprint, file, line` |
| `ssh_key_removed` | medium | `security.ssh_keys` | то же |
| `ssh_login_success` | info | `security.ssh_logins` | `username, source_ip, port, method, occurred_at, key?` |
| `ssh_login_failed` | low → medium при ≥ 10 | `security.ssh_logins` | `source_ip, attempts, usernames, methods, first_at, last_at` |
| `port_opened` | medium (локальный — low) | `security.ports` | описание порта |
| `port_closed` | info | `security.ports` | |
| `port_owner_changed` | high | `security.ports` | `+ previous_path` |
| `port_exposed` | medium | `security.ports` | `+ reasons` |
| `port_suspicious` | high | `security.ports` | `+ reasons` |
| `reverse_shell` | critical | `security.ports` | процесс оболочки на сокете |
| `connection_flood` | high | `security.ports` | вид, порт, адрес |
| `central_outage_log` | medium | `relay` | журнал попыток связи |

События Central: `agent_settings_changed`, `agent_revoked`, `account_locked`, `server_lost/back`, `controller_*`, `connection_*`, `disk_*`, `memory_*`, `operation_*`, `security_key_*`.

## Гарантии и ограничения

- **Доставка «как минимум один раз»** с дедупликацией по `event_id` на Central.
- При длительной недоступности Central хранится не более 5000 последних событий: более старые теряются.
- Время события — время агента. Если часы сервера ушли, `occurred_at` неверно (Central отбрасывает только время из `details`, которое позже `detected_at`).
- Агент не подписывает события своим ключом: подлинность определяется только токеном агента.
