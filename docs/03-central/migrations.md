# Миграции схемы

## Последовательность (по коду)

| Версия | Файл | Что меняет |
|---|---|---|
| ≤ 1.4.0 | `installer/fastapi/002_admin_invitations.sql`, `migration_1.3.0_admin_access.sql` | Исторические скрипты приглашений и областей доступа; `migrate.py` их не применяет (включены в `schema.sql`) |
| **1.5.0** | `migration_1.5.0_notifications.sql` | Таблицы уведомлений (`notifications`, `notification_events`, `notification_servers`, `notification_recipients`, `notification_deliveries`, `notification_preferences`) |
| **1.6.0** | `migration_1.6.0_security.sql` | Только `idempotency_keys` (защита от повторных запросов) |
| **1.7.0** | `migration_1.7.0_protected_operations.sql` (1733 строки) | Защищённые операции, ключи безопасности, архив вместо удаления, разделение ролей БД (`serverguard_owner/app/audit`), `sessions.confirmed_at` (подтверждение паролем) |
| **1.8.0** | `migration_1.8.0_company_mail.sql` | `organization_mail_settings` |
| **1.9.0** | `migration_1.9.0_event_retention.sql` | `retention_policies`, `purged_event_ids`, `sg_event_is_routine`, `sg_apply_retention`, удаление накопившихся временных записей старше 7 дней |
| **1.10.0** | `migration_1.10.0_roles.sql` | Разрешения и матрица ролей, сроки и история назначений, блокировка, инциденты, задачи обслуживания, политики безопасности, расширенный аудит. Подробно: [роли и права](roles.md) |
| **1.11.0** | `migration_1.11.0_agent_relay.sql` | Agent Relay v2: `agent_relay_nodes`, `agent_relay_links`, `agent_relay_registrations`, `agent_relay_certificates`, `relay_central_keys`, `agent_relay_sequences`, `agent_relay_stats`; в `security_events` — `delivery_path`, `origin_seq`, `signer_serial`. Подробно: [agent-relay.md](../02-architecture/agent-relay.md) |
| **1.12.0** | `migration_1.12.0_relay_v1_removed.sql` | Удаление relay v1: общий ключ `relay_mesh_key`, ключи серверов `relay_key`, настройки `relay_enabled`/`relay_port` карты связей |
| **1.13.0** | `migration_1.13.0_access_control.sql` | Управление доступом: метаданные реестра разрешений и 19 новых разрешений, пользовательские роли (`sg_custom_role_save/archive`), привязки в `admin_access_grants` (роль, allow/deny, разрешения, сроки, условия; история), уровень `subnet`. Подробно: [access-control-stage3.md](../access-control-stage3.md) |
| **1.14.0** | `migration_1.14.0_ssh_sessions.sql` | Журнал SSH-сессий Desktop (`ssh_sessions`) |
| **1.15.0** | `migration_1.15.0_ssh_bastions.sql` | Bastion-хосты, маршруты SSH, журнал SSH-сертификатов (`ssh_bastions`, `ssh_certificates`) |
| **1.16.0** | `migration_1.16.0_server_operations.sql` | Разрешения административных операций, журнал запусков `server_operation_runs` |
| **1.17.0** | `migration_1.17.0_databases.sql` | Реестр СУБД, баз и схем (`managed_databases`, `managed_database_objects`) |
| **1.18.0** | `migration_1.18.0_access_requests.sql` | Запросы временного доступа (`access_requests`) |
| откат | `rollback_1.7.0.sql` | 1.7.0–1.9.0 → 1.6.0. Начиная с 1.10.0 `migrate.py --rollback` отказывается: только из резервной копии |

`schema.sql` для свежей установки содержит всё до 1.18.0 и записывает в `schema_versions` строки `1.6.0` (базовая линия), `1.7.0` … `1.18.0`. Тест `installer/tests/test_migration_1_13.py` проверяет, что база 1.12.0 после всех миграций совпадает со свежей установкой.

**Миграций 1.4.1 (notifications) и 1.4.2 (agent security events) в репозитории нет.** Уведомления появились в 1.5.0; таблица `security_events` существует в базовой схеме и отдельной миграцией не создавалась. Если на действующем Central в `schema_versions` есть такие строки, они созданы вне этого репозитория — проверьте:

```bash
sudo runuser -u postgres -- psql -d serverguard_central -c "SELECT version, description, installed_at FROM schema_versions ORDER BY id;"
```

## `migrate.py`

```bash
cd /opt/serverguard/installer/fastapi
sudo .venv/bin/python migrate.py --check     # всё в одной транзакции, затем откат; проверка запросов правами API
sudo .venv/bin/python migrate.py             # pg_dump в /var/backups/serverguard, затем миграции по порядку
sudo .venv/bin/python migrate.py --rollback  # pg_dump, экспорт защищённых операций, откат 1.7.0+ → 1.6.0
```

- Запускается от root; подключается как `postgres` через `/var/run/postgresql` (временно меняя `euid`).
- Отказывается работать, если `SERVERGUARD_DB_USER` не `serverguard_app`.
- Определяет недостающие миграции сравнением номеров с наибольшей версией в `schema_versions`.
- `--check` выполняет миграцию и проверочные запросы API в реальной базе и откатывает транзакцию; другие запросы на это время ждут.

## Правила для новых миграций

1. Новый файл `migration_<X.Y.Z>_<тема>.sql`, в конце `INSERT INTO schema_versions`.
2. Добавить в `MIGRATIONS` в `migrate.py` и те же изменения — в `schema.sql` (свежая установка не выполняет миграции).
3. Права: объекты принадлежат `serverguard_owner`, выдать `serverguard_app` только нужное.
4. Проверить `migrate.py --check` на копии рабочей базы.
