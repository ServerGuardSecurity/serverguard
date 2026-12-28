# Этап 3: API Central и миграции — отчёт

> Дата: 2026-12-28. План: [access-control-plan.md](access-control-plan.md), этап 2: [access-control-stage2.md](access-control-stage2.md).

## Что сделано

| Файл | Что |
|---|---|
| `installer/fastapi/migration_1.13.0_access_control.sql` | Миграция 1.12.0 → 1.13.0 (только добавления, см. ниже) |
| `installer/modules/postgresql/schema.sql` | Тот же блок для новых установок |
| `installer/fastapi/migrate.py` | 1.13.0 в `MIGRATIONS`; `--check` проверяет, что разрешения базы = реестр, у системных ролей (кроме Super Admin) нет опасных прав, приложение не может писать `role_permissions` и менять `roles` |
| `installer/fastapi/rbac.py` | `build_access` и `Access.allows` работают через `access_model.decide`: привязки к назначениям, deny, сроки, условия, уровень `subnet`. Публичный интерфейс `Access` прежний — ни один маршрут не переписан. На базе 1.12.0 (до миграции) читает гранты как раньше |
| `installer/fastapi/access_api.py` | Новые маршруты (ниже) |
| `installer/fastapi/roles_api.py` | Каталог ролей показывает и пользовательские роли (поле `system`), архивные — нет |
| `installer/fastapi/operation_policy.py` | Изменение привязок и ролей требует повторного ввода пароля |
| `installer/fastapi/permission_registry.py` | Схема 1.13.0: `SYSTEM_ROLES_1_10` + `ADDED_1_13` |
| `installer/tests/legacy_rbac_1_12.py` | Замороженная копия `rbac.py` 1.12.0 — только для регрессионных тестов |

### Миграция 1.13.0

- **Реестр разрешений в БД**: `permissions.category, risk_level, is_read_only, is_dangerous, scope_levels, introduced_in`; 19 новых разрешений. Super Admin получает все. Остальным системным ролям — только неопасные (В4): `ssh.sessions.view`, `databases.view`, `access.bindings.view`, `access.requests.create`, `agents.restart` — по матрице `ADDED_1_13`. Auditor и Viewer остаются «только чтение».
- **Пользовательские роли**: `roles.created_by, archived_at, archived_by, archive_reason`. Создание и изменение — `sg_custom_role_save`, архивирование — `sg_custom_role_archive` (SECURITY DEFINER, только Super Admin с недавно введённым паролем, системные роли не меняются). При архивировании все назначения роли отзываются и остаются в истории. `sg_role_is_valid` не считает назначение архивной роли действующим; `sg_role_assign` принимает пользовательские роли.
- **Привязки** (`admin_access_grants`): `public_id, user_role_id, effect (allow|deny), permissions, conditions, starts_at, expires_at, reason, revoked_at/by, revoke_reason`; уровни `organization, subnet, database_instance, database, database_schema`. Триггер `sg_access_grant_rules`: deny на Super Admin запрещён; назначение должно принадлежать тому же человеку; неизвестные разрешения и условия отклоняются; привязку (не «простой» грант) нельзя удалить или изменить — только отозвать (функции защищённых операций, работающие от владельца, по-прежнему удаляют гранты вместе с объектами).
- **Полная власть по-прежнему только через защищённую операцию**: `sg_no_full_power` пропускает глобальный deny и отзыв, но не глобальный allow.
- **Подсети** (В1): `network_subnets.public_id`, `servers.network_subnet_id`, `server_groups.network_subnet_id` (необязательные, триггер проверяет, что подсеть — той же зоны).

### Новые маршруты

| Метод и путь | Разрешение | Что |
|---|---|---|
| `GET /api/v1/access/permissions` | любая учётная запись | Реестр: уровни, условия, все разрешения с риском и пометкой `dangerous` |
| `GET /api/v1/access/check?permission=&scope_type=&target_id=` | любая | Своё решение с кодом (`allowed`, `permission_denied`, `scope_denied`, `condition_not_met`); чужой объект — 404 |
| `GET /api/v1/access/explain?administrator=&...` | `access.bindings.view` | Решение для другого администратора: роль, привязка, причина |
| `GET /api/v1/admin/administrators/{id}/bindings` | `access.bindings.view` | Привязки с историей и состоянием (active / scheduled / expired / revoked) |
| `POST /api/v1/admin/administrators/{id}/bindings` | `access.bindings.manage` + пароль | allow / deny, для роли или всех ролей, для части разрешений, со сроком и условиями. allow — только в пределах своих прав и области (В3), глобальный allow — защищённая операция, себе — нельзя |
| `POST /api/v1/admin/bindings/{id}/revoke` | `access.bindings.manage` + пароль | Отзыв с причиной |
| `POST /api/v1/admin/roles`, `PUT /api/v1/admin/roles/{code}`, `POST /api/v1/admin/roles/{code}/archive` | `roles.custom.manage` + пароль | Пользовательские роли |

`/check` и `/explain` — GET, поэтому режим «только чтение» для Viewer не пришлось ослаблять. Все изменения пишутся в `audit_logs` (`access.binding.allow|deny|revoke`, `role.custom.create|update|archive`).

## Поведение, изменившееся для пользователей

- **Расхождение, найденное на этапе 2, принято** (рекомендация согласована): запись без места (инцидент, задача, политика всей компании) требует одной роли домена `all`. Человек с IT-ролью и Viewer больше не может назначать такие задачи, а человек с IT- и OT-ролями одновременно больше не считается имеющим «полный» обзор (`full`) — списки при этом те же, проверено.
- Всё остальное для всех 8 ролей и наборов областей — как в 1.12.0 (регрессионная матрица на замороженной копии `rbac.py`).

## Тесты

| Набор | Результат |
|---|---|
| `test_access_api.py` | 13 — deny сильнее наследования и отзыв, история (DELETE/UPDATE запрещены триггером), Super Admin без deny, глобальный allow = защищённая операция, повторный пароль, область одной роли, условия и сроки, подсети, жизненный цикл пользовательской роли, только Super Admin создаёт роли, делегирование (В3) |
| `test_migration_1_13.py` | 2 — обновление базы 1.12.0 с данными: права ролей не уменьшились, грант остался простым allow, старый API по-прежнему заменяет гранты, опасных прав у системных ролей нет, обновлённая база = новая установка по столбцам и матрице |
| `test_access_regression.py` | 5 — новый `rbac` против замороженного 1.12.0 (8 ролей + 28 пар × 9 наборов × 43 разрешения × 14 узлов, плюс `*_ok`/`*_visible`, плюс реальная БД) |
| `test_permission_registry.py` | 16 — реестр = миграции 1.10.0 и 1.13.0 = `schema.sql` = БД |
| Весь набор Central | 570 пройдено, **те же 23** старых падения, новых нет |

Ручная проверка: `schema.sql` на пустой базе и `schema.sql` 1.12.0 + миграция дают 62 разрешения и версию 1.13.0.

## Риски и ограничения

- Новый код API требует `migrate.py` до перезапуска (как и раньше для 1.10.0); `rbac` на 1.12.0 работает, но маршруты пользовательских ролей и привязок — нет.
- `require_security_key` и `approval` в условиях принимаются и хранятся, но выполнимы только после этапа 11 (контекст запроса пока не знает о подтверждении ключом и об одобренных привязках) — до тех пор такие привязки не действуют (fail closed).
- Узлы уровней БД принимаются схемой, но API отвечает `level_not_available` до этапа 10.
- `audit.view`/`users.view` и другие платформенные права по-прежнему не зависят от области — как в 1.12.0; отнять их можно deny на `global`.
