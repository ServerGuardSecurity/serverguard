# Две встроенные роли: Super Administrator и Viewer (1.19.0)

> Дата: 2026-12-31. Ветка `feature/two-builtin-roles`. Предыдущая модель: [access-control-plan.md](access-control-plan.md) (8 системных ролей, 1.10.0–1.18.0).

С версии схемы **1.19.0** в ServerGuard две встроенные роли:

| Роль | Как определяется | Что может |
|---|---|---|
| **Super Administrator** | только колонка `users.is_super_admin` (защищённая операция `administrator.promote_super`); назначить обычным способом нельзя | всё, как раньше; все защиты опасных операций сохранены |
| **Viewer** | системная роль `viewer`, назначается с привязками доступа | только смотреть, и только в своих привязках (allow/deny, периоды, условия) |

Остальные шесть ролей (`security_admin`, `infrastructure_admin`, `ot_admin`, `operator`, `maintenance_support`, `auditor`) **выведены из системы**: в БД это архивные пользовательские роли (`is_system = FALSE`, `archived_at`), их назначения недействительны (`sg_role_is_valid`), назначить их снова нельзя ни через API, ни через функции БД, а пользовательскую роль с таким кодом создать нельзя (`retired_role`). Механизм пользовательских ролей Super Administrator остался прежним, отдельного механизма авторизации не добавлено.

## 1. Инвентаризация: где были старые роли

### Роли и разрешения
- 8 системных ролей: `migration_1.10.0_roles.sql`, `modules/postgresql/schema.sql`, старые сиды `002_admin_invitations.sql`, `003_fixed_serverguard_roles.sql` (история, на новую установку не влияют).
- Матрица прав: `permission_registry.py` (`SYSTEM_ROLES_1_10`, `ADDED_1_13`, `ADDED_1_16`, `SYSTEM_ROLES`), миграции 1.10.0, 1.13.0, 1.16.0.

### Backend-проверки
| Файл | Что там было |
|---|---|
| `rbac.py` | `load_roles`, домены `it/ot` (OT/Infrastructure Admin), `MANAGEMENT_FIELDS` |
| `access_model.py` | `decide`: от кода роли не зависит (только права, домен, привязки) — не менялся |
| `request_guard.py` | отказ всем «только смотрящим» (Viewer, Auditor) в изменяющих запросах — сохранён как есть |
| `roles_api.py` | `WORKSPACES` и `HIDDEN` для 8 ролей, разделы клиента |
| `auth_api.py` | особый срок для `maintenance_support` при приглашении, выбор окна при входе |
| `notifications.py` | `ROLE_CATEGORIES` для 8 ролей |
| `viewer_api.py` | API только для read-only (Viewer, Auditor) |
| `access_requests_api.py`, `admin_management_api.py`, `auth_api.py` | выбор роли по коду из `roles` (`archived_at IS NULL`) |

### API endpoints, которые зависели от ролей
`GET /api/v1/auth/workspace`, `GET /api/v1/admin/roles`, `POST /api/v1/admin/administrators/{id}/roles`, `POST /api/v1/admin/invitations`, `POST /api/v1/access/requests`, `GET /api/v1/viewer/*`, а также все маршруты через `rbac.authorizer` (проверяют права, не коды ролей).

### Таблицы БД
`roles`, `role_permissions`, `permissions`, `user_roles`, `admin_access_grants` (привязки к назначению), `access_requests` (`role_id`), `admin_invitations`, `audit_logs`.

### Desktop
| Файл | Что там было |
|---|---|
| `common/workspace.cpp` | названия 8 ролей и их рабочих мест |
| `super_admin/access/administratorsview.cpp` | колонки по 8 ролям |
| `super_admin/access/administratormanager.cpp` | выбор из 7 ролей при создании администратора |
| `super_admin/workspace/rolesview.cpp` | фильтр и назначение из 8 ролей |
| `super_admin/workspace/auditview.cpp` | фильтр журнала по ролям |
| `super_admin/access/accessrequestsview.cpp` | роли для запроса временного доступа |
| `super_admin/settings/emailsettingsview.cpp` | названия ролей получателей почты |
| `viewer/responsibleview.cpp` | названия ролей ответственных |
| `auth/login/loginwindow.cpp`, `auth/invitation/invitationwindow.cpp` | `viewer` → `ViewerWindow`, остальные → `MainWindow` (не менялось) |
| `tests/access_test.cpp`, `tests/operations_test.cpp` | роли в тестах клиента |

## 2. План миграции и что сделано

1. **Резервная копия**: `migrate.py` перед обновлением делает `pg_dump` в `/var/backups/serverguard` (как для всех версий); `migrate.py --check` прогоняет миграцию и откатывает транзакцию.
2. **Миграция `migration_1.19.0_two_roles.sql`** (одна транзакция; тот же блок добавлен в конец `schema.sql` для новых установок):
   - Viewer получает только права, которые ничего не меняют: + `security.ports.view`, `ssh.sessions.view`, `servers.operations.view`. Без `infrastructure.connection.view`.
   - Для каждого действующего назначения одной из шести ролей:
     - Super Administrator → назначение отзывается (он и так может всё);
     - удалённый пользователь → назначение отзывается;
     - остальные → **одно** назначение Viewer (существующее действующее или новое; срок: от самого раннего начала до самого позднего конца, без конца — если хоть одна роль была без конца).
   - Привязки отозванных назначений **копируются** на назначение Viewer (тот же узел, allow/deny, права, условия, период), старые строки отзываются с причиной. Привязки — история: их нельзя менять, только отзывать. Allow, ограниченный правами, которых у Viewer нет, не переносится (он бы ничего не давал); deny переносится всегда.
   - Ожидающие заявки на доступ к выведенной роли отменяются.
   - Шесть ролей становятся архивными пользовательскими ролями.
   - Что сделано с кем — в таблице `role_migration_1_19` (только в базе). В журнале аудита `role.migrated` (итог для человека) и одна запись `role.retired`; ни та, ни другая не называет старые роли.
   - Ничего не удаляется: пользователи, их id, история назначений, привязок и аудита остаются. Никому не выдаются права, которых у него не было: Viewer — только просмотр, и только там, где человек и так мог смотреть.
3. **Backend**: реестр прав (`SYSTEM_ROLES` = 2 роли, `SYSTEM_ROLES_1_18` — история для тестов старых миграций, `RETIRED_ROLES`), `roles_api` (рабочие места, разделы окна Viewer `viewer_sections`), уведомления (Viewer получает безопасность и состояние своих серверов; пользовательская роль — по своим правам), приглашения (общий срок роли из `roles.max_days` вместо особого случая), выбор окна при входе.
4. **Desktop**: новое окно Viewer, выбор ролей в окне Super Admin (Viewer + пользовательские роли из каталога). Названий шести старых ролей в программе нет совсем, даже в переводах.
   Везде, где роль выбирают («Создать администратора», мастер «Новый администратор», «Назначить роль»), в списке две роли: «Главный администратор» и «Наблюдатель» (в русском переводе Super Administrator везде называется «главный администратор»). Главного администратора по-прежнему делает только защищённая операция `administrator.promote_super` (ключ, второй главный администратор, 24 часа), и только для того, кто уже зарегистрировался. Поэтому приглашение с `role_code=super_admin` создаёт учётную запись Viewer **без доступа** и отвечает `promotion_required: true`; программа объясняет, что после регистрации нужно нажать «Назначить главного администратора». Вместе с ним нельзя передать доступ, другие роли, исключения или срок (`invalid_role_combination`), пригласить так может только главный администратор. В «Назначить роль» выбор «Главный администратор» сразу открывает эту защищённую операцию. Проверка: `test_two_roles.py::test_a_super_administrator_is_invited_without_any_access`.
5. **Старые роли нигде не показываются.** В базе они остаются архивными записями: на них ссылается история назначений, удалить их нельзя, не сломав историю. Но ни один ответ Central их не отдаёт (`permission_registry.retired_words` — роли из шести, которые в этой базе в архиве):
   - история ролей человека, его привязки и заявки на доступ: строки старых ролей не показываются (миграция их отозвала, действующие копии перенесены на Viewer);
   - журнал аудита и его выгрузка: коды и названия старых ролей убраны из `roles`, `details` и `resource_id`, сама запись остаётся;
   - текущая роль человека, приглашение, получатели почты: архивная роль не считается.
   Проверка: `test_two_roles.py::test_no_answer_shows_a_retired_role` записывает историю со старыми ролями и проходит по всем GET-адресам Central.

## 3. Viewer

### API (`viewer_api.py`, только GET)
| Endpoint | Что даёт |
|---|---|
| `GET /api/v1/viewer/servers` | серверы в привязках: место (ЦОД, зона, сеть, группа), ОС, агент и его версия, связь, % памяти и диска |
| `GET /api/v1/viewer/servers/{id}` | сервер подробно: система, агент и модули, что собирается, открытые порты (если есть `security.ports.view` на этом сервере) |
| `GET /api/v1/viewer/servers/{id}/metrics?hours=` | история показателей, не больше 360 точек |
| `GET /api/v1/viewer/events` | события с фильтрами: `server`, `category`, `severity`, `source` (агент/Central/соседи), `since`/`until`/`days`, `search`, страницы |
| `GET /api/v1/viewer/events/{id}` | событие полностью |
| `GET /api/v1/viewer/security` | по серверам: события по критичности, проблемы модулей, открытые порты, последние серьёзные предупреждения |
| `GET /api/v1/viewer/agents` | агенты, версии, модули, есть ли обновление |
| `GET /api/v1/viewer/updates` | установленные версии, опубликованная версия, история смены версий (по heartbeat) |
| `GET /api/v1/viewer/administrators` | кто отвечает за видимое (только действующие allow-привязки) |

Каждый объект проверяется тем же `access.allows(...)`, что и весь API. Сервер вне доступа и несуществующий сервер дают одинаковый ответ 404. Показатели, которые агент не собирает (CPU, сеть, процессы, службы, файловые системы — сейчас агент шлёт только память, корневой диск, ОС), помечаются `not_collected`, а не выдумываются. Модуля уязвимостей пока нет: API так и говорит (`vulnerabilities.available = false`).

### Окно `ViewerWindow`
Отдельное окно (не `MainWindow`), разделы: Overview, Servers, Server Details, Events, Monitoring, Security, Map, Agents, Updates, Reports, Profile. Какие из них видны, решает Central (`viewer_sections` из `/auth/workspace`). Административных кнопок нет; страница обновляется, пока она открыта (раз в 30 с и по кнопке «Обновить»). Карта отправляет только GET.

### Что Viewer не может
Всё, что меняет: `request_guard.py` отклоняет любой изменяющий запрос человека без единого изменяющего права до маршрута (кроме своего входа, push и «прочитано»). Подтверждать тревоги нельзя.

## 4. Найдено и исправлено по дороге (утечки данных подключения)
- `/api/v1/infrastructure/servers` и списки групп отдавали `management_ip` и `public_ip` без `infrastructure.connection.view` — теперь скрыты (`rbac.MANAGEMENT_FIELDS`).
- Карта (`/infrastructure/map`) отдавала адрес сервера — теперь только при `infrastructure.connection.view` на этом сервере.
- `/ssh/bastions` отдавал адрес, порт и логин bastion любому с `infrastructure.view` — теперь только при `infrastructure.connection.view`.
- Журналы SSH-сессий и операций отдавали учётную запись на сервере и адрес Desktop — теперь только владельцу и при `infrastructure.connection.view`.
- «Ответственные» учитывали отозванные привязки и deny как зону ответственности.
- События Viewer фильтровались по `infrastructure.view`, а не по `security.events.view`: deny на события не действовал. Новый API проверяет именно право на события.

## 5. Проверка безопасности
`installer/tests/test_two_roles.py` (на реальном состоянии 1.19.0) — по пунктам ТЗ:
1. сервер вне области не отдаётся (`/viewer`, `/infrastructure`, агент, телеметрия), deny сильнее allow, без привязок — пусто;
2. данных подключения нет ни в одном ответе Viewer (адреса, порт, логин, URL);
3–4. 22 изменяющих запроса напрямую — все `403 not_permitted`;
5. события чужих серверов не отдаются (список, подробности, фильтр по чужому серверу, `/admin/events`), deny на `security.events.view` скрывает события;
6. журналы через другие endpoints: аудит, экспорт, инциденты, политики, администраторы, заявки, БД, операции — 403; журналы операций и SSH — только своего доступа;
7. свои настройки уведомлений ничего не дают, права и `read_only` прежние;
8. Super Administrator имеет все права и разделы;
9. последний Super Administrator не может заблокировать или удалить себя, Viewer — тоже.

`installer/tests/test_migration_1_19.py` — миграция на базе 1.18.0 с людьми: аккаунты и id те же, Super Admin остался, остальные — Viewer с той же областью (allow и deny), временная роль → временный Viewer, удалённые и истёкшие ничего не получают, заявка отменена, у всех мигрированных права ровно Viewer.

`installer/tests/test_permission_registry.py::Migration119Test` — миграция = реестр, Viewer только читает и не видит подключение, шесть ролей выведены, `schema.sql` и `migrate.py` содержат 1.19.0, миграция не трогает `is_super_admin`.

Остальные интеграционные тесты используют шесть старых ролей как готовые наборы прав: решение `decide` от кода роли не зависит, поэтому `CentralTest` по умолчанию возвращает их из архива как пользовательские роли (`RETIRED_ROLES_AS_CUSTOM`). Тесты состояния 1.19.0 это выключают.

### Результат прогона (2026-12-31, PostgreSQL 18.7)
| Набор | Результат |
|---|---|
| `pytest installer/tests` против PostgreSQL | 626+ пройдено; падают только те же 18 тестов и 5 подтестов `[auditor]`, что падали на исходном коммите 8ff0e91 до начала работы (`test_protected_operations`, `test_security_keys`, `test_agent::test_one_failing_module_does_not_stop_others`) |
| новые `test_two_roles.py`, `test_migration_1_19.py`, `Migration119Test` | все пройдены |
| `ctest` (Qt): `sshidentity`, `secureconfig`, `access`, `viewer` (новый), `terminal` | 5/5 |

Из-за того, что у Viewer стало больше прав на просмотр, изменились три старых теста. Правило «не больше своего» (В3) теперь требует от приглашающего и одобряющего прав `security.ports.view`, `ssh.sessions.view`, `servers.operations.view`. Viewer видит открытые порты своего сервера. У выведенных ролей больше нет собственных рабочих мест.

## 6. Обновление
```
cd /opt/serverguard/installer/fastapi
sudo .venv/bin/python migrate.py --check   # попробовать и откатить
sudo .venv/bin/python migrate.py           # pg_dump, затем 1.19.0
```
Отката 1.19.0 скриптом нет (как и для 1.10.0+): при необходимости восстанавливается резервная копия, сделанная `migrate.py`.
