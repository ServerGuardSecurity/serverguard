# ServerGuard — Unified Access Control & Remote Administration
## Этап 1: исследование и архитектурный план

> Статус: **выполнен** (2026-12-28), этапы 1–12. Отчёты: [этап 2](access-control-stage2.md) … [этап 12 и итог](access-control-stage12.md). Нумерация миграций в реализации: 1.13.0 доступ, 1.14.0 SSH-сессии, 1.15.0 bastion и CA, 1.16.0 операции, 1.17.0 БД, 1.18.0 запросы доступа (§4 ниже — исходный план).
> Ветка, на которой проводилось исследование: `feature/agent-relay-events` (схема БД 1.12.0).

### Принятые решения (по §9)

| # | Решение |
|---|---|
| В1 | Уровень между Network Zone и Server Group — существующая таблица `network_subnets`; nullable `server_groups.network_subnet_id`, `servers.network_subnet_id`. В API и коде уровень называется **`subnet`** (не «network», чтобы не путать с зонами, которые в API уже называются networks) |
| В2 | Deny всегда сильнее; allow ниже запрещённого узла не действует |
| В3 | Создают администраторов Super Admin и обладатели `users.invite`, назначая **не больше своих разрешений и не шире своей области** |
| В4 | Матрица §5, но **опасные права** (SSH, sudo/privileged, изменение и восстановление БД, установка агента, управление ролями и правами) системным ролям, кроме Super Admin, автоматически **не выдаются** — только через пользовательские роли |
| В5 | SSH User CA делается — этапом 7, сразу после Bastion |
| В6 | БД на первом этапе — через `exec` клиента СУБД на сервере |
| В7 | libvterm: на Linux — пакет `libvterm-dev` (0.3.3 в Ubuntu) через `pkg-config`, как libssh; на Windows — vcpkg (classic mode, `x64-mingw-dynamic`, как libssh и OpenSSL). Если в используемом baseline vcpkg порта нет — overlay-port в репозитории (остаёмся в соглашениях vcpkg), не копия исходников в дерево. Проверяется в начале этапа 6 |
| В8 | Пользовательские роли (`roles.is_system = FALSE`) входят в это ТЗ — главный критерий успеха. Модель (этап 2) их поддерживает с самого начала |

---

## 0. Коротко

1. RBAC в ServerGuard уже работает и держится на сервере: 8 системных ролей, 43 разрешения в `permissions`/`role_permissions` (их пишут только миграции), назначения с периодом действия и историей (`user_roles`), области доступа `admin_access_grants`, домены IT/OT, единая проверка `rbac.Access`. **Всё это переиспользуется. Новых таблиц ролей не будет.**
2. Главный пробел — **область доступа задаётся на пользователя, а не на назначение роли**. Сейчас нельзя сказать «Operator в ДЦ-1 и Viewer во всём остальном». Нет явного запрета (deny), исключений, условий, уровней ниже сервера (БД, схема) и уровня «Network» между зоной и группой.
3. Предлагаю **расширить `admin_access_grants`**, а не создавать параллельную таблицу: строка получает необязательную привязку к назначению роли, эффект `allow|deny`, срок и условия. Все существующие строки сохраняют прежний смысл без изменений данных.
4. SSH остаётся **прямым Desktop → сервер** (или Desktop → bastion → сервер). Central только решает «можно ли» и ведёт аудит; трафик через Central и Relay не идёт. Для настоящей серверной проверки прав на SSH предлагаю (отдельным этапом) **короткоживущие SSH-сертификаты пользователей, подписанные Central**: закрытый ключ остаётся на компьютере, Central получает только открытый.
5. Терминал: в зависимостях нет эмулятора терминала. libssh 0.10+ (локально 0.11.3) уже умеет PTY/shell. Рекомендую **libvterm (MIT) + свой `TerminalWidget` на Qt**; QTermWidget не подходит (нет Windows, GPL, рассчитан на локальный pty).
6. Agent Relay v2 не затрагивается: по его архитектуре (D3, принцип 3) в протоколе нет команд, и управление агентами через Relay **не добавляется**. Управление агентами идёт через существующий heartbeat-канал Central → агент.

---

## 1. Что уже есть

### 1.1. Роли (миграция 1.10.0, `migration_1.10.0_roles.sql`)

| Код | Название | Домен | `workspace_rank` | Особенности |
|---|---|---|---|---|
| `super_admin` | Super Administrator | all | 10 | Все разрешения. Делается только защищённой операцией (колонка `users.is_super_admin`), не через API ролей |
| `security_admin` | Security Administrator | all | 20 | Инциденты, политики, аудит, `users.view` |
| `infrastructure_admin` | Infrastructure Administrator | **it** | 30 | Вся не-OT инфраструктура, создание ДЦ |
| `ot_admin` | OT Administrator | **ot** | 40 | То же, только OT-зоны, без создания ДЦ |
| `operator` | Operator | all | 50 | Наблюдение, enroll агентов, обслуживание |
| `maintenance_support` | Maintenance / Support | all | 60 | `max_days = 30`: назначение обязано иметь срок; скрыты разделы map/assets |
| `auditor` | Auditor | all | 70 | Только чтение, `audit.view`, `audit.export` |
| `viewer` | Viewer | all | 80 | Только чтение; отдельное окно `ViewerWindow` |

`ROLE_PERMISSIONS` как словаря в коде больше нет: с 1.10.0 матрица живёт в `role_permissions`, а упоминания `ROLE_PERMISSIONS` остались только в комментариях (`infrastructure_api.py:14`, `super_admin/access/administratorsview.cpp:47`). Это нужно поправить в документации при реализации.

Разрешения (43, колонка `permissions.scoped` говорит, ограничено ли разрешение областью): `infrastructure.*` (view, connection.view, sites/networks/groups/servers.create, update, archive), `map.configure`, `agents.*` (view, enroll, configure, revoke), `security.*` (events/ports/incidents/policies/reports), `reports.infrastructure.view`, `audit.*`, `users.*` (view, invite, access.manage, roles.manage, block, sessions.manage, delete), `system.*`, `notifications.acknowledge`, `maintenance.*`.

Дополнительные места, где разрешения перечислены в коде (это и есть «реестр» сейчас — размазанный):

| Где | Что |
|---|---|
| `rbac.py: LEGACY` | 4 грубых разрешения 1.9.0 → новые коды |
| `rbac.py: READ_ONLY_PERMISSIONS` | что считается «только чтение» для `request_guard.py` |
| `roles_api.py: SECTIONS, WORKSPACES, HIDDEN` | какие разделы Desktop открывает какое разрешение |
| `operation_policy.py: ROUTES` | маршруты, требующие повторного ввода пароля |
| `operation_policies` (таблица) | уровни защищённых операций |
| `common/workspace.{h,cpp}` | Desktop: роли, разделы, `can()` |

### 1.2. Схема БД

- `schema.sql` — базовая схема новой установки, **включающая все миграции до 1.12.0** (одна транзакция, advisory lock).
- `migrate.py` — последовательные миграции `MIGRATIONS = [1.5.0 … 1.12.0]`, резервная копия перед записью, `--check` в транзакции с откатом, проверка прав роли `serverguard_app`. Откат поддерживается только до 1.6.0 (`rollback_1.7.0.sql`); ниже 1.10.0 — только из резервной копии.
- Таблицы, относящиеся к доступу: `users`, `roles`, `permissions`, `role_permissions`, `user_roles` (история, удалять нельзя, менять можно один раз — отзыв; триггер `sg_user_roles_rules`), `admin_access_grants`, `admin_invitations`, `sessions` (`confirmed_at`), `security_keys`, `protected_operations` + `operation_approvals` + `operation_history`, `operation_policies`, `audit_logs` (только INSERT для приложения, `sg_audit_request`).
- Неиспользуемые таблицы базовой схемы (риск R14): `organizations` используется одной bootstrap-организацией; `vpn_access_policies` (уже содержит `user_id`, `role_id`, `action allow|deny`), `api_tokens.scopes`, `user_mfa`. **Не переиспользовать `vpn_access_policies` для RBAC** — у неё другая предметная область (CIDR/порты WireGuard).

### 1.3. Аутентификация и авторизация Central

- Токен: собственный HMAC-SHA256 (`issue_token`/`read_signed_token`), полезная нагрузка `sub`, `sid`, `exp`; на каждом запросе `verify_token` сверяет сессию в БД (активна, не истекла, пользователь активен, `must_change_password`), считает `confirmed` (пароль введён недавно).
- `rbac.authorizer` → `build_access`: из БД читаются пользователь, действующие роли (`sg_role_is_valid`), гранты, дерево. **Клиент ничего не сообщает о своих правах** — это уже соответствует требованию «проверка только на сервере».
- `request_guard.py` (middleware): Idempotency-Key, отказ «только чтение» для всех изменяющих запросов, повторный ввод пароля для маршрутов `operation_policy.ROUTES`.
- Отказы с кодами (`permission_denied`, `scope_denied`, `role_expired`, …), объект вне области → **404**, а не 403. Отказы пишутся в аудит `access.denied` (с ограничением частоты).
- Правило «роли не складываются»: разрешение на объекте действует только через роль, чей домен этот объект содержит (`Access.allows`).
- Создание администратора: `POST /api/v1/admin/invitations` — **только Super Administrator** (`require_super_admin`), одна роль + список грантов + срок роли; одноразовая ссылка. Разрешение `users.invite` в БД есть, но этот маршрут его не использует.

### 1.4. Иерархия инфраструктуры

```text
organization ─ data_centers ─ network_zones (zone_type IT|OT|DMZ|MANAGEMENT|OTHER)
                                 ├─ network_subnets (CIDR, VLAN)      ← не участвует в доступе
                                 ├─ server_groups (network_zone_id)
                                 └─ servers (network_zone_id, server_group_id NULL, data_center_id)
                                       └─ server_agents (1:1)
```

- **В API и Desktop «network» = `network_zones`** (`/api/v1/infrastructure/networks`, `infrastructure.networks.create`). Уровня «Network» между зоной и группой из ТЗ сейчас нет; ближайшее — `network_subnets`, но сервер к подсети не привязан.
- Сервер хранит денормализованные `data_center_id`, `network_zone_id`; группа необязательна.
- Подключение: `servers.management_ip/port/username/url`; поля скрываются без `infrastructure.connection.view`.
- Баз данных и схем как объектов в модели нет (есть только `server_type = 'database'`).

### 1.5. Agent и регистрация серверов

- Агент — Python без зависимостей, systemd, root. Канал с Central: только исходящий HTTPS `POST` (enroll, heartbeat, telemetry, security-events, rotate-token), пин сертификата.
- Управление агентом уже идёт **через ответ на heartbeat**: `configuration` (модули, интервалы, `restart`), `certificate`, `watch`, `relay`. Разрешение — `agents.configure`, защита — `operation_policy` (`agent.configure`).
- Регистрация сервера: Desktop создаёт сервер через API → получает enrollment token (`agents.enroll`) → ставит агента **по SSH** (`super_admin/assets/installagent.cpp`). Отзыв агента — защищённая операция Super Administrator.

### 1.6. Agent Relay v2

- Доставка **только событий** через доверенных соседей: mTLS 1.3 (TCP 51821), Ed25519 identity на сервере, сертификат Relay CA (30 дней), содержимое шифруется для Central (X25519 + HKDF + AES-256-GCM), источник подписывает конверт, каждое звено — свою запись; обратно — только квитанции и подписанная конфигурация relay.
- Закрытые ключи: identity агента не покидает сервер; CA/Signer/Event Key — только на Central (`/etc/serverguard/relay`, `root:serverguard 0640`).
- Две копии `relay_crypto.py` (Central и агент), равенство проверяет `tests/test_relay_crypto.py`.
- **Для этого ТЗ:** relay не трогаем, не расширяем типы сообщений, не пускаем по нему SSH и команды. Новое разрешение на relay — только если понадобится разделить `agents.view` и управление relay (сейчас раздел `relay` открывается `agents.view`, изменения — `agents.configure`).

### 1.7. Desktop (Qt 6.12, C++17)

- Окна: `StartWindow` → `LoginWindow` → `MainWindow` (`super_admin/window`) или `ViewerWindow` (`viewer/`). Разделы `MainWindow` добавляются `addSection()` и показываются по `Workspace` (`GET /api/v1/auth/workspace`): `sectionButtons_`, `applyWorkspace()`.
- Контроллер явно один — `OverviewController`; остальные view получают JSON из `ApiClient` напрямую. Модели Qt Model/View отдельным слоем нет.
- `ApiClient` (один `QNetworkAccessManager`, пин, `X-Request-ID`, `Idempotency-Key`, повтор после `confirmation_required`), `AuthSession` (access/refresh в памяти).
- `Workspace::can()` — только для показа кнопок; в комментарии прямо сказано, что ничего не защищает. Правильно.
- Администраторы: `AdministratorManager` (1800 строк) — диалог создания (одна большая форма `showCreateDialog`, ~400 строк), дерево областей `buildAccessTree`/`collectGrants`, карточка, диалог доступа; `RolesView` — назначения и история.
- Адаптивности нет: фиксированные `.ui` (`mainwindow.ui`, `registrationwindow.ui` и др.), тема `common/theme/theme.qss`.

### 1.8. SecureConfig и хранение учётных данных

- `SecureConfig`: файлы `SGCFG2` — AES-256-GCM, ключ файла защищён `KeyProtector` (DPAPI на Windows, QtKeychain на Linux), метод защиты под тегом GCM; `SGCFG1` читается и переписывается; открытый/изменённый файл не принимается.
- Файлы: `central_config.dat` (адрес и отпечатки, без паролей/токенов), `ssh_identity.dat` (закрытый Ed25519 программы), `ssh_hosts.dat` (подтверждённые ключи хостов), `ssh_access.dat` (метод входа и путь к ключу, без секретов).
- Пароли и парольные фразы не сохраняются; Central их не получает (`infrastructure_api.py` это декларирует).

### 1.9. SSH в Desktop

- `SshClient` (libssh): проверка ключа хоста **до** отправки секрета, ключ программы → пароль, `exec()` команд, `sudo`, `authorizeIdentity` (ключ ставится с `no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc`). `SshChannel` — канал команды, `SshHostKey`, `SshIdentity`, `SshAccess`, `SshKeyView`, `ConsoleWindow` (лог шагов, не терминал).
- Нет: PTY/интерактивного shell, терминала, bastion/ProxyJump, проброса портов, пула сессий, аудита SSH-сессий в Central.
- Зависимости CMake: Qt6 (Core, Gui, Widgets, Network, Test), OpenSSL 3, libssh ≥ 0.10 (vcpkg на Windows, pkg-config на Linux), Qt6Keychain (Linux), Windows WebAuthn.

### 1.10. Тесты

- Central: `installer/tests/` (pytest, в т.ч. `test_roles.py`, `test_viewer_guard.py`, `test_viewer_role.py`, `test_invitations.py`, `test_protected_operations.py`, `test_relay_*`).
- Desktop: `tests/operations_test.cpp`, `secureconfig_test.cpp`, `sshidentity_test.cpp` (QtTest).
- Новые тесты будут добавляться отдельными файлами; существующие не правятся.

---

## 2. Что переиспользовать, что расширить, что создать

| Компонент | Решение |
|---|---|
| `roles`, 8 системных ролей, `role_permissions` | **Переиспользовать** без изменений состава. Новые разрешения добавляются миграцией и раздаются системным ролям явно (см. §5). Пользовательские роли — `roles.is_system = FALSE`, отдельный этап |
| `permissions` | **Расширить** колонками метаданных реестра (§5.1) |
| `user_roles` | **Переиспользовать** (период, причина, отзыв, история уже есть) |
| `admin_access_grants` | **Расширить**: привязка к назначению, `effect`, срок, условия, новые уровни (§4) |
| `rbac.Access` / `build_access` | **Расширить**: оценка по назначениям, deny, условия, новые уровни. Сигнатуры `allows`, `allows_anchor`, `*_ok`, `*_visible` сохраняются — все маршруты продолжают работать |
| `request_guard.py`, `operation_policy.py` | **Переиспользовать**; новые маршруты добавляются в списки |
| `protected_operations` | **Переиспользовать** для критичных изменений доступа (выдача роли с высоким риском, deny на Super Admin запрещён вовсе) |
| `audit_logs` / `sg_audit_request` | **Переиспользовать**; новые действия `access.*`, `ssh.session.*`, `db.*` |
| `Workspace` (Desktop) | **Расширить** в `AccessContext` (обратно совместимо с `known = false`) |
| `SshClient`, `SshHostKey`, `SshIdentity`, `SshAccess` | **Переиспользовать**; добавить PTY-канал и jump-транспорт |
| `AdministratorManager::showCreateDialog` | **Заменить** мастером (`QWizard`-подобный), старую форму оставить до перехода |
| `vpn_access_policies`, `api_tokens.scopes` | Не трогать |
| Agent Relay v2 | Не трогать |

---

## 3. Модель доступа: Role / Scope / Conditions

### 3.1. Сущности

```text
Subject (users.id)
  └── Assignment (user_roles)           роль + период + причина + отзыв    [есть]
        └── Binding (admin_access_grants) узел scope + effect + срок + conditions [расширить]
Role (roles) ── Permission (permissions, role_permissions)                  [есть]
Scope node: (scope_type, target_id) в дереве уровней §3.2
Conditions: проверяемые сервером предикаты контекста запроса §3.4
```

- **Binding с `user_role_id IS NULL`** — «на пользователя»: действует для всех его назначений. Это ровно нынешний смысл всех существующих строк.
- **Binding с `user_role_id = X`** — действует только для этого назначения роли.
- Если у назначения есть хотя бы один собственный allow-binding, пользовательские allow-binding для него **не применяются** (иначе нельзя сузить роль). Deny-binding пользователя применяются всегда.

### 3.2. Уровни scope

| # | `scope_type` | Таблица | Родитель | Есть сейчас |
|---|---|---|---|---|
| 0 | `global` | — | — | да |
| 1 | `organization` | `organizations` | global | таблица есть, в доступе нет |
| 2 | `data_center` | `data_centers` | organization | да |
| 3 | `network_zone` | `network_zones` | data_center | да |
| 4 | `subnet` | `network_subnets` | network_zone | нет (В1: добавляется nullable привязка групп и серверов) |
| 5 | `server_group` | `server_groups` | network (или zone) | да |
| 6 | `server` | `servers` | group / network / zone | да |
| 7 | `database_instance` | новая `managed_databases` | server | нет |
| 8 | `database` | новая `managed_database_objects` (kind=database) | instance | нет |
| 9 | `database_schema` | `managed_database_objects` (kind=schema) | database | нет |

Путь объекта `Path(o)` — список узлов от `global` до самого объекта. Для сервера без группы путь просто пропускает уровень группы; для объекта без `network` — уровень сети. Пропуски не являются ни разрешением, ни запретом.

Домен IT/OT (`roles.infrastructure_domain`) остаётся **дополнительным фильтром** к scope: он сужает, но никогда не расширяет.

### 3.3. Формальные правила разрешения

Запрос: субъект `u`, разрешение `p`, объект `o`, контекст `c` (время, IP клиента, сессия, подтверждение пароля/ключа, активная задача обслуживания и т.п.).

> Уточнено на этапе 2 (реализация — `installer/fastapi/access_model.py`, `decide`).

```text
0. Аутентификация: verify_token(u) и load_user(u) — иначе 401.
   p нет в реестре                                   → DENY unknown_permission.
1. Super Administrator (users.is_super_admin) → ALLOW. Deny-binding на Super Admin создать нельзя.
2. A := действующие назначения u (sg_role_is_valid) с p ∈ perms(role(a)).
       A пусто → DENY permission_denied (Central уточняет: role_expired / role_not_started / access_revoked).
3. Binding активен, если не отозван, starts_at ≤ now < expires_at и все его conditions истинны в c.
       Неактивный binding считается отсутствующим. Неизвестное или неверное условие никогда не истинно.
4. Для каждого a ∈ A:
       denies(a) = активные deny для p: пользователя (user_role_id IS NULL) и самого a;
       allows(a) = активные allow для p самого a, а если у a нет ни одного своего allow — allow пользователя;
       a заблокировано, если deny из denies(a) лежит на o или на любом предке o
           (явный deny сильнее наследования; allow ниже запрещённого узла не действует — В2);
       a разрешает, если не заблокировано, allow из allows(a) лежит на o или на предке o,
           и домен роли содержит домен o.
5. ALLOW, если разрешает хотя бы одно a. Разрешение, область и домен — из одного назначения.
6. Иначе DENY (deny by default): condition_not_met, если какой-то allow разрешил бы при выполненных
       условиях и нет deny; иначе scope_denied. Для объекта вне видимости Central отвечает 404.
```

Особые случаи (сохраняют ответы 1.12.0):

- **Разрешение без scope** (`scoped = FALSE`: `audit.view`, `users.invite`, …) не требует allow-binding — достаточно роли, как в 1.12.0. Отнять его может только deny на `global` (можно ограничить списком разрешений).
- **Запись, не привязанная к месту** (узел `global` или `organization` для scoped-разрешения: инциденты, задачи и политики всей компании) требует роль домена `all`: IT- или OT-роль на ней не действует.
- Узлы могут иметь несколько родителей (сервер лежит в группе, подсети, зоне и ДЦ); предки — все узлы, достижимые вверх.

Следствия:

- **Роли не складываются**: разрешение и область берутся из одного и того же назначения. Это строже 1.12.0 в одном месте — см. отчёт этапа 2, «Найденное расхождение».
- **Deny пользователя действует на все его роли**; deny, привязанный к назначению, сужает только эту роль (исключение внутри роли), другие роли пользователя он не трогает.
- **Исключение** «всё в ДЦ-1, кроме сервера X» = allow на `data_center:1` + deny на `server:X`.
- **Обратное исключение** («всё запрещено в зоне Z, кроме сервера Y») не выражается — намеренно, ради предсказуемости (В2). Нужно не запрещать зону, а выдать allow на нужные узлы.
- **Условие не превращается в запрет**: невыполненное условие делает binding неактивным. Условный deny действует только при выполненных условиях.
- **Видимость** (`*_visible`): предки доступного узла показываются в дереве (как сейчас), но не дают действий.
- **Детерминизм**: результат не зависит от порядка строк; при конфликте выигрывает deny.

Тесты — таблица истинности `installer/tests/test_access_model.py`, регрессия против 1.12.0 — `installer/tests/test_access_regression.py`.

### 3.4. Условия (Conditions)

JSONB в binding, **только из белого списка ключей**, проверяемого сервером при записи и при оценке; неизвестный ключ → binding отклоняется при сохранении (не молча игнорируется).

| Ключ | Пример | Источник проверки |
|---|---|---|
| `time_window` | `{"days":[1-5],"from":"08:00","to":"20:00","tz":"Europe/Kyiv"}` | часы Central |
| `client_networks` | `["10.10.0.0/16"]` | IP клиента (как пишет аудит; с учётом прокси — тот же `client_ip`) |
| `require_confirmation` | `true` | `sessions.confirmed_at` (уже есть) |
| `require_security_key` | `true` | `security_assertions` (уже есть, FIDO2 только Windows — риск R9) |
| `maintenance_task` | `"active"` | задача `maintenance_tasks` на этот сервер в статусе «в работе», назначенная `u` |
| `approval` | `"protected_operation"` | binding активируется только после подтверждения через `protected_operations` |

### 3.5. Временные права

- Уже есть: период назначения (`user_roles.starts_at/expires_at`), `roles.max_days`, отзыв.
- Добавляется: период binding (`starts_at/expires_at/revoked_at`), и **запрос временного доступа** (`access_requests`): пользователь просит роль/binding на срок с причиной, утверждающий с `users.access.manage` (или протоколом защищённой операции для высокого риска) подтверждает; утверждение создаёт обычные строки `user_roles`/`admin_access_grants` со сроком. Сама заявка — история (только дописывается).
- Истечение не требует фоновой задачи: проверка `NOW()` на каждом запросе (как `sg_role_is_valid`). Фоновая задача нужна только для уведомлений «скоро истечёт» и закрытия активных SSH-сессий (§7.4).

---

## 4. Схема таблиц (миграция 1.13.0 и далее)

Принцип: **только ADD**; ни одна строка существующих таблиц не удаляется и не меняет смысла; `schema.sql` дополняется тем же блоком; `migrate.py` получает новые пары в `MIGRATIONS`.

### 4.1. 1.13.0 — Access bindings (расширение `admin_access_grants`)

```sql
ALTER TABLE admin_access_grants
    ADD COLUMN public_id     UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    ADD COLUMN user_role_id  BIGINT REFERENCES user_roles(id) ON DELETE RESTRICT,  -- NULL: все роли пользователя
    ADD COLUMN effect        VARCHAR(8)  NOT NULL DEFAULT 'allow',                  -- allow | deny
    ADD COLUMN permissions   TEXT[],                                                -- NULL: все разрешения роли
    ADD COLUMN conditions    JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN starts_at     TIMESTAMPTZ,
    ADD COLUMN expires_at    TIMESTAMPTZ,
    ADD COLUMN reason        TEXT,
    ADD COLUMN revoked_at    TIMESTAMPTZ,
    ADD COLUMN revoked_by    BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD CONSTRAINT admin_access_effect_check CHECK (effect IN ('allow','deny'));
-- scope_type CHECK расширяется новыми уровнями (DROP/ADD CONSTRAINT с тем же именем).
-- Уникальный индекс idx_admin_access_unique заменяется на
--   (user_id, COALESCE(user_role_id,0), scope_type, COALESCE(target_id,0), effect) WHERE revoked_at IS NULL.
```

- Существующие строки: `effect='allow'`, `user_role_id NULL`, без срока → **поведение идентично 1.12.0**.
- Удаление строк: сейчас `PUT .../access` перезаписывает гранты (DELETE+INSERT). Для новых строк вводится отзыв вместо удаления (история); старый маршрут продолжает работать для строк «на пользователя без условий» — обратная совместимость с Desktop прошлой версии.
- Триггер: deny-binding для пользователя с `is_super_admin` запрещён; `user_role_id` должен принадлежать тому же `user_id`.
- Функция `sg_binding_is_active(binding)` — по аналогии с `sg_role_is_valid`.

### 4.2. 1.13.0 — Permission Registry (метаданные `permissions`)

```sql
ALTER TABLE permissions
    ADD COLUMN category     VARCHAR(32),
    ADD COLUMN risk_level   VARCHAR(8) NOT NULL DEFAULT 'low',   -- low|medium|high|critical
    ADD COLUMN is_read_only BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN scope_levels TEXT[],                               -- на каких уровнях имеет смысл
    ADD COLUMN introduced_in VARCHAR(16);
```

Источник истины — `installer/fastapi/permission_registry.py` (код, категория, риск, read-only, уровни, разделы Desktop). Миграция пишет те же значения; тест сверяет реестр с БД и с `READ_ONLY_PERMISSIONS`/`SECTIONS` (которые начинают читаться из реестра).

### 4.3. 1.14.0 — Запросы временного доступа

`access_requests(id, public_id, requester_id, target_user_id, role_id NULL, binding JSONB, starts_at, expires_at, reason, status pending|approved|rejected|cancelled|expired, decided_by, decided_at, decision_reason, created_user_role_id, created_grant_id)` + `access_request_events` (только дописывается). Высокий риск — через `protected_operations` (новые записи в `operation_policies`, напр. `access.grant.high`).

### 4.4. 1.15.0 — SSH: bastion и сессии

- `ssh_bastions(id, public_id, organization_id, name, host, port, username, host_key_fingerprint, network_zone_id NULL, data_center_id NULL, status, created_at, deleted_at)` — bastion как объект; **без паролей и ключей**.
- `servers.ssh_route` (`direct` | `bastion`, default `direct`) + `servers.ssh_bastion_id NULL`; по умолчанию — наследовать от зоны: `network_zones.ssh_bastion_id NULL`.
- `ssh_sessions(id, public_id, user_id, session_id, server_id, bastion_id NULL, route, login_user, client_ip, started_at, ended_at, end_reason, bytes_in, bytes_out, certificate_serial NULL)` — журнал, только дописывается/закрывается (по образцу `user_roles`).
- (Отдельный этап) `ssh_user_ca` — открытая часть CA в БД, закрытая — файлом на Central по образцу Relay CA (`/etc/serverguard/ssh-ca/`), выдача сертификатов логируется в `ssh_certificates(serial, user_id, server_id, principals, valid_after, valid_before, public_key_fingerprint)`.

### 4.5. 1.16.0 — Базы данных

- `managed_databases(id, public_id, server_id, engine postgresql|mysql|mariadb|mssql|other, port, display_name, version, status, deleted_at)`.
- `managed_database_objects(id, public_id, managed_database_id, parent_id NULL, kind database|schema, name, deleted_at)`.
- Учётные данные БД **на Central не хранятся** (как и SSH-пароли).

### 4.6. Порядок и откат

`1.13.0 → 1.14.0 → 1.15.0 → 1.16.0`, каждая — отдельный файл, отдельный `--check`, отдельная строка `schema_versions`. Откат каждой: `DROP` только добавленных объектов (новые таблицы/колонки/индексы), так как старые данные не менялись; для 1.13.0 — при условии, что не созданы deny/привязанные строки (скрипт отката это проверяет и отказывает).

---

## 5. Каталог разрешений

Существующие 43 кода сохраняются. Новые (предварительно; финал — в этапе реестра):

| Код | scoped | Риск | Назначение |
|---|---|---|---|
| `access.bindings.view` | нет | low | Видеть области/исключения других (сейчас — часть `users.view`) |
| `access.bindings.manage` | нет | high | Создавать allow/deny-binding (сейчас — `users.access.manage`; станет его детализацией, старый код остаётся алиасом) |
| `access.requests.create` | нет | low | Запрашивать временный доступ (выдаётся всем ролям, кроме Viewer) |
| `access.requests.approve` | нет | high | Утверждать запросы |
| `roles.custom.manage` | нет | critical | Пользовательские роли (только Super Admin; отдельный этап) |
| `ssh.connect` | да | high | Открыть интерактивную SSH-сессию с сервером |
| `ssh.connect.privileged` | да | critical | Вход под root / с sudo (principal `root` в сертификате) |
| `ssh.sessions.view` | да | low | Журнал SSH-сессий в области |
| `ssh.sessions.terminate` | да | medium | Завершить чужую сессию (по возможности: сигнал Desktop + истечение сертификата) |
| `ssh.bastions.manage` | да | high | Bastion-хосты |
| `agents.restart` | да | medium | Перезапуск агента (heartbeat `configuration.restart`) |
| `agents.update` | да | high | Обновление агента (Desktop по SSH) |
| `databases.view` | да | low | Видеть экземпляры/БД/схемы |
| `databases.manage` | да | high | Регистрировать/менять объекты БД в реестре |
| `databases.connect` | да | high | Подключаться (через SSH) |
| `databases.query.read` / `databases.query.write` | да | high / critical | Чтение / изменение данных |
| `databases.schema.manage` | да | critical | DDL |

Раздача системным ролям (без удаления существующих прав, решение В4): `super_admin` — все (как сейчас, CROSS JOIN). Остальным семи ролям автоматически добавляются **только неопасные** новые разрешения: просмотр (`ssh.sessions.view`, `databases.view`, `access.bindings.view` — тем, у кого есть `users.view`), `access.requests.create` (всем, кроме Viewer), `agents.restart` — Infrastructure/OT Administrator и Operator. Опасные разрешения (`ssh.*connect*`, `ssh.connect.privileged`, `databases.query.write`, `databases.schema.manage`, восстановление БД, `agents.update`/установка агента, `roles.custom.manage`, `access.bindings.manage`, `access.requests.approve`) системным ролям, кроме Super Admin, не выдаются: их дают пользовательские роли. Каждое разрешение в реестре помечено `dangerous`, и тест не даёт миграции выдать опасное разрешение системной роли.

---

## 6. API Central (новое; существующие маршруты не меняются)

| Метод и путь | Разрешение | Что |
|---|---|---|
| `GET /api/v1/access/permissions` | любая роль | Реестр разрешений (код, категория, риск, уровни, текст) |
| `GET /api/v1/access/scope-tree?levels=` | `users.view` / своё | Дерево узлов scope до нужного уровня |
| `GET /api/v1/auth/workspace` | любая роль | **Расширение** ответа: `assignments[]` с их bindings, `decisions_hint` — без удаления старых полей |
| `POST /api/v1/access/check` | любая роль | «Могу ли я p на o?» — для UI; ответ не является токеном и ничего не открывает |
| `POST /api/v1/access/explain` | `access.bindings.view` | Почему у пользователя X есть/нет p на o (какая роль/binding/deny/условие) |
| `GET /api/v1/admin/administrators/{id}/bindings` | `access.bindings.view` | Bindings с историей |
| `POST /api/v1/admin/administrators/{id}/bindings` | `access.bindings.manage`, пароль | Добавить allow/deny |
| `POST /api/v1/admin/bindings/{id}/revoke` | `access.bindings.manage`, пароль | Отозвать |
| `POST /api/v1/admin/invitations` | **расширение** (В3): Super Admin или `users.invite`, не больше своих прав и области | Мастер: несколько ролей, bindings на каждую, сроки |
| `GET/POST /api/v1/access/requests`, `POST /{id}/approve|reject|cancel` | `access.requests.*` | Временный доступ |
| `POST /api/v1/ssh/sessions` | `ssh.connect` на сервере | Разрешение на сессию: возвращает маршрут (direct/bastion, адреса, отпечатки ключей хостов) и `session_id`; пишет аудит. **Пароли/ключи не передаются** |
| `POST /api/v1/ssh/sessions/{id}/end` | владелец | Закрыть запись |
| `POST /api/v1/ssh/certificates` | `ssh.connect` (+`privileged`) | (этап SSH CA) Desktop шлёт **открытый** ключ, Central возвращает сертификат на 5–15 мин с principals по правам |
| `GET /api/v1/ssh/sessions` | `ssh.sessions.view` | Журнал |
| `GET/POST/PATCH /api/v1/ssh/bastions` | `ssh.bastions.manage` | Bastion |
| `POST /api/v1/infrastructure/servers/{id}/agent/restart` | `agents.restart` | Через heartbeat `configuration.restart` |
| `GET/POST/PATCH /api/v1/databases…` | `databases.*` | Реестр БД |

Все изменяющие маршруты — в `request_guard` (Idempotency-Key, read-only) и, где нужно, в `operation_policy.ROUTES`.

---

## 7. Desktop

### 7.1. Новые компоненты

| Компонент | Где | Ответственность |
|---|---|---|
| `PermissionManager` | `common/access/` | Кэш реестра `GET /access/permissions`, тексты, категории, риск |
| `AccessContext` | `common/access/` | Наследник/замена `Workspace`: роли, назначения, bindings, `can(p)`, `canOn(p, node)` — **только для UI**; при `known=false` ведёт себя как сейчас |
| `NavigationManager` | `super_admin/window/` | Регистрация разделов (вместо ручных `addSection` в `MainWindow`), видимость по `AccessContext`, история переходов, единые точки входа «открыть сервер/сессию/БД» |
| `AdaptiveLayout` | `common/ui/` | Брейкпоинты по ширине окна (компактный/обычный/широкий): сворачиваемая навигация, карточки в 1–3 колонки; без переписывания всех `.ui` сразу |
| `AdministratorWizard` | `super_admin/access/` | Шаги: личные данные → роли (несколько) → scope по каждой роли (дерево + deny-исключения) → условия/сроки → проверка (`/access/explain` на примерах) → приглашение |
| `SSHSessionManager` | `common/ssh/` | Запрос `POST /ssh/sessions`, построение маршрута (direct/bastion), жизненный цикл, лимиты, закрытие при истечении прав, отчёт `end` |
| `SshJumpTransport` | `common/ssh/` | Канал `direct-tcpip` через bastion + socketpair/поток → `SSH_OPTIONS_FD` второй сессии; **ключ хоста и bastion, и цели проверяется `SshHostKey`** |
| `SshPtyChannel` | `common/ssh/` | `ssh_channel_request_pty_size`, `request_shell`, `change_pty_size`, неблокирующее чтение в отдельном потоке |
| `TerminalWidget` | `common/terminal/` | Отрисовка экрана libvterm в `QAbstractScrollArea`, ввод, выделение/копирование, прокрутка, ресайз → PTY |
| `TerminalTabs` | `super_admin/terminal/` | Вкладки сессий, переподключение, предупреждение об истечении прав |
| `AgentManagementController` | `super_admin/assets/` | Вынос логики из `AgentControlPanel`: restart/configure/update |
| `DatabaseExplorer` | `super_admin/databases/` | Реестр БД, подключение через SSH (§7.3) |

Затрагиваемые существующие модули: `super_admin/window/mainwindow.{h,cpp,ui}` (навигация), `common/workspace.{h,cpp}`, `super_admin/access/administratormanager.cpp`, `administratorsview.cpp`, `workspace/rolesview.cpp`, `super_admin/assets/serverdetaildialog.cpp`, `agentcontrolpanel.cpp`, `viewer/viewerwindow.cpp` (только `AccessContext`), `common/sshclient.{h,cpp}` (доступ к сессии уже есть через `get()`), `CMakeLists.txt`, `translations/serverguard_ru.ts`.

### 7.2. SSH: Direct и Bastion

```text
Desktop ──(1) POST /api/v1/ssh/sessions──▶ Central      (только решение и аудит)
Desktop ◀─(2) route, host keys, session_id─ Central
Desktop ══(3) SSH═══════════════════════▶ Server                    [direct]
Desktop ══(3) SSH═▶ Bastion ══direct-tcpip══▶ Server:22             [bastion]
```

- SSH-трафик **никогда не идёт** через Central и Relay.
- Ключ хоста bastion и цели проверяется отдельно (`ssh_hosts.dat`), до отправки секретов.
- **Важно:** ключ программы ставится в `authorized_keys` с `no-port-forwarding` → на bastion `direct-tcpip` будет отклонён. Для bastion ключ нужно ставить с `permitopen="<цель>:22"` (или `restrict,port-forwarding,permitopen=…`) вместо `no-port-forwarding`. Это отдельная опция при добавлении ключа на bastion, по умолчанию прежняя.
- Встроенный ProxyJump libssh (`SSH_OPTIONS_PROXYJUMP`) **не использовать**: он проверяет ключ jump-хоста по `known_hosts`, в обход `SshHostKey`.

### 7.3. Базы данных

Канал — только SSH. Варианты:
1. `exec` клиента БД на сервере (`sudo -u postgres psql …`) — работает с нынешним ключом без проброса портов. **Рекомендуется для первого этапа.**
2. Локальный проброс порта (`direct-tcpip` к `127.0.0.1:5432`) — требует снять `no-port-forwarding` для этого ключа (`permitopen="127.0.0.1:5432"`). Позже, по согласованию.
Разделение `query.read/write/schema.manage` на стороне Desktop — только UI; серверная гарантия — роли самой СУБД (read-only пользователь БД). Без этого «read» не защищён — фиксируем как ограничение.

### 7.4. Как права на SSH проверяются на сервере

- Сейчас Desktop может войти по SSH на любой сервер, ключ хоста которого знает, независимо от RBAC: Central не участвует. Проверка `POST /ssh/sessions` без серверной стороны — **такая же «скрытая кнопка»**.
- Предлагаемое решение (отдельный этап): SSH User CA на Central. Агент/установщик кладёт открытый ключ CA в `TrustedUserCAKeys` и `AuthorizedPrincipalsFile` (`sg-<server public_id>`, `sg-root-…`). Desktop отправляет только **открытый** ключ, получает сертификат на минуты с principals по результату `rbac.decide`. Истечение прав = невозможность нового входа; активная сессия закрывается Desktop по таймеру и/или `ClientAliveInterval`+`ExpiredCertificate` проверка при переподключении.
- До этого этапа честно указываем: доступ по постоянному ключу программы остаётся «как сейчас» и RBAC его не ограничивает.

### 7.5. Выбор терминальной библиотеки

| Вариант | Лицензия | Windows | Через SSH-канал | Вывод |
|---|---|---|---|---|
| **libvterm** (+ свой виджет) | MIT | да (C99, без зависимостей) | да: байты канала → `vterm_input_write` | **Рекомендуется** |
| QTermWidget (LXQt) | GPL-2.0+ | нет | неудобно (рассчитан на локальный pty) | Нет |
| Свой парсер VT100/xterm | — | да | да | Дорого и рискованно (UTF-8, alt screen, мышь) |
| Встроенный web-терминал (xterm.js в QtWebEngine) | MIT | да | да | Тянет QtWebEngine (~100+ МБ), нет в зависимостях |

libvterm подключать через vcpkg, если порт есть в используемом baseline (проверить на этапе терминала), иначе — vendored в `third_party/libvterm` с фиксированной версией и лицензией.

---

## 8. Риски обратной совместимости

| # | Риск | Мера |
|---|---|---|
| C1 | Старый Desktop (1.12) пишет `PUT .../access` и перезаписывает гранты — удалит новые deny/привязанные строки | Старый маршрут трогает только строки `user_role_id IS NULL AND effect='allow' AND conditions='{}'`; остальное — только новые маршруты |
| C2 | Изменение `build_access` меняет решения существующих маршрутов | Новая логика без новых строк должна давать **те же** решения: регрессионный тест-матрица по `test_roles.py`-сценариям (новый файл, старые тесты не правим) |
| C3 | Производительность: `load_tree` на каждый запрос + новые уровни (БД/схемы) | Загрузка уровней ниже сервера только когда запрос о них; кэш дерева на запрос; индексы по `(user_id) WHERE revoked_at IS NULL` |
| C4 | Термин «network» = зона в API/Desktop; ТЗ вводит отдельный «Network» | Не переименовывать маршруты; новый уровень называется `subnet` (решение В1) |
| C5 | `users.invite` есть в БД, но приглашение только для Super Admin | Расширение по согласованию; иначе — эскалация (Security Admin не должен приглашать с правами выше своих: правило «нельзя выдать больше, чем имеешь, и шире своей области») |
| C6 | Новые разрешения у системных ролей = расширение прав действующих пользователей после обновления | Явный список в миграции, описание в release notes; `ssh.connect` для `maintenance_support` — только через binding с условием |
| C7 | `no-port-forwarding` в `authorized_keys` ломает bastion и проброс БД | Отдельный режим установки ключа на bastion; по умолчанию без изменений |
| C8 | Relay v2: случайная зависимость от новых разрешений (раздел `relay` по `agents.view`) | Не менять; тесты relay не трогаем |
| C9 | `schema.sql` и миграции расходятся | Каждая миграция дублируется в `schema.sql` (как принято), тест «новая установка == обновлённая» |
| C10 | Откат ниже 1.10.0 уже невозможен; 1.13+ должны откатываться | Скрипты `rollback_1.13.0.sql` и т.д. с проверкой, что новых данных нет |
| C11 | Desktop-клиент старее Central: новые поля ответа `workspace` | Только добавление полей; `Workspace::fromJson` уже игнорирует незнакомые |
| C12 | FIDO2 только на Windows (R9) — условие `require_security_key` блокирует Linux-пользователей | Предупреждение в мастере; не ставить по умолчанию |

---

## 9. Вопросы на согласование

> Решены 2026-12-28 — см. «Принятые решения» в начале документа.

- **В1.** Уровень «Network» между Network Zone и Server Group: (а) использовать существующие `network_subnets` и добавить nullable `server_groups.network_subnet_id`, `servers.network_subnet_id`; (б) новая сущность; (в) не вводить, «Network» = зона. Рекомендую (а).
- **В2.** Правило исключений: «deny всегда сильнее, allow ниже deny не действует» (рекомендую) или «более конкретный узел выигрывает».
- **В3.** Кто создаёт администраторов: только Super Admin (как сейчас) или `users.invite` с ограничением «не больше своих прав и области».
- **В4.** Матрица новых разрешений для 8 ролей (§5).
- **В5.** SSH User CA — делать (рекомендую, иначе RBAC для SSH не проверяется сервером) и на каком этапе.
- **В6.** Доступ к БД на первом этапе через `exec` клиента на сервере (рекомендую) или через проброс порта.
- **В7.** libvterm: vcpkg или vendored.
- **В8.** Пользовательские роли (`is_system = FALSE`) — в рамках этого ТЗ или позже.

---

## 10. Этапы (нумерация ТЗ)

| # | Этап ТЗ | Результат |
|---|---|---|
| 1 | Аудит (исследование) | Этот документ |
| 2 | Унифицированная модель разрешений и областей доступа | `permission_registry.py` (реестр, `dangerous`, уровни), `access_model.py` (`decide` с формальными правилами §3.3, уровни §3.2, условия §3.4), таблица истинности, регрессионная матрица 8 ролей; без изменений БД и маршрутов |
| 3 | API Central и миграции | 1.13.0 (bindings в `admin_access_grants`, метаданные `permissions`, `subnet`, пользовательские роли), `rbac.build_access` на `decide`, маршруты `/access/*`, bindings, explain, пользовательские роли |
| 4 | Мастер создания администраторов и управление ролями | `AdministratorWizard`, расширение `POST /admin/invitations` (В3), редактор пользовательских ролей |
| 5 | Адаптивная навигация Desktop | `AccessContext`, `PermissionManager`, `NavigationManager`, `AdaptiveLayout` |
| 6 | Direct SSH и встроенный терминал | `SshPtyChannel`, libvterm (В7), `TerminalWidget`, `POST /ssh/sessions`, журнал SSH (1.15.0) |
| 7 | SSH через Bastion + SSH User CA | `ssh_bastions`, `SshJumpTransport`, режим ключа `permitopen`; затем CA на Central, короткие сертификаты, `TrustedUserCAKeys` (В5) |
| 8 | Управление Agent | `agents.restart/update`, `AgentManagementController` (через heartbeat и SSH, не через Relay) |
| 9 | Административные операции | Операции на сервере через SSH с правами из реестра и аудитом |
| 10 | Управление БД | Реестр БД (1.16.0), `exec` клиента СУБД (В6), `DatabaseExplorer` |
| 11 | Аудит, временные права, двойное подтверждение | `access_requests` (1.14.0), уведомления об истечении, `protected_operations` для опасных выдач |
| 12 | Интеграционное тестирование | Сценарии в `serverguard-lab`, обновление `docs/03-central/roles.md`, `05-desktop/ssh.md` |

Каждый этап — отдельные результаты, тесты и отчёт; переход к следующему — только после согласования.
