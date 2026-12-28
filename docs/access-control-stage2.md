# Этап 2: унифицированная модель разрешений и областей доступа — отчёт

> Дата: 2026-12-28. План и решения: [access-control-plan.md](access-control-plan.md).
> Ветка `feature/agent-relay-events`.

## Что сделано

Этап добавляет модель и её проверку. Существующий код Central, база, маршруты и Desktop **не менялись**: новые модули ещё никто не вызывает. Подключение к API (`rbac.build_access` → `decide`) и миграция 1.13.0 — этап 3.

| Файл | Что |
|---|---|
| `installer/fastapi/permission_registry.py` | **Permission Registry**: 43 действующих разрешения (ровно то, что пишет миграция 1.10.0) и 19 запланированных (`introduced = "1.13.0"`: `ssh.*`, `databases.*`, `access.*`, `roles.custom.manage`, `agents.restart/update`). У каждого: категория, действие, `scoped`, уровни scope, `read_only`, `risk`, `dangerous`. Матрица 8 системных ролей `SYSTEM_ROLES` (домен, ранг, `max_days`, разрешения). Проверка пользовательской роли `validate_custom_role` (В8) |
| `installer/fastapi/access_model.py` | **Модель Role / Scope / Conditions** и единственное решение `decide(subject, permission, node, hierarchy, context) → Decision(allowed, code, role, binding, reason)` по формальным правилам §3.3 плана. Уровни: global → organization → data_center → network_zone → subnet → server_group → server → database_instance → database → database_schema. Условия: `time_window` (дни, часы, часовой пояс, через полночь), `client_networks`, `require_confirmation`, `require_security_key`, `maintenance_task`, `approval`. `check_delegation` — правило В3 «не больше своих прав и своей области». `validate_binding`, `validate_conditions`. Адаптеры данных 1.12.0: `Hierarchy.from_tree`, `legacy_bindings` |
| `installer/tests/test_permission_registry.py` | Реестр против миграции 1.10.0, `schema.sql`, реальной БД, `rbac.READ_ONLY_PERMISSIONS`, `rbac.LEGACY`, `roles_api.SECTIONS`; правило В4; пользовательские роли |
| `installer/tests/test_access_model.py` | Таблица истинности: каждое правило §3.3 и каждое условие §3.4 отдельным тестом, валидация, делегирование |
| `installer/tests/test_access_regression.py` | **Регрессионная матрица**: `decide` против нынешнего `rbac.Access` |
| `docs/access-control-plan.md` | Решения В1–В8, этапы по нумерации ТЗ, уточнённые правила §3.3 |

### Формальные правила (кратко)

1. Неизвестное разрешение — отказ (`unknown_permission`); Super Administrator — разрешено всё.
2. Нет действующей роли с разрешением — `permission_denied`.
3. Binding активен: не отозван, в своём периоде, все условия истинны. Неизвестное условие не бывает истинным (fail closed).
4. Для каждой роли отдельно: deny пользователя или этой роли на объекте или любом его предке — роль заблокирована (deny сильнее наследования, allow ниже deny не действует). Иначе нужен allow на объекте или предке и домен роли, содержащий домен объекта.
5. Разрешает хотя бы одна роль — ALLOW. Роли не складываются.
6. Иначе DENY: `condition_not_met`, если мешает только условие, иначе `scope_denied`.

Особые случаи, сохраняющие 1.12.0: разрешение без scope (`audit.view` и т.п.) требует только роль, отнимается только deny на `global`; запись без места (`global`/`organization`) требует роль домена `all`.

## Тесты

Прогоны на **локальной временной PostgreSQL 18** (каталог scratchpad сессии, порт 40917, `SERVERGUARD_TEST_DSN`); production Central и реальные серверы не затрагивались. Тесты сами создают и удаляют базы `sg_test_*` из `schema.sql` и работают с правами роли `serverguard_app`.

| Набор | Результат |
|---|---|
| `test_permission_registry.py` | 14 тестов, 107 подтестов — пройдено |
| `test_access_model.py` | 44 теста, 47 подтестов — пройдено |
| `test_access_regression.py` | 5 тестов — пройдено. Сравнено 36 наборов ролей (8 ролей и все 28 пар) × 9 наборов областей × 43 разрешения × 14 узлов = **195 048 ответов** на фиктивном курсоре и **59 598** на реальной БД через настоящие запросы `rbac` (8 ролей и 3 пары) |
| Весь набор Central до и после | до: 491 пройдено, 23 упало; после: 554 пройдено, **те же 23** упало — новых падений нет |

Маркеры `unit`/`integration`/`security` заданы в самих модулях (`pytestmark`), `conftest.py` не менялся. Существующие тесты не правились.

### Полный прогон

Оба прогона — `pytest installer/tests` на той же временной PostgreSQL. 23 падения были и до этапа: `test_protected_operations.py`, `test_security_keys.py` (назначение второго Super Administrator, старые маршруты, миграция с откатом) и `test_agent.py::test_one_failing_module_does_not_stop_others`; утренний отчёт `test-reports/2026-12-28_09-18-07_tests` показывает те же модули. Этап 2 их не касается (не менял ни одного существующего файла кода), чинить их — вне задачи.

## Найденное расхождение с 1.12.0 (требует решения на этапе 3)

Ровно один класс расхождений, и только у людей с **двумя ролями**: запись, не привязанная ни к серверу, ни к зоне, ни к ДЦ (`allows_anchor(p, None, None, None)` — инциденты, задачи обслуживания и политики всей компании; `anchors.allows`, `reports_api`).

- **1.12.0:** разрешено, если *какая-то* роль имеет `p`, а *какая-то другая* роль с `infrastructure.view` имеет домен `all` (флаг `full`). Пример: Infrastructure Administrator (домен IT) + Viewer с глобальным доступом может назначать (`maintenance.assign`) задачи компании, которые могут касаться OT, — хотя ни одна из ролей сама этого не позволяет. Это противоречит принципу из шапки `rbac.py`: «несколько ролей не дают больше, чем каждая по отдельности».
- **`decide`:** нужна одна роль, у которой есть `p` **и** домен `all`.
- Любая **одна** роль (все 8, все наборы областей) даёт ответы, полностью совпадающие с 1.12.0 — это проверено отдельным тестом.

Предлагаю на этапе 3 принять поведение `decide` (строже, без эскалации через сложение ролей) и отметить это в release notes. Альтернатива — сохранить старое поведение особым правилом.

## Риски и ограничения

- **Пока не подключено.** Новые модули не меняют ни одного ответа API до этапа 3; защита пока прежняя (`rbac.Access`).
- `READ_ONLY_PERMISSIONS`, `LEGACY` и разделы Desktop пока продублированы в `rbac.py`/`roles_api.py`; тест не даёт им разойтись с реестром. На этапе 3 они будут читаться из реестра.
- Реестр помечает как `dangerous` уже существующие права управления администраторами, `agents.revoke` и `infrastructure.archive` — сейчас они есть только у Super Administrator, так что правило В4 выполняется и для них. `agents.enroll` (создание токена установки агента) остаётся у Infrastructure/OT Administrator и Operator, как в 1.10.0, и **не** помечен опасным: иначе пришлось бы отнять существующее право. Если «agent.install» из В4 должно включать и его — это изменение прав действующих ролей, нужно отдельное решение.
- Видимость узлов (`*_visible`: предки доступного узла в дереве) в `access_model` ещё не перенесена — это часть этапа 3 вместе с загрузкой `subnet` и уровней БД.
- `require_security_key` на Linux неприменим (FIDO2 только на Windows, риск R9).

## Что дальше (этап 3, после согласования)

Миграция 1.13.0 (bindings в `admin_access_grants`, метаданные `permissions` из реестра, запланированные разрешения, `subnet`, пользовательские роли), `rbac.build_access` поверх `decide`, маршруты `/api/v1/access/*`, bindings, explain, пользовательские роли — с тем же регрессионным набором.
