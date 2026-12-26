# ServerGuard

ServerGuard — система централизованного администрирования, мониторинга и защиты серверной инфраструктуры предприятия. Я разрабатываю её с расчётом на два мира: обычную корпоративную IT-инфраструктуру и промышленную (АСУП и АСУТП), где особенно важно знать, что происходит на каждом сервере, и ничего не менять без контроля.

Текущая версия — **1.8.0**. Проект в активной разработке.

## Из чего состоит

| Компонент | Что делает | Технологии |
|---|---|---|
| **ServerGuard Central** | Центр системы: учётные записи и роли администраторов, инфраструктура, приём данных от агентов, события безопасности, уведомления, защищённые операции | Python, FastAPI, PostgreSQL, Nginx (HTTPS) |
| **ServerGuard Agent** | Работает на каждом контролируемом сервере: сообщает о состоянии, пользователях, SSH-ключах и входах, открытых портах и подозрительной сетевой активности | Python (только стандартная библиотека), systemd |
| **ServerGuard Desktop** | Рабочее место администратора: обзор серверов, журнал событий, управление агентами, доступом и операциями, установка Central и агентов | C++17, Qt 6, libssh, OpenSSL |
| **ServerGuard Agent Lab** | Отдельная программа: лаборатория из изолированных мини-серверов Ubuntu на одном компьютере для проверки агентов | Python, Incus |

## Главные принципы

- **Агент только наблюдает.** Он ничего не меняет на сервере и сам подключается к Central; входящих подключений к агенту нет.
- **Доверие к Central проверяется.** Desktop и агент работают только с сервером, отпечаток сертификата которого им известен.
- **Опасные действия — под защитой.** Удаление объектов и изменение прав требуют подтверждения паролем, а самые важные операции — ключа безопасности.
- **Ничего не исчезает молча.** Все действия администраторов и события серверов записываются в журнал.

## Документация

Вся документация лежит в [docs/](docs/README.md). Основные разделы:

- [Обзор проекта](docs/01-introduction/project-overview.md) и [текущее состояние](docs/01-introduction/project-status.md)
- [Архитектура системы](docs/02-architecture/system-architecture.md) и [диаграммы](docs/02-architecture/diagrams/README.md)
- [Central](docs/02-architecture/central-architecture.md) · [API](docs/03-central/api-reference.md) · [база данных](docs/03-central/database.md)
- [Агент](docs/02-architecture/agent-architecture.md) · [модули](docs/04-agent/module-system.md) · [как написать новый модуль](docs/04-agent/module-development.md)
- [Desktop](docs/05-desktop/architecture.md) · [интерфейс](docs/05-desktop/interface.md)
- [Безопасность](docs/02-architecture/security-architecture.md)
- [Лаборатория Agent Lab](docs/06-laboratory/overview.md) · [инфраструктура предприятия (план)](docs/07-enterprise-infrastructure/README.md)
- [Тестирование и сценарии](docs/08-testing/testing-strategy.md)
- [Состояние кода, риски и план развития](docs/09-audit/audit-summary.md)

## Структура репозитория

| Папка | Что там |
|---|---|
| `auth/`, `super_admin/`, `viewer/`, `common/` | Desktop: окна входа, администратора и наблюдателя, общий код |
| `installer/fastapi/` | Central |
| `installer/modules/` | Настройка сервера Central и PostgreSQL |
| `installer/serverguard_agent.py`, `installer/sg_agent/` | Агент и его модули |
| `serverguard-lab/` | Отдельная программа Agent Lab, [её README](serverguard-lab/README.md) |
| `docs/` | Документация |
