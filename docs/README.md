# Документация ServerGuard

Моя рабочая документация по **ServerGuard** (Central, Agent, Desktop) и отдельной программе **ServerGuard Agent Lab** («лаборатория»). Пишу её по коду ветки `main`; состояние на **27.12.2026**. Если документ и код расходятся, прав код — найденные расхождения я собираю в [09-audit/contradictions.md](09-audit/contradictions.md).

## Как читать

Каждое утверждение помечено степенью реализации:

| Метка | Значение |
|---|---|
| ✅ **Реализовано** | Есть в коде `main`, путь к файлу указан |
| 🟡 **Частично** | Код есть, но функция неполная, не подключена или не проверена на живой установке |
| 📋 **Запланировано** | Есть в планах, кода нет |
| 💡 **Предложение** | Идея на будущее; ничего не решено и не сделано |

Пути к файлам даны от корня репозитория. «Central» — сервер с API, «агент» — программа на управляемом сервере, «Desktop» — клиент администратора, «лаборатория» — ServerGuard Agent Lab в `serverguard-lab/`.

## Разделы

| Раздел | Содержимое |
|---|---|
| [01-introduction](01-introduction/) | [Обзор](01-introduction/project-overview.md), [цели и границы](01-introduction/goals-and-scope.md), [термины](01-introduction/terminology.md), [состояние проекта](01-introduction/project-status.md) |
| [02-architecture](02-architecture/) | [Система](02-architecture/system-architecture.md), [Central](02-architecture/central-architecture.md), [агент](02-architecture/agent-architecture.md), [Desktop](02-architecture/desktop-architecture.md), [взаимодействие](02-architecture/communication.md), [безопасность](02-architecture/security-architecture.md), [диаграммы](02-architecture/diagrams/) (все в одном файле: [ServerGuard-diagrams.drawio](02-architecture/diagrams/ServerGuard-diagrams.drawio)) |
| [03-central](03-central/) | [Установка](03-central/installation.md), [функции коротко](03-central/features.md), [безопасность соединений](03-central/connection-security.md), [конфигурация](03-central/configuration.md), [API](03-central/api-reference.md) и [полный список маршрутов](03-central/api-routes-generated.md), [база данных](03-central/database.md), [миграции](03-central/migrations.md), [аутентификация](03-central/authentication.md), [роли и права](03-central/roles.md), [уведомления](03-central/notifications.md), [неполадки](03-central/troubleshooting.md) |
| [04-agent](04-agent/) | [Установка](04-agent/installation.md), [конфигурация](04-agent/configuration.md), [жизненный цикл](04-agent/lifecycle.md), [модули](04-agent/module-system.md), [управление модулями и порты](04-agent/modules-guide.md), [разработка модулей](04-agent/module-development.md), [телеметрия](04-agent/telemetry.md), [события безопасности](04-agent/security-events.md), [неполадки](04-agent/troubleshooting.md) |
| [05-desktop](05-desktop/) | [Архитектура](05-desktop/architecture.md), [интерфейс](05-desktop/interface.md), [рабочие места ролей](05-desktop/workspaces.md), [сборка](05-desktop/build.md), [языки](05-desktop/languages.md), [аутентификация](05-desktop/authentication.md), [SSH](05-desktop/ssh.md), [неполадки](05-desktop/troubleshooting.md) |
| [06-laboratory](06-laboratory/) | ServerGuard Agent Lab: [обзор](06-laboratory/overview.md), [хост](06-laboratory/host-configuration.md), [Incus](06-laboratory/incus-architecture.md), [хранилище](06-laboratory/storage.md), [контейнеры](06-laboratory/containers.md), [сеть](06-laboratory/networking.md), [Lab Controller](06-laboratory/lab-controller.md), [развёртывание](06-laboratory/deployment.md), [ресурсы](06-laboratory/resource-management.md), [неполадки](06-laboratory/troubleshooting.md) |
| [07-enterprise-infrastructure](07-enterprise-infrastructure/) | [Что поддерживается сейчас](07-enterprise-infrastructure/README.md); целевая модель предприятия: [корпоративная IT](07-enterprise-infrastructure/corporate-it.md), [АСУП](07-enterprise-infrastructure/asup.md), [АСУТП](07-enterprise-infrastructure/asutp.md), [промышленная сеть](07-enterprise-infrastructure/industrial-network.md), [ИБ](07-enterprise-infrastructure/security-infrastructure.md) |
| [08-testing](08-testing/) | [Стратегия](08-testing/testing-strategy.md), [стенд](08-testing/test-environment.md), [тесты агента](08-testing/agent-tests.md), [тесты Central](08-testing/central-tests.md), [интеграционные](08-testing/integration-tests.md), [запуск тестов](08-testing/running-tests.md), [библиотека сценариев](08-testing/scenarios.md) |
| [09-audit](09-audit/) | [Состояние кода](09-audit/audit-summary.md), [расхождения](09-audit/contradictions.md), [риски и проблемы](09-audit/risks.md), [предложения по изменению Central](09-audit/central-change-proposals.md), [дорожная карта](09-audit/roadmap.md) |
| [10-development](10-development/) | [Структура папок и правила](10-development/README.md), [выпуск версии](10-development/release.md) |

## Ранние документы

Мои отчёты и планы предыдущих этапов, оставляю как есть:

| Файл | Что это |
|---|---|
| [SECURITY_AUDIT.md](SECURITY_AUDIT.md) | Отчёт по безопасности соединений от 18.12.2026 (ветка `feature/connection-security`) |
| [PROTECTED_OPERATIONS_PLAN.md](PROTECTED_OPERATIONS_PLAN.md) | План защищённых операций (реализован в 1.7.0) |
| [CROSS_PLATFORM_PLAN.md](CROSS_PLATFORM_PLAN.md) | План сборки Desktop под Linux |
| [ServerGuard_architecture.drawio](ServerGuard_architecture.drawio) / [.pdf](ServerGuard_architecture.pdf) | Прежняя схема архитектуры (9 листов) |

Файл `docs/.$ServerGuard_architecture.drawio.dtmp` — временный файл draw.io, удалить.

## Инструменты

`docs/tools/extract_routes.py` строит список маршрутов API прямо из кода. После изменения API перегенерировать [03-central/api-routes-generated.md](03-central/api-routes-generated.md) и сверить подробный справочник. `docs/02-architecture/diagrams/generate.py` создаёт диаграммы draw.io; редактировать их можно и вручную в draw.io.
