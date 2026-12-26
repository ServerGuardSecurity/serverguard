# Обзор проекта

## Что такое ServerGuard

ServerGuard — система централизованного администрирования, мониторинга и контроля безопасности серверов предприятия. Она состоит из трёх программ, которые разрабатываются в одном репозитории, и одной отдельной лабораторной программы:

| Компонент | Где в репозитории | Технологии | Где работает | Статус |
|---|---|---|---|---|
| **ServerGuard Central** | `installer/fastapi/`, `installer/modules/` | Python 3.12, FastAPI, psycopg 3, PostgreSQL, Nginx | Отдельный сервер Ubuntu 24.04 | ✅ версия API 1.8.0, схема БД 1.9.0 |
| **ServerGuard Agent** | `installer/serverguard_agent.py`, `installer/sg_agent/` | Python 3 (только стандартная библиотека), systemd | Каждый управляемый сервер Linux | ✅ версия 1.8.0 |
| **ServerGuard Desktop** | `main.cpp`, `auth/`, `common/`, `super_admin/`, `viewer/` | C++17, Qt 6.12 Widgets/Network, libssh, OpenSSL 3 | Компьютер администратора: Windows (основная), Linux (предварительно) | ✅ |
| **ServerGuard Agent Lab** | `serverguard-lab/` | Python 3 (stdlib), Incus 6.0.5, btrfs | Ноутбук разработчика с Ubuntu 26.04 | ✅ прототип, отдельная программа |

## Как это работает в двух словах

1. Администратор устанавливает **Central** на чистый Ubuntu Server 24.04 из Desktop: программа подключается по SSH, загружает установщик и запускает его (`setup_https.py`, модули `installer/modules/`). Создаётся PostgreSQL `serverguard_central`, служба `serverguard-auth-api` (Uvicorn на `127.0.0.1:8001`) и Nginx с HTTPS на порту **8000**.
2. Первый вход создаёт **Super Administrator**. Desktop получает `central_config.dat` с адресом Central и SHA-256 отпечатком его сертификата и хранит его зашифрованным (AES-256-GCM, ключ под DPAPI или связкой ключей Linux).
3. Администратор описывает инфраструктуру: **дата-центр → сетевая зона → группа серверов → сервер**.
4. Для сервера Desktop запрашивает у Central одноразовый **enrollment token** (30 минут) и по SSH устанавливает **агента**: файлы `/usr/local/lib/serverguard_agent.py`, `/usr/local/lib/sg_agent/`, конфигурацию `/etc/serverguard-agent/config.json` и службу `serverguard-agent`.
5. Агент обменивает enrollment token на постоянный **agent token**, проверяет сертификат Central по отпечатку и начинает слать **heartbeat**, **телеметрию** и **события безопасности**.
6. Central хранит данные в PostgreSQL, превращает важные события в **уведомления** и показывает всё в Desktop.

Подробно: [system-architecture.md](../02-architecture/system-architecture.md).

## Два направления развития

ServerGuard проектируется для двух видов инфраструктуры:

1. **Корпоративная IT** — Linux/Windows-серверы, базы данных, приложения, файловые серверы, резервное копирование, виртуализация.
2. **Промышленная инфраструктура АСУП и АСУТП** — ERP/MES, SCADA, PLC, OPC UA, промышленные шлюзы.

На сегодня в коде реализован мониторинг **только Linux-серверов** через агента на Python. Промышленное направление отражено в модели данных (типы зон `OT`, `DMZ`, тип сервера `industrial`, роль `ot_admin`), но специальных модулей для него нет. Фактическая степень реализации по каждому направлению — в [goals-and-scope.md](goals-and-scope.md) и [project-status.md](project-status.md).

## Лаборатория

**ServerGuard Agent Lab** — отдельная программа для разработки и проверки агентов. На одном ноутбуке она создаёт изолированные мини-серверы Ubuntu как **системные контейнеры Incus** (не виртуальные машины: ядро общее с хостом), устанавливает на них Python, SSH, UFW, агента и проверяет его связь с Central. Central ради лаборатории не изменяется: лаборатория подстраивается под его API. Подробно: [06-laboratory/overview.md](../06-laboratory/overview.md).
