# Противоречия

| № | Где | Утверждение | Фактически | Что сделать |
|---|---|---|---|---|
| 1 | Мои старые заметки | Схема 1.4.0, миграции 1.4.1 (notifications) и 1.4.2 (security events) | В `migrate.py` миграций 1.4.x нет. Уведомления — **1.5.0**; `security_events` — в базовой схеме; `schema.sql` записывает версии 1.6.0–1.9.0 | Считать нумерацию 1.4.x исторической; ориентироваться на `migrate.py` |
| 2 | Агент / Central | Агент: Python 3.10+ | Central требует 3.11+ (`setup_https.py`); требование к тестовым серверам — 3.11+ | Привести к одному значению |
| 3 | `installer/modules/postgresql/03*`, `04*` | Docstring: Ubuntu 22.04 | Поддерживаемые: 24.04, 26.04 (`SUPPORTED_UBUNTU_RELEASES` в `updates_setup.py`) | Обновить docstring |
| 4 | Схема / Desktop | Таблицы `vpn_*`, модули `wireguard` | Не вызываются; Networks — заглушка | Пометить как план |
| 5 | Схема / код | `permissions`, `role_permissions` | Права — словарь `ROLE_PERMISSIONS` в коде | Удалить таблицы или перейти на них |
| 6 | Схема | `user_mfa`, `api_tokens`, `password_reset_tokens`, `network_subnets`, `network_gateways` | Не используются | То же |
| 7 | `server_telemetry_latest` | Колонки `cpu`, `network`, `services`, `security` | Агент не заполняет | Наполнить или убрать |
| 8 | Установка Central | Два пути: `setup_https.py` и `install-serverguard.sh` | Desktop использует `server.py` → `setup_https.py` | Описать `install-serverguard.sh` как устаревший или удалить |
| 9 | `installer/fastapi/server.py` | Имя похоже на сервер | Это сценарий установки и регистрации (`--register-stdin`) | Переименовать в будущем |
| 10 | [modules-guide.md](../04-agent/modules-guide.md) | Таблица модулей агента | Нет модуля `relay` в таблице (описан отдельно) | Добавить строку |
| 11 | Мои планы по агенту | Модули служб systemd, конфигурации SSH, сети | Отсутствуют | [roadmap.md](roadmap.md) |
| 12 | Central | Heartbeat и телеметрия — разные механизмы | Отчёт телеметрии тоже обновляет `last_heartbeat_at` | Учитывать при сценариях «нет heartbeat» |
| 13 | Юнит агента | «Усиленный» сервис | Только `NoNewPrivileges=true`, `User=root` | [risks.md](risks.md) |
| 14 | Документы | Резервное копирование | Есть `pg_dump`-процедура вручную; скрипта восстановления и расписания нет | Предложение |
| 15 | Роли | `ot_admin` отдельная роль | Права совпадают с `infrastructure_admin` | Определить различие или объединить |
| 16 | Профили агента в Desktop | IT Standard, OT Passive, Restricted, Discovery | Сохраняются в metadata, поведение не меняют | Документировать как метку |
| 17 | `docs/` | — | Временный файл `docs/.$ServerGuard_architecture.drawio.dtmp` (артефакт draw.io) | Удалить |
| 18 | Требования к тестовым серверам | 1 GB RAM, 10 GB диска | Лаборатория 512 MiB / 4 GiB | [06-laboratory/resource-management.md](../06-laboratory/resource-management.md) |
| 19 | Мои заметки | Порт 47600 — пересылка | Подтверждено: `relay` слушает 47600 на всех адресах, выключен по умолчанию; не «произвольный открытый порт» | — |
