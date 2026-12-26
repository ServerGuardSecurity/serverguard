# Lab Controller

«Lab Controller» — компонент, управляющий жизненным циклом лаборатории. Сейчас его роль выполняет бэкенд Agent Lab (`serverguard-lab/sglab/`) с веб-интерфейсом. Ниже — что реализовано и что только планируется.

## Целевые операции

| Операция | Статус | Реализация / план |
|---|---|---|
| Create Server | ✅ | `POST /api/servers` → `lab.create` |
| Delete Server | ✅ | `POST /api/servers/<имя>/delete` (подтверждение именем) |
| Start / Stop / Restart | ✅ | `POST /api/servers/<имя>/(start\|stop\|restart)` |
| Reset Environment (один сервер) | ✅ | `POST /api/servers/<имя>/reset` |
| Изменить лимиты, IP | ✅ | `.../limits`, `.../ip` |
| Установить пакеты | ✅ | `.../install` (белый список) |
| Порты | ✅ | `GET .../ports`, `POST .../ports/(open\|close\|probe)` |
| Управление установленным агентом | ✅ | `GET/POST .../agent...` |
| **Deploy Agent** | 🟡 через ServerGuard Desktop | Лаборатория не устанавливает агента сама: установка идёт штатным путём Desktop (enrollment token из Central, SSH), чтобы проверялся реальный процесс |
| Start Lab / Stop Lab (все серверы) | 📋 | Последовательный запуск с проверкой `max_running` |
| Create Enterprise | 📋 | Набор серверов по шаблону ([07-enterprise-infrastructure](../07-enterprise-infrastructure/)) |
| Configure Network | 📋 | Дополнительные мосты и маршрутизатор-контейнер ([networking.md](networking.md)) |
| Run Scenario | 📋 | Исполнение сценария из [08-testing/scenarios.md](../08-testing/scenarios.md) с проверкой результата |
| Network Simulation | 📋 | `tc netem` внутри контейнера (задержка, потери), отключение `eth0`, блок исходящего к Central в UFW |
| Reset Environment (вся лаборатория) | 📋 | Сброс всех серверов по очереди |
| Generate Test Report | 📋 | Отчёт по сценариям: шаги, события Central, время, итог |

## API бэкенда (существующий)

Все маршруты — `127.0.0.1:8765`, JSON, с токеном сессии (cookie `HttpOnly; SameSite=Strict` + заголовок `X-SGLab-Token`), проверкой `Host` и `Origin`, CSP, телом ≤ 64 КБ. Неизвестный маршрут — отказ.

| Метод | Путь | Действие |
|---|---|---|
| GET | `/api/overview` | Серверы и итоги лаборатории |
| GET/POST | `/api/settings` | Лимиты |
| POST | `/api/servers` | Создать (`name`, `version`, `ram`, `cpus`, `disk`, `ip?`) — фоновое задание |
| GET | `/api/servers/<имя>` | Сведения |
| GET | `/api/servers/<имя>/versions` | Версии ПО |
| GET | `/api/servers/<имя>/ports` | Слушающие TCP/UDP, соединения, UFW |
| POST | `/api/servers/<имя>/ports/(open\|close\|probe)` | `port`, `proto` |
| POST | `/api/servers/<имя>/exec` | Команда внутри контейнера |
| POST | `/api/servers/<имя>/(start\|stop\|restart\|reset\|delete\|limits\|install\|ip)` | Действия |
| GET | `/api/agents` | Агенты всех серверов |
| GET | `/api/servers/<имя>/agent` | Подробно об агенте |
| GET | `/api/servers/<имя>/agent/logs` | `lines` 10–5000, `level`, `since` |
| POST | `/api/servers/<имя>/agent/(start\|stop\|restart\|enable\|disable)` | systemd |
| POST | `/api/servers/<имя>/agent/module` | Переключатель модуля (как `serverguard_agent.py enable/disable`) |
| POST | `/api/servers/<имя>/agent/uninstall` | Удаление агента (подтверждение именем) |
| GET | `/api/jobs`, `/api/jobs/<id>`, `/api/log` | Фоновые задания, журнал операций |

## Взаимодействие с Incus

Только REST API Incus по HTTPS `127.0.0.1:8443` (`sglab/incus_api.py`), проект `sglab`. Длительные операции — асинхронные (`/1.0/operations/<id>/wait`). Файлы — `X-Incus-*` заголовки (`push_file`, `pull_file`). Команды — `exec` с `record-output`.

## Проверка подключения к Central

`sglab/agent.py` выполняет внутри контейнера проверочный сценарий на Python (`python3 -I`): читает `config.json` (секреты маскируются), проверяет TCP-доступность адреса Central, состояние службы `systemctl show`, разбирает журнал агента (heartbeat, ошибки), считает ожидающие события в `events.json`. Итоговое состояние: `not-installed`, `stopped`, `no-central`, `heartbeat-failing`, `enrolling`, `ok`.

Лаборатория **не обращается к API Central** и не хранит учётных данных администратора Central: всё, что требует Central, делается в Desktop.

## Предложение: Lab Controller 2.0 💡

- Шаблоны предприятия в YAML (серверы, сегменты, роли, пакеты), исполняемые идемпотентно.
- Исполнитель сценариев: шаг «действие» (команда в контейнере), шаг «ожидание» (событие в журнале агента), шаг «проверка в Central» — **оператором через Desktop** или позже через токен администратора и существующий `GET /api/v1/admin/events` (новый API Central не нужен).
- Отчёт в Markdown/HTML в `serverguard-lab/data/reports/`.
