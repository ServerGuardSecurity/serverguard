# Архитектура ServerGuard Agent

Диаграммы: [03 — архитектура агента](diagrams/03-agent.png), [04 — модули](diagrams/04-agent-modules.png). Подробно: [04-agent/](../04-agent/).

## Устройство

Агент — одна программа на Python **без сторонних зависимостей** (только стандартная библиотека). Ядро не знает о конкретных проверках: модули находятся автоматически.

```
/usr/local/lib/serverguard_agent.py      точка входа (24 строки) → sg_agent.core.cli.main
/usr/local/lib/sg_agent/
  __init__.py                            VERSION = "1.8.0"
  core/
    cli.py        run | modules | enable NAME | disable NAME
    runner.py     главный цикл (такт 1 с), heartbeat, применение конфигурации от Central
    central.py    HTTPS к Central, проверка сертификата по отпечатку, enroll, rotate-token
    module.py     базовый класс Module, Context, discover()
    events.py     очередь событий на диске (до 5000), отправка пачками по 100
    switches.py   переключатели модулей (modules.json), иерархия
    storage.py    пути и атомарная запись JSON (0600)
    relay.py      подпись и передача отчётов через соседей
    logs.py       журнал в stderr → journald
  modules/
    telemetry.py              память, диск /, ОС
    connections.py            пинг подконтрольных серверов (для контроллера)
    relay.py                  слушатель TCP 47600 и отчёт о потере Central
    security/users.py         учётные записи Linux
    security/ssh_keys.py      authorized_keys
    security/ssh_logins.py    входы по SSH из journald
    security/ports.py         открытые порты и признаки атак
```

| Компонент | Назначение | Вход | Выход | Статус |
|---|---|---|---|---|
| `runner.Runner` | Каждую секунду: перечитать переключатели, запустить модули, которым пора; heartbeat не реже 30 с; события раз в 5 с (после ошибки — 60 с) | `modules.json`, `config.json` | вызовы модулей, heartbeat | ✅ |
| `central.Central` | Все HTTP-запросы к Central (только `POST`), проверка сертификата до отправки данных, повторное подключение после сетевой ошибки | `config.json` | ответы JSON | ✅ |
| `events.EventQueue` | Хранит события до подтверждения Central; удаляет только после ответа `success` | `events.add()` | `/api/v1/agents/security-events` | ✅ |
| `switches.Switches` | Читает `modules.json` при изменении файла (mtime, размер, inode); повреждённый файл не применяется | файл | `is_enabled(name)` | ✅ |
| Модули | Отдельные проверки; ошибка одного не влияет на остальные (`Runner.attempt`) | система | события, вызовы Central | ✅ 8 модулей |

## Жизненный цикл (кратко)

1. systemd запускает `python3 /usr/local/lib/serverguard_agent.py` от root (`Type=simple`, `Restart=always`, `RestartSec=5`, `NoNewPrivileges=true`).
2. `Central()` читает `config.json`; `enroll_if_needed()` — если нет `agent_token`, обменивает `enrollment_token` на токен (`/api/v1/agents/enroll`) и удаляет enrollment token из файла. Ошибка → процесс завершается, systemd перезапускает через 5 с.
3. `Runner` загружает модули, бесконечный цикл `tick()` каждую секунду.
4. Heartbeat несёт `state` (версия конфигурации, модули, интервалы); ответ может содержать `configuration` (изменения от администратора), `certificate` (текущий и следующий отпечаток), `watch` (что пинговать), `relay` (соседи и ключи).
5. `configuration.restart = true` → `SystemExit(0)`, systemd перезапускает агента.
6. Остановка: SIGTERM от systemd завершает процесс (обработчика сигналов нет, состояние уже на диске — записи атомарные). Ctrl+C в консоли → «Agent stopped».

Подробно: [04-agent/lifecycle.md](../04-agent/lifecycle.md).

## Хранение

| Путь | Права | Что |
|---|---|---|
| `/etc/serverguard-agent/config.json` | 0600, каталог 0750 | адрес Central, отпечатки, токен агента, интервалы |
| `/etc/serverguard-agent/modules.json` | 0600 | переключатели; сохраняется при переустановке |
| `/var/lib/serverguard-agent/<модуль>.json` | 0600, каталог 0700 | базовое состояние каждого модуля |
| `/etc/serverguard-agent/relay/` | 0600, каталог 0700 | relay v2: ключ сервера `identity.key` (не покидает сервер), сертификат, CA и Signer Central, последняя доверенная конфигурация |
| `/var/lib/serverguard-agent/outbox.sqlite3` (+ `-wal`, `-shm`) | 0600 | очередь неотправленных событий (SQLite); прежний `events.json` переносится при первом запуске и остаётся как `events.json.migrated` |
| `/var/lib/serverguard-agent/agent.json` | 0600 | применённая версия конфигурации |
| `/var/lib/serverguard-agent/relay.json` | 0600 | соседи, ключи и порт пересылки, полученные в heartbeat (нужны именно тогда, когда Central недоступен) |

## Ограничения

- Только Linux с systemd и journald; запускается от root (нужно читать `/proc/*/fd`, чужие `authorized_keys`, журнал sshd).
- `NoNewPrivileges=true` — единственная мера ужесточения службы; `ProtectSystem`, `CapabilityBoundingSet` не заданы (у Central заданы). 💡 См. [09-audit/risks.md](../09-audit/risks.md).
- Нет обработчика SIGTERM: телеметрия на лету может оборваться (не критично, данные «последнего значения»).
