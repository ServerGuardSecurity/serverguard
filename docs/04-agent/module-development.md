# Разработка модулей агента

Модуль добавляется **одним файлом** — без изменения ядра, `runner.py` или Central.

## Правила

1. **Пассивность.** Модуль ничего не меняет на сервере: не закрывает порты, не останавливает службы, не правит файлы, кроме своего состояния через `save_state`. Это базовое обещание агента (`security/__init__.py`: «Passive only»).
2. **Только стандартная библиотека Python.** Агент ставится копированием файлов, `pip` на сервере не используется.
3. **Без секретов в событиях.** Только отпечатки ключей, а не ключи; не читать командные строки процессов; не отправлять содержимое файлов.
4. **Базовая линия.** Первый запуск только запоминает состояние; события — об изменениях с этого момента. Нет состояния → нет событий.
5. **Устойчивость к повторам.** Одно изменение — одно событие; при сомнении (файл не прочитан) сохранять прежнее знание, а не сообщать «удалено».
6. **Ограниченный объём.** Ограничивайте число записей за проход и размер событий (см. `MAX_ENTRIES`, `MAX_PORTS`, `MAX_SEPARATE_EVENTS`).
7. **Внешние команды** — только списком аргументов (без shell), с таймаутом, с проверкой значений, попадающих в командную строку (`ipaddress.ip_address` в `connections.py`).
8. **Исключения не ловить «на всякий случай».** `Runner.attempt` сам изолирует ошибку модуля и показывает её в Central (`state.modules[].error`). Ловите только ожидаемые случаи.
9. **Типы событий** — `snake_case`, не начинаются с префиксов Central (`operation_`, `protected_operation_`, `security_key_`, `server_lost`, `server_back`, `controller_`, `connection_restored`, `connection_warning`, `central_unreachable`): такие Central переименует в `agent.<тип>`.
10. **Тест** в `installer/tests/` без сети и без root — на подставных данных, как `test_agent.py`.

## Шаблон

`installer/sg_agent/modules/security/systemd_units.py` (пример, **такого модуля сейчас нет**):

```python
"""Reports created, removed and changed systemd unit files."""

from __future__ import annotations

import hashlib
from pathlib import Path

from sg_agent.core.module import Module

DIRECTORIES = (Path("/etc/systemd/system"), Path("/run/systemd/system"))
MAX_FILES = 2000


def collect() -> dict[str, str]:
    units = {}
    for directory in DIRECTORIES:
        for path in sorted(directory.glob("*.service"))[:MAX_FILES]:
            try:
                units[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                continue
    return units


class SystemdUnits(Module):
    title = "Изменения служб systemd"          # показывается в Desktop
    interval_key = "security_scan_interval"     # общий интервал модулей безопасности

    def run(self) -> None:
        current = collect()
        previous = self.load_state()
        if isinstance(previous, dict):            # первый запуск — базовая линия
            events = [("service_created", {"file": f}) for f in sorted(current.keys() - previous.keys())]
            events += [("service_removed", {"file": f}) for f in sorted(previous.keys() - current.keys())]
            events += [("service_changed", {"file": f}) for f in sorted(current.keys() & previous.keys())
                       if current[f] != previous[f]]
            self.context.events.add("services", events)
        if current != previous:
            self.save_state(current)
```

Что даёт ядро автоматически:

| Возможность | Как |
|---|---|
| Переключатель `security.systemd_units` | по имени файла |
| Показ и переключение в Desktop | модуль попадает в `state.modules` heartbeat |
| Интервал | `interval_key`, `interval_default`, `interval_minimum` |
| Вложенные переключатели | `options = {"created": "Новые службы"}` и `self.option("created")` |
| Состояние на диске | `load_state()`, `save_state()`, `forget_state()` → `/var/lib/serverguard-agent/<имя>.json` |
| Очередь событий с повтором | `self.context.events.add(category, [(type, details), ...])` |
| Вызов Central | `self.context.central.call(path, payload)` — только для **существующих** маршрутов |
| Изоляция ошибок | `Runner.attempt` |

## Что нужно на стороне Central

**Ничего обязательного.** Неизвестный тип события принимается с уровнем `info` и заголовком, равным типу, и попадает в категорию уведомлений `security`. Чтобы задать уровень и русский заголовок, добавьте строку в `SECURITY_EVENT_TYPES` (`installer/fastapi/infrastructure_api.py`) — это изменение Central, его выпускают обновлением Central ([предложения](../09-audit/central-change-proposals.md)). Новые агентские маршруты API в модуле не создаются.

## Проверка

1. Юнит-тест: `cd installer && python3 -B -m unittest tests.test_agent` (stdlib, без PostgreSQL).
2. В лаборатории: установить агента, `serverguard_agent.py modules` — модуль в списке; вызвать изменение; событие в Desktop → Events.
3. Выключить модуль из Desktop — проверить, что после включения не пришли события о том, что изменилось в выключенном состоянии.

## Включение и отключение через Central ✅ реализовано

Уже работает: Desktop → сервер → агент → переключатели (`POST /api/v1/infrastructure/servers/{id}/agent`), доставка в ответе heartbeat, подтверждение версией конфигурации, событие `agent_settings_changed` (отключение `security.*` — уровень medium).

💡 Предложения на будущее (не реализовано): шаблоны набора модулей для группы серверов и типа сервера; массовое изменение для выбранных серверов; запрет отключения модулей ниже определённого уровня критичности сервера; список модулей, разрешённых политикой компании. Каждое потребует изменения API Central.
