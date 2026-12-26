# Телеметрия

Диаграмма: [14 — передача телеметрии](../02-architecture/diagrams/14-telemetry.drawio).

## Что собирается ✅

Модуль `telemetry` раз в `interval_seconds` (по умолчанию 5 с):

```json
{
  "agent_version": "1.8.0",
  "collected_at": 1798300000.0,
  "hostname": "agent-1",
  "operating_system": {"name": "Ubuntu", "pretty_name": "Ubuntu 24.04.5 LTS", "version": "24.04", "kernel": "7.0.0-56-generic"},
  "memory": {"total_bytes": 536870912, "used_bytes": 48971776, "available_bytes": 487899136},
  "storage": {"path": "/", "total_bytes": 21474836480, "used_bytes": 801112064, "free_bytes": 20673724416},
  "system_info": {"cpu_count": 1, "architecture": "x86_64"}
}
```

(Значения — пример контейнера лаборатории: 512 MiB по лимиту, диск — размер пула, ядро хоста.)

## Где хранится

| Таблица | Что | Срок |
|---|---|---|
| `server_telemetry_latest` | Последний отчёт, по одной строке на сервер | всегда последняя |
| `server_telemetry_history` | Каждый отчёт целиком (`telemetry` JSONB) | 7 дней |
| `server_agents.last_telemetry_at`, `last_heartbeat_at` | Время последнего отчёта | |

Отчёт телеметрии **тоже считается heartbeat** (`last_heartbeat_at = NOW()`).

## Пороги

Central сравнивает заполнение диска и памяти с политикой уведомлений: `disk_high` 90 % (high), `disk_critical` (critical), `memory_high` 95 % (medium); при возврате ниже — `disk_ok`, `memory_ok`.

## Чего нет 📋

Колонки `cpu`, `network`, `services`, `security` в `server_telemetry_latest` существуют, но агент их не заполняет: нет загрузки CPU, средней нагрузки, сетевого трафика, числа процессов, времени работы, состояния служб, остальных разделов дисков.
