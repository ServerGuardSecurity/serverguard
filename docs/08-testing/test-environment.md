# Тестовое окружение

| Окружение | Состав | Для чего |
|---|---|---|
| Разработчик, Windows | Python 3.12+ `.venv` (`requirements-dev.txt`), Qt 6.12 MinGW | unit, Desktop |
| WSL / Linux | Python 3.11+, `openssl` | Агент |
| Тестовый PostgreSQL | `SERVERGUARD_TEST_DSN` — сервер, где можно создавать базы `sg_test_*` | integration |
| Тестовый Central для Desktop | `python3 -m tests.desktop_central` (Linux) | `operations_test` |
| **ServerGuard Agent Lab** | Ноутбук Ubuntu 26.04, Incus 6.0.5, `sglab0` 10.77.0.0/24, до 3 контейнеров Ubuntu 24.04/22.04 | Системные сценарии с агентом |
| Central для сценариев | Существующий Central (Ubuntu 24.04.5, Python 3.12.3, nginx :8000 → uvicorn 127.0.0.1:8001) | Приём событий из лаборатории |

## Подготовка лаборатории к сценариям

1. Убедиться, что применён `scripts/04-apparmor-signals.sh` — иначе сценарии с остановкой служб недостоверны.
2. Создать `agent-1` (и при необходимости `agent-2`), закреплённые IP.
3. В Desktop: дата-центр/группа «Lab», добавить серверы, установить агентов ([06-laboratory/deployment.md](../06-laboratory/deployment.md)).
4. В лаборатории: Agent Management → состояние `ok` у всех.
5. Включить в Desktop все модули `security.*`, `ssh_logins.successful` и `.failed`.

## Ограничения окружения

| | Влияние на сценарии |
|---|---|
| Общее ядро и часы хоста | Сценарий «потеря синхронизации времени» невыполним в контейнере |
| AppArmor Ubuntu 26.04 без исправления | Остановка/перезапуск служб в контейнере не работает |
| Нет ВМ | Нет Windows, нет своего ядра |
| `restricted.containers.nesting=block` | Нет Docker/Incus внутри контейнера |
| 3 контейнера | Сложные топологии — по частям |
