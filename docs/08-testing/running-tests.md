# Запуск тестов и проверок качества

Из корня проекта в Windows (Python 3.12+; при первом запуске создаётся `.venv` из `requirements-dev.txt`):

```powershell
.\run_tests.bat                       # все тесты
.\run_tests.ps1 -Marker unit          # без PostgreSQL и Linux
.\run_tests.ps1 -Marker security      # только безопасность; маркеры: unit, integration, security, regression
.\check_quality.bat                   # Ruff, формат, зависимости, mypy, сборка C++ без предупреждений, тесты
```

Каждый запуск сохраняется в `test-reports/<дата_время>_tests/`: `test-run.log` (подробный журнал с трассировками), `junit.xml`, `report.html`, `summary.txt` и `summary.json`. Старые отчёты не перезаписываются. Код выхода: 0 — всё прошло, иначе код pytest (1 — есть упавшие тесты); `check_quality.bat` возвращает 1, если не прошла хотя бы одна обязательная проверка (mypy пока только отчитывается).

Что нужно тестам:

- **integration** (API, база): `SERVERGUARD_TEST_DSN` — адрес **тестового** PostgreSQL, где можно создавать базы. Каждый класс тестов создаёт свою базу `sg_test_*` и удаляет её. Если DSN указывает на базу из `/etc/serverguard/database.env`, запуск прерывается.
- **агент**: Linux и команда `openssl`. В Windows эти тесты пропускаются с указанием причины; в WSL: `cd installer && python3 -m pytest tests/test_agent.py tests/test_agent_tls.py`.
- Без этих условий тесты не падают, а помечаются пропущенными с причиной.

Тесты можно запускать и без pytest: `cd installer && python3 -m unittest discover -s tests -t .` (кроме `test_logging.py`).

Журналы: Central пишет в `/var/log/serverguard/<дата_время>/` (`system.log`, `*.jsonl`), файлы до 20 МБ с 5 архивами, папки старше `SERVERGUARD_LOG_RETENTION_DAYS` (90 дней) удаляются. У каждой записи есть `request_id`; агент передаёт его в `X-Request-ID`, Central возвращает в ответе. Агент пишет в journald (`journalctl -u serverguard-agent`), уровень — `SERVERGUARD_AGENT_LOG_LEVEL`.

Тесты окон Desktop: соберите с `-DSERVERGUARD_TESTS=ON`, запустите в Linux `python3 -m tests.desktop_central` (нужен тот же `SERVERGUARD_TEST_DSN`), затем в Windows `operations_test <адрес> <отпечаток>`. С параметрами `58443 keys` тестовый Central требует ключи, и вместо физического отвечает программный.
