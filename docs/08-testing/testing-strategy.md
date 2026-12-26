# Стратегия тестирования

## Уровни

| Уровень | Что | Где | Запуск |
|---|---|---|---|
| Модульные (unit) | Логика без БД и сети | `installer/tests/`, маркер `unit` | `.\run_tests.ps1 -Marker unit` или `python3 -m pytest -m unit` |
| Интеграционные Central | API + PostgreSQL | `installer/tests/test_*_api.py`, маркер `integration` | `SERVERGUARD_TEST_DSN=...` (тестовая база, не боевая) |
| Агент | Модули, TLS, relay — на подставных данных и реальном Linux | `test_agent*.py`, `test_relay*.py` | `cd installer && python3 -B -m unittest tests.test_agent ...` |
| Безопасность | Аутентификация, права, секреты | маркер `security` | `-Marker security` |
| Регрессионные | Исправленные ошибки | маркер `regression` | |
| Desktop | `secureconfig_test`, `sshidentity_test`, `operations_test` | `tests/*.cpp` | `ctest --preset …` |
| Лаборатория (стенд) | Incus, лимиты, UFW, SSH | `serverguard-lab/tests/stage1.py` | `python3 tests/stage1.py` |
| Системные сценарии | Агент в контейнере ↔ реальный Central | [scenarios.md](scenarios.md) | вручную, 📋 автоматизация через Lab Controller |

## Принципы

1. **Тесты не трогают боевой Central.** Интеграционные тесты отказываются работать с DSN из `/etc/serverguard/database.env`; системные сценарии лаборатории выполняются на отдельной организации/дата-центре «Lab» в Central или на тестовом Central.
2. **Опасные действия — только в контейнерах лаборатории.** Создание пользователей, reverse shell, остановка служб, отключение сети — внутри контейнера.
3. **Каждый сценарий возвращает исходное состояние**: откат действия или «Сбросить» сервер.
4. **Ожидаемое отсутствие события — тоже результат.** Сценарии на функции, которых нет (службы, sshd_config), фиксируют пробел.
5. **Время ожидания учитывает интервалы**: сканирование безопасности 15 с, отправка событий 5 с, порт сообщается после 2 проходов (≈ 30 с), онлайн-статус 90 с.

## Отчёты

`run_tests.*` → `test-reports/<дата_время>_tests/` (`junit.xml`, `report.html`, `summary.json`). Сценарии лаборатории — 📋 Generate Test Report ([lab-controller.md](../06-laboratory/lab-controller.md)).
